//! Kimi Code usage fetcher for API keys and vault sign-ins.
//!
//! Unlike `kimi.rs`, this uses the dedicated coding-plan endpoint rather than
//! the web protocol. MoonshotAI/kimi-cli's `src/kimi_cli/ui/shell/usage.py`
//! sends a Bearer GET to `{base}/usages`; `src/kimi_cli/auth/platforms.py`
//! defines the Kimi Code base as `https://api.kimi.com/coding/v1`. The CLI's
//! `resolve_api_key` uses the access token for a signed-in user, so the
//! vault's `oauth:kimi` access token can read the same windows as an API key.
//!
//! VERIFICATION: fixture-verified from CodexBar v0.43.0
//! `Sources/CodexBarCore/Providers/Kimi/`:
//!   - `KimiUsageFetcher.swift:15-48` (`fetchCodeAPIUsage`): GET
//!     `https://api.kimi.com/coding/v1/usages`, headers
//!     `Authorization: Bearer <api-key>`, `Accept: application/json`. 200 =
//!     parse; non-200 = error mapped by status (401/403 → Unauthorized).
//!   - `KimiUsageFetcher.swift:188-203` (`codeAPIUsageEndpoint`): path is
//!     `<base>/coding/v1/usages`. We hardcode the default base
//!     (`https://api.kimi.com`) and keep the path construction simple — the
//!     `/coding`/`/coding/v1` base-override forms are not used by this lane.
//!   - `KimiModels.swift:7-10` (`KimiCodeAPIUsageResponse`): the JSON shape we
//!     originally decoded is `{ "usage": KimiUsageDetail, "limits": [KimiRateLimit]? }`.
//!     The current decoder also accepts optional `usages` ratio pools without
//!     requiring a weekly counter.
//!   - `KimiModels.swift` `KimiUsageDetail`: `limit` (string-or-number, required),
//!     `used`, `remaining` (string-or-number, optional), `resetTime` with
//!     fallbacks `resetTime` / `resetAt` / `reset_time` / `reset_at` (first
//!     present wins). All numeric fields arrive as JSON strings OR numbers —
//!     parse both. The local `string_or_number` helper handles this; we copy it
//!     here rather than importing from `kimi.rs` (kimi.rs is a different product
//!     surface and stays untouched).
//!   - Coding ratio pools and reconciliation follow CodexBar v0.73.0
//!     (`8ab81e2eb`), `KimiModels.swift`, `KimiUsageFetcher.swift` and
//!     `KimiUsageSnapshot.swift::resolvedRatioWindow`. `limit_7d` stays primary,
//!     `limit_5h` stays secondary, and `limit_month_total` is a separate extra.
//!     Reliable counters win only when more exhausted and describing the same
//!     duration and reset (within two seconds, inclusive). Optional malformed
//!     pools are skipped without discarding usable counters or sibling pools.
//!   - Kimi Code's part of the monthly total comes from the source that supplied
//!     the total: `limit_month_code` from the usage endpoint, or
//!     `kimiCodeUsedRatio` from the web console (CodexBar v0.88.0
//!     `KimiModels.swift` `KimiCreditBalance`, `KimiUsageSnapshot.swift`
//!     `monthlyPool`). It is published as a share of what was used, so its
//!     numbers differ from CodexBar's, which are percents of the whole limit.
//!
//! Window: primary, `window_minutes: Some(10080)` (weekly per CodexBar's
//! `weekly:` naming), `resets_at`: RFC3339 passthrough when the reset field is
//! present and parses as ISO8601 or epoch (accept both; see zai/kimi epoch
//! handling), omitted otherwise. Provider name on the wire: `kimi-for-coding`
//! (matches ALF's model-handle id).

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::time::Instant;

use crate::credential_source::{CredentialSource, ScopedSnapshot};
use crate::env;
use crate::provider::{AccountObservation, CredentialHandle, FetchAttempt};
use crate::vault_handles::VaultHandleLoader;
use crate::{
    http::{optional_within_fetch, Header, JsonRequest},
    model::{RateWindow, Usage},
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "kimi-for-coding";
const OAUTH_FAMILY: &str = "oauth:kimi";
const CHINA_PLAN_FAMILY: &str = "apikey:kimi-code-plan-cn";
const USAGE_URL: &str = "https://api.kimi.com/coding/v1/usages";
const SUBSCRIPTION_STATS_URL: &str =
    "https://www.kimi.com/apiv2/kimi.gateway.membership.v2.MembershipService/GetSubscriptionStats";
const ENV_API_KEY: &str = "KIMI_CODE_API_KEY";
/// The vault family whose deposit carries the web console session, which is a
/// different credential from the coding API key above. Read only for the
/// optional subscription extras, never enumerated as a lane.
pub(crate) const WEB_COOKIE_FAMILY: &str = "cookie:kimi.com";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const WEEKLY_MINUTES: i64 = 7 * 24 * 60;
const FIVE_HOUR_MINUTES: i64 = 5 * 60;

/// One `usage` object in the response. `limit` is required; `used` and
/// `remaining` are optional and arrive as JSON string OR number (CodexBar
/// `KimiUsageDetail`).
#[derive(Debug, Deserialize)]
struct KimiUsageDetail {
    limit: Option<serde_json::Value>,
    used: Option<serde_json::Value>,
    remaining: Option<serde_json::Value>,
    #[serde(rename = "resetTime")]
    reset_time: Option<String>,
    #[serde(rename = "resetAt")]
    reset_at: Option<String>,
    #[serde(rename = "reset_time")]
    reset_time_snake: Option<String>,
    #[serde(rename = "reset_at")]
    reset_at_snake: Option<String>,
}

/// The `KimiCodeAPIUsageResponse` body. `usage` is the primary weekly detail;
/// `limits[0].detail` is the 5-hour rate-limit window (CodexBar v0.45.2
/// `parseCodeAPIUsage` line 184).
#[derive(Debug, Deserialize)]
struct KimiCodeApiResponse {
    usage: Option<KimiUsageDetail>,
    // Keep optional pool schema drift outside the required-window decoder.
    usages: Option<serde_json::Value>,
    #[serde(default)]
    limits: Option<Vec<KimiRateLimit>>,
}

#[derive(Debug, Deserialize)]
struct KimiRateLimit {
    detail: Option<KimiUsageDetail>,
    window: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct KimiWindow {
    duration: i64,
    #[serde(rename = "timeUnit")]
    time_unit: String,
}

impl KimiWindow {
    fn duration_minutes(&self) -> Option<i64> {
        if self.duration <= 0 {
            return None;
        }
        let multiplier = match self.time_unit.as_str() {
            "TIME_UNIT_MINUTE" => 1,
            "TIME_UNIT_HOUR" => 60,
            "TIME_UNIT_DAY" => 24 * 60,
            _ => return None,
        };
        self.duration.checked_mul(multiplier)
    }
}

/// CodexBar's `KimiModels.swift::KimiRatioPool` reads only `used_ratio` and
/// `reset_time`: the ratio is already the used fraction, not a count to divide.
#[derive(Debug, Deserialize)]
struct KimiRatioPool {
    used_ratio: Option<f64>,
    reset_time: Option<String>,
}

#[derive(Default)]
struct CodingPools {
    session: Option<KimiRatioPool>,
    weekly: Option<KimiRatioPool>,
    monthly: Option<KimiRatioPool>,
    /// The part of `monthly` that Kimi Code used, not an allowance of its own.
    monthly_code: Option<KimiRatioPool>,
}

/// The pool names [`decode_pools`] reads, used only to notice the others.
///
/// `usages` is decoded as a loose value so that a malformed pool cannot cost the
/// required windows, which also hides new pool names from the unread-key report.
/// A limit Kimi enforces under a name missing here would otherwise go unseen.
#[derive(Deserialize)]
struct PoolNamesResponse {
    #[allow(dead_code)]
    usages: Option<PoolNames>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct PoolNames {
    limit_5h: Option<serde_json::Value>,
    limit_7d: Option<serde_json::Value>,
    limit_month_total: Option<serde_json::Value>,
    limit_month_code: Option<serde_json::Value>,
}

/// Names inside `usages` that insula does not read.
fn unread_pool_names(body: &[u8]) -> Vec<String> {
    let (result, unread) = crate::unread_keys::decode_collecting_unread::<PoolNamesResponse>(body);
    if result.is_err() {
        return Vec::new();
    }
    unread
        .into_iter()
        .filter(|name| name.starts_with("usages."))
        .collect()
}

/// Entries of `limits` after the first, which is the only one published.
/// Named by position and stated length, so a longer limit Kimi enforces there
/// shows in the log.
fn unread_limits(limits: &[KimiRateLimit]) -> Vec<String> {
    limits
        .iter()
        .enumerate()
        .skip(1)
        .map(|(index, limit)| {
            let minutes = limit
                .window
                .as_ref()
                .and_then(|value| serde_json::from_value::<KimiWindow>(value.clone()).ok())
                .and_then(|window| window.duration_minutes());
            match minutes {
                Some(minutes) => format!("limits[{index}] ({minutes} minutes)"),
                None => format!("limits[{index}] (unknown length)"),
            }
        })
        .collect()
}

fn decode_pool(
    value: Option<&serde_json::Value>,
    field: &'static str,
    refusals: &mut Vec<&'static str>,
) -> Option<KimiRatioPool> {
    let value = value.filter(|value| !value.is_null())?;
    let pool = serde_json::from_value::<KimiRatioPool>(value.clone()).ok();
    if pool.as_ref().is_some_and(|pool| {
        pool.used_ratio
            .is_some_and(|ratio| ratio.is_finite() && ratio >= 0.0)
    }) {
        pool
    } else {
        refusals.push(field);
        None
    }
}

/// Whether the reply lists this plan's limits and the week isn't among them.
///
/// `usages` names only the limits a plan has. Kimi still sends the older `usage`
/// counter beside it, which stays at zero for a plan without a weekly limit, so
/// a zero there must not become a weekly window. A counter above zero is real
/// use and is still published. An unreadable `limit_7d` is not a missing one,
/// and a reply without any readable pool states nothing.
fn omits_weekly_limit(usages: Option<&serde_json::Value>, pools: &CodingPools) -> bool {
    let names_a_limit = pools.session.is_some() || pools.monthly.is_some();
    names_a_limit
        && usages
            .and_then(|usages| usages.get("limit_7d"))
            .is_none_or(serde_json::Value::is_null)
}

fn decode_pools(value: Option<&serde_json::Value>) -> (CodingPools, Vec<&'static str>) {
    let mut refusals = Vec::new();
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return (CodingPools::default(), refusals);
    };
    let Some(object) = value.as_object() else {
        return (CodingPools::default(), vec!["usages"]);
    };
    let pools = CodingPools {
        session: decode_pool(object.get("limit_5h"), "usages.limit_5h", &mut refusals),
        weekly: decode_pool(object.get("limit_7d"), "usages.limit_7d", &mut refusals),
        monthly: decode_pool(
            object.get("limit_month_total"),
            "usages.limit_month_total",
            &mut refusals,
        ),
        monthly_code: decode_pool(
            object.get("limit_month_code"),
            "usages.limit_month_code",
            &mut refusals,
        ),
    };
    (pools, refusals)
}

/// Response from `GetSubscriptionStats` — carries the monthly subscription
/// balance and the code-specific 7-day rate limit (CodexBar v0.45.2
/// `KimiSubscriptionStatsResponse`).
#[derive(Debug, Deserialize)]
struct SubscriptionStatsResponse {
    #[serde(rename = "subscriptionBalance")]
    subscription_balance: Option<SubscriptionBalance>,
    #[serde(rename = "ratelimitCode7d")]
    ratelimit_code_7d: Option<SubscriptionRateLimit>,
}

#[derive(Debug, Deserialize)]
struct SubscriptionBalance {
    feature: Option<String>,
    #[serde(rename = "type")]
    balance_type: Option<String>,
    #[serde(rename = "amountUsedRatio")]
    amount_used_ratio: Option<f64>,
    /// Kept as a loose value so that an unreadable share cannot cost the
    /// monthly window it describes.
    #[serde(rename = "kimiCodeUsedRatio")]
    kimi_code_used_ratio: Option<serde_json::Value>,
    #[serde(rename = "expireTime")]
    expire_time: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SubscriptionRateLimit {
    ratio: Option<f64>,
    enabled: Option<bool>,
    #[serde(rename = "resetTime")]
    reset_time: Option<String>,
}

/// Parse a JSON string OR number into an `i64`. Returns `None` on any other
/// shape (null, object, bool, non-numeric string). Matches CodexBar's
/// `string-or-number` tolerance: e.g. `"100"` and `100` both parse.
fn string_or_number(value: Option<&serde_json::Value>) -> Option<i64> {
    match value? {
        serde_json::Value::String(text) => text.trim().parse::<i64>().ok(),
        serde_json::Value::Number(number) => number.as_i64(),
        _ => None,
    }
}

/// Round to 2 decimal places (the consumer shows percent to 2dp; float noise
/// from a f64 multiply is undesirable).
fn round_2dp(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Pick the first non-empty `reset*` field per CodexBar's `resetTime` fallbacks.
fn pick_reset_field(detail: &KimiUsageDetail) -> Option<&str> {
    detail
        .reset_time
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            detail
                .reset_at
                .as_deref()
                .filter(|value| !value.trim().is_empty())
        })
        .or_else(|| {
            detail
                .reset_time_snake
                .as_deref()
                .filter(|value| !value.trim().is_empty())
        })
        .or_else(|| {
            detail
                .reset_at_snake
                .as_deref()
                .filter(|value| !value.trim().is_empty())
        })
}

/// Parse a `reset*` field as either an ISO8601/RFC3339 string or an epoch
/// (seconds or milliseconds — see zai/kimi epoch handling). Returns an
/// `..Z` UTC string on success.
fn parse_reset(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(epoch) = trimmed.parse::<f64>() {
        if epoch <= 0.0 {
            return None;
        }
        let secs = if epoch < 1e12 {
            epoch.round() as i64
        } else {
            (epoch / 1000.0).round() as i64
        };
        return env::epoch_to_iso8601(secs);
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.to_utc().format("%Y-%m-%dT%H:%M:%SZ").to_string());
    }
    chrono::DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.fZ")
        .or_else(|_| chrono::DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%SZ"))
        .ok()
        .map(|dt| dt.to_utc().format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// Build a `RateWindow` from a `KimiUsageDetail` (used/limit/remaining + reset).
/// Returns `None` when the detail has no parseable limit or neither a usable
/// used nor a usable remaining.
fn window_from_detail(detail: &KimiUsageDetail, window_minutes: Option<i64>) -> Option<RateWindow> {
    let used_percent = round_2dp(reliable_count_percent(detail)?);
    let resets_at = pick_reset_field(detail).and_then(parse_reset);
    Some(RateWindow {
        window_kind: None,
        used_percent,
        raw_used_percent: None,
        resets_at,
        window_minutes,
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    })
}

fn ratio_window(pool: &KimiRatioPool, minutes: Option<i64>) -> RateWindow {
    RateWindow {
        window_kind: None,
        used_percent: pool.used_ratio.unwrap_or_default().min(1.0) * 100.0,
        raw_used_percent: None,
        resets_at: pool.reset_time.as_deref().and_then(parse_reset),
        window_minutes: minutes,
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    }
}

/// A nonnegative used count remains reliable even above the limit. Only use
/// remaining as a fallback when it lies between zero and the total limit.
fn reliable_count_percent(detail: &KimiUsageDetail) -> Option<f64> {
    let limit = string_or_number(detail.limit.as_ref()).filter(|limit| *limit > 0)?;
    let used = string_or_number(detail.used.as_ref())
        .filter(|used| *used >= 0)
        .or_else(|| {
            string_or_number(detail.remaining.as_ref())
                .filter(|remaining| (0..=limit).contains(remaining))
                .map(|remaining| limit - remaining)
        })?;
    Some((used as f64 / limit as f64 * 100.0).clamp(0.0, 100.0))
}

fn reset_instant(value: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    // Published legacy resets omit fractions; compare the original clock values
    // so a 2.9-second separation cannot become a two-second match by truncation.
    chrono::DateTime::parse_from_rfc3339(value.trim())
        .ok()
        .map(|date| date.to_utc())
        .or_else(|| {
            chrono::DateTime::parse_from_rfc3339(&parse_reset(value)?)
                .ok()
                .map(|date| date.to_utc())
        })
}

/// Whether a period with this stated end is over at `now`.
///
/// `false` without a readable end: nothing then shows that the period is over.
pub(crate) fn has_ended(end: Option<&str>, now: DateTime<Utc>) -> bool {
    end.and_then(reset_instant).is_some_and(|end| end <= now)
}

/// The result when an ended month is the only limit Kimi states.
pub(crate) fn only_an_ended_month() -> FetchError {
    FetchError::NoQuotaReported(
        "the monthly limit Kimi states has ended, and it states no other limit".to_string(),
    )
}

fn resolved_ratio_window(
    pool: Option<&KimiRatioPool>,
    detail: Option<&KimiUsageDetail>,
    minutes: i64,
    count_window_minutes: Option<i64>,
) -> Option<RateWindow> {
    let pool = pool?;
    let window = ratio_window(pool, Some(minutes));
    if count_window_minutes == Some(minutes) {
        if let Some(detail) = detail {
            if let (Some(percent), Some(count_reset), Some(ratio_reset)) = (
                reliable_count_percent(detail),
                pick_reset_field(detail).and_then(reset_instant),
                pool.reset_time.as_deref().and_then(reset_instant),
            ) {
                if percent > window.used_percent
                    && (count_reset - ratio_reset).abs() <= chrono::Duration::seconds(2)
                {
                    let mut counter = window_from_detail(detail, count_window_minutes)?;
                    counter.used_percent = percent;
                    return Some(counter);
                }
            }
        }
    }
    Some(window)
}

/// Kimi Code's share of what the monthly total has consumed.
///
/// Kimi's own CLI shows `limit_month_code` as the "code" part of the monthly
/// row. A full slice never blocks calls by itself, so it must not become a
/// window: a router would stop at it.
///
/// Both arguments are used fractions of the same monthly limit and must come
/// from one reply. The web console names the same slice `kimiCodeUsedRatio`; it
/// is published under the usage endpoint's key so that a consumer reads one
/// shape whichever source supplied the total.
pub(crate) fn monthly_breakdown(
    total: Option<f64>,
    code: Option<f64>,
) -> Option<cortexkit_provider_usage::UsageBreakdown> {
    let total = total.filter(|ratio| ratio.is_finite() && *ratio > 0.0)?;
    let code = code.filter(|ratio| ratio.is_finite() && *ratio >= 0.0)?;
    Some(cortexkit_provider_usage::UsageBreakdown {
        as_of: None,
        window_started_at: None,
        rows: vec![cortexkit_provider_usage::BreakdownRow {
            key: "limit_month_code".to_string(),
            share_percent: Some(round_2dp((code / total).min(1.0) * 100.0)),
        }],
    })
}

/// Publish weekly usage in primary and five-hour usage in secondary, so
/// consumers keep the same slot identities whether readings are ratios or counts.
/// Optional malformed pools never discard sibling pools or count-based windows.
/// A month that ended at or before `now` is not published.
pub fn normalize_usage(body: &[u8], now: DateTime<Utc>) -> Result<Usage, FetchError> {
    normalize_with_pool_refusals(body, now).and_then(|(usage, _)| require_window(usage))
}

/// Refuse a reading without any window.
///
/// [`normalize_with_pool_refusals`] returns one only when the reply's single
/// limit was a month that has ended. The check is separate from it because a web
/// session may still add windows first.
fn require_window(usage: Usage) -> Result<Usage, FetchError> {
    if usage.primary.is_none() && usage.secondary.is_none() && usage.extra_rate_windows.is_none() {
        return Err(only_an_ended_month());
    }
    Ok(usage)
}

fn normalize_with_pool_refusals(
    body: &[u8],
    now: DateTime<Utc>,
) -> Result<(Usage, Vec<&'static str>), FetchError> {
    let response: KimiCodeApiResponse =
        crate::unread_keys::decode_reporting_unread(PROVIDER_NAME, body)
            .map_err(|e| FetchError::Decode(format!("kimi coding usage not decodable: {e}")))?;

    let mut unread = unread_pool_names(body);
    unread.extend(unread_limits(
        response.limits.as_deref().unwrap_or_default(),
    ));
    crate::unread_keys::report_unread(PROVIDER_NAME, unread);
    let (pools, refusals) = decode_pools(response.usages.as_ref());
    let weekly = response.usage.as_ref();
    let primary = resolved_ratio_window(
        pools.weekly.as_ref(),
        weekly,
        WEEKLY_MINUTES,
        Some(WEEKLY_MINUTES),
    )
    .or_else(|| {
        weekly
            .and_then(|detail| window_from_detail(detail, Some(WEEKLY_MINUTES)))
            .filter(|window| {
                window.used_percent > 0.0 || !omits_weekly_limit(response.usages.as_ref(), &pools)
            })
    });
    let rate_limit = response.limits.as_ref().and_then(|limits| limits.first());
    let detail = rate_limit.and_then(|limit| limit.detail.as_ref());
    // Responses without window metadata use the existing five-hour fallback.
    // Supplied but unsupported metadata cannot establish a duration to compare.
    let count_minutes = match rate_limit.and_then(|limit| limit.window.as_ref()) {
        None => Some(FIVE_HOUR_MINUTES),
        Some(value) => serde_json::from_value::<KimiWindow>(value.clone())
            .ok()
            .and_then(|window| window.duration_minutes()),
    };
    let secondary = resolved_ratio_window(
        pools.session.as_ref(),
        detail,
        FIVE_HOUR_MINUTES,
        count_minutes,
    )
    .or_else(|| detail.and_then(|detail| window_from_detail(detail, count_minutes)));
    let has_ended = |pool: &KimiRatioPool| has_ended(pool.reset_time.as_deref(), now);
    let live_month = pools.monthly.as_ref().filter(|pool| !has_ended(pool));
    let monthly = live_month.map(|pool| {
        let mut window = ratio_window(pool, None);
        // The wire key explicitly names a month, but states no duration in days.
        window.window_kind = Some(cortexkit_provider_usage::window_kind::MONTHLY.to_string());
        window.breakdown = monthly_breakdown(
            pool.used_ratio,
            pools
                .monthly_code
                .as_ref()
                .filter(|code| !has_ended(code))
                .and_then(|code| code.used_ratio),
        );
        crate::model::ExtraWindow {
            id: Some("kimi-monthly".to_string()),
            title: Some("Total usage".to_string()),
            window: Some(window),
        }
    });
    if primary.is_none() && pools.session.is_none() && pools.monthly.is_none() {
        return Err(FetchError::Decode(
            "kimi coding usage missing valid weekly window".to_string(),
        ));
    }
    Ok((
        Usage {
            unmetered_pools: None,
            primary,
            secondary,
            tertiary: None,
            extra_rate_windows: monthly.map(|window| vec![window]),
        },
        refusals,
    ))
}

/// Parse the `GetSubscriptionStats` response into extra windows (monthly
/// subscription balance + code-specific 7-day rate limit). Best-effort:
/// returns an empty vec on any parse failure or missing data.
///
/// CodexBar v0.45.2 `KimiUsageSnapshot.toUsageSnapshot()`:
/// - monthly: `subscriptionBalance.amountUsedRatio * 100`, guarded by
///   feature == nil || "FEATURE_OMNI" and type == nil || "SUBSCRIPTION",
///   and left out here once its stated end is at or before `now`
/// - code-7d: `ratelimitCode7d.ratio * 100`, guarded by enabled != false
fn parse_subscription_extras(body: &[u8], now: DateTime<Utc>) -> Vec<crate::model::ExtraWindow> {
    let response: SubscriptionStatsResponse = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let mut extras = Vec::new();

    if let Some(balance) = response.subscription_balance {
        let feature_ok = balance
            .feature
            .as_deref()
            .is_none_or(|f| f == "FEATURE_OMNI");
        let type_ok = balance
            .balance_type
            .as_deref()
            .is_none_or(|t| t == "SUBSCRIPTION");
        if feature_ok && type_ok && !has_ended(balance.expire_time.as_deref(), now) {
            if let Some(ratio) = balance.amount_used_ratio {
                if ratio.is_finite() {
                    let used_percent = (ratio * 100.0).clamp(0.0, 100.0);
                    let resets_at = balance.expire_time.as_deref().and_then(parse_reset);
                    extras.push(crate::model::ExtraWindow {
                        id: Some("kimi-monthly".to_string()),
                        title: Some("Monthly".to_string()),
                        window: Some(RateWindow {
                            // The same monthly total the usage endpoint names
                            // `limit_month_total`; no length in days is stated.
                            window_kind: Some(
                                cortexkit_provider_usage::window_kind::MONTHLY.to_string(),
                            ),
                            used_percent: round_2dp(used_percent),
                            raw_used_percent: None,
                            resets_at,
                            window_minutes: None,
                            used_count: None,
                            total_count: None,
                            regeneration: None,
                            breakdown: monthly_breakdown(
                                Some(ratio),
                                balance
                                    .kimi_code_used_ratio
                                    .as_ref()
                                    .and_then(serde_json::Value::as_f64),
                            ),
                            model_scope: Some(
                                cortexkit_provider_usage::model_scope::ALL.to_string(),
                            ),
                        }),
                    });
                }
            }
        }
    }

    if let Some(limit) = response.ratelimit_code_7d {
        if limit.enabled != Some(false) {
            if let Some(ratio) = limit.ratio {
                if ratio.is_finite() {
                    let used_percent = (ratio * 100.0).clamp(0.0, 100.0);
                    let resets_at = limit.reset_time.as_deref().and_then(parse_reset);
                    extras.push(crate::model::ExtraWindow {
                        id: Some("kimi-code-7d".to_string()),
                        title: Some("Code 7-day".to_string()),
                        window: Some(RateWindow {
                            window_kind: Some(
                                cortexkit_provider_usage::window_kind::WEEKLY.to_string(),
                            ),
                            used_percent: round_2dp(used_percent),
                            raw_used_percent: None,
                            resets_at,
                            window_minutes: Some(WEEKLY_MINUTES),
                            used_count: None,
                            total_count: None,
                            regeneration: None,
                            breakdown: None,
                            model_scope: Some(
                                cortexkit_provider_usage::model_scope::ALL.to_string(),
                            ),
                        }),
                    });
                }
            }
        }
    }

    extras
}

/// Merge subscription-stats extras into a `Usage` value.
fn merge_extras(usage: &mut Usage, extras: Vec<crate::model::ExtraWindow>) {
    if extras.is_empty() {
        return;
    }
    match usage.extra_rate_windows {
        Some(ref mut existing) => {
            // Coding pools are authoritative; web enrichment may supply the same
            // monthly id and must not duplicate or replace that reading.
            for extra in extras {
                if !existing.iter().any(|window| window.id == extra.id) {
                    existing.push(extra);
                }
            }
        }
        None => usage.extra_rate_windows = Some(extras),
    }
}

fn canonical_account_id(account_id: Option<String>) -> Option<String> {
    account_id
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn usage_request(url: &str, bearer: &str) -> JsonRequest {
    JsonRequest::get(url)
        .timeout(REQUEST_TIMEOUT)
        .bearer(bearer)
        .header(Header::new("Accept", "application/json"))
}

fn subscription_stats_request(url: &str, web_token: &str) -> JsonRequest {
    JsonRequest::post_json(url, b"{}".to_vec())
        .timeout(REQUEST_TIMEOUT)
        .bearer(web_token)
        .header(Header::new("Content-Type", "application/json"))
        .header(Header::new("Accept", "application/json"))
        .header(Header::new("Cookie", format!("kimi-auth={web_token}")))
        .header(Header::new("Origin", "https://www.kimi.com"))
        .header(Header::new("Referer", "https://www.kimi.com/code/console"))
}

/// Which `cookie:kimi.com` deposit goes with a coding credential.
#[derive(Debug, PartialEq, Eq)]
enum WebLogin<'a> {
    None,
    One(&'a str),
    /// Several are stored and none has the coding credential's own name.
    Unclear,
}

/// The web login to read beside `coding_id` (`None` for an environment key).
///
/// The web deposit does not verify which membership it belongs to. Another
/// membership's total would make the coding plan look full or free, so a web
/// login counts only when it is the only one or when the deposit names match.
fn web_cookie_deposit<'a>(snapshot: &'a ScopedSnapshot, coding_id: Option<&str>) -> WebLogin<'a> {
    let logins: Vec<&str> = snapshot
        .rows
        .iter()
        .map(|row| row.credential_id.as_str())
        .filter(|id| crate::vault_handles::handle_id_names_family(id, WEB_COOKIE_FAMILY))
        .collect();
    match logins[..] {
        [] => return WebLogin::None,
        [only] => return WebLogin::One(only),
        _ => {}
    }
    let coding_name = coding_id.and_then(|id| {
        [
            CHINA_PLAN_FAMILY,
            OAUTH_FAMILY,
            "apikey:kimi-for-coding",
            PROVIDER_NAME,
        ]
        .into_iter()
        .find_map(|family| id.strip_prefix(family)?.strip_prefix(':'))
    });
    logins
        .into_iter()
        .find(|id| {
            let name = id
                .strip_prefix(WEB_COOKIE_FAMILY)
                .and_then(|rest| rest.strip_prefix(':'));
            name.is_some() && name == coding_name
        })
        .map_or(WebLogin::Unclear, WebLogin::One)
}

/// The `kimi-auth` value in a deposited `Cookie:` header.
fn kimi_auth_token(header: &str) -> Option<String> {
    crate::cookie_jar::CookieJar::from_header(header)
        .cookies
        .into_iter()
        .find(|cookie| cookie.name == "kimi-auth" && !cookie.value.is_empty())
        .map(|cookie| cookie.value)
}

/// The kimi-for-coding usage provider.
pub struct KimiForCodingProvider {
    http: reqwest::Client,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    usage_url: String,
    stats_url: String,
    pool_refusals: Mutex<HashMap<String, Vec<&'static str>>>,
    /// Whether the log already says that the web login is unclear.
    unclear_login_logged: AtomicBool,
}

impl KimiForCodingProvider {
    pub fn new() -> Self {
        Self::new_with_handle_loader(None, Arc::new(VaultHandleLoader::default()))
    }

    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            http: crate::http::provider_client(),
            credential_source,
            handle_loader,
            usage_url: USAGE_URL.to_string(),
            stats_url: SUBSCRIPTION_STATS_URL.to_string(),
            pool_refusals: Mutex::new(HashMap::new()),
            unclear_login_logged: AtomicBool::new(false),
        }
    }

    fn update_pool_refusals(&self, handle_id: &str, current: &[&'static str]) -> bool {
        let mut refusals = self
            .pool_refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = refusals
            .get(handle_id)
            .map(Vec::as_slice)
            .unwrap_or_default();
        if previous == current {
            return false;
        }
        if current.is_empty() {
            refusals.remove(handle_id);
        } else {
            refusals.insert(handle_id.to_string(), current.to_vec());
        }
        true
    }

    fn normalize_for_handle(&self, handle_id: &str, body: &[u8]) -> Result<Usage, FetchError> {
        let (usage, refusals) = normalize_with_pool_refusals(body, Utc::now())?;
        if self.update_pool_refusals(handle_id, &refusals) {
            for field in refusals {
                eprintln!("{} warning: kimi-for-coding optional pool unreadable ({handle_id}): {field}; pool skipped", crate::LOG_TAG);
            }
        }
        Ok(usage)
    }

    /// The web console session token, when a `cookie:kimi.com` deposit holds one.
    ///
    /// The subscription extras come from the web console, which authenticates with
    /// a web session rather than with the coding API key that serves the usage
    /// endpoint. They are two separate credentials for two separate surfaces, and
    /// the key is not accepted by the console -- so sending it there produces a
    /// rejection on every fetch, and the extras it was meant to collect never
    /// arrive.
    ///
    /// The deposit is looked up in the snapshot the handle loader already holds
    /// and read by id, so it never becomes a slot of its own. Returning `None`
    /// when no deposit exists is what keeps the failure legible: the enrichment
    /// is skipped rather than attempted and swallowed, so a host without a Kimi
    /// web login does no console request at all.
    async fn web_enrichment_token(&self, handle: &CredentialHandle) -> Option<String> {
        let source = self.credential_source.as_ref()?;
        let snapshot = self.handle_loader.snapshot()?;
        let id = match web_cookie_deposit(&snapshot, handle.vault_credential_id()) {
            WebLogin::One(id) => id,
            WebLogin::None => return None,
            WebLogin::Unclear => {
                if !self.unclear_login_logged.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "{} warning: kimi-for-coding: several {WEB_COOKIE_FAMILY} logins are \
                         stored and none has the coding credential's name; their extra limits are left out",
                        crate::LOG_TAG
                    );
                }
                return None;
            }
        };
        let mut credential = source
            .get_scoped(id, crate::credential_source::VAULT_READ_MIN_TTL_MS)
            .await
            .ok()?;
        let header = crate::credential_source::take_utf8_payload(&mut credential.payload).ok()?;
        kimi_auth_token(&header)
    }

    /// Fetch the optional subscription extras, fold them in, and refuse a
    /// reading that then has no window at all.
    ///
    /// Best-effort by design: the usage windows are already resolved by the time
    /// this runs, and a console that is unreachable, logged out, or slow must not
    /// turn a good fetch into a degraded entry. The cost of skipping is two extra
    /// windows a consumer treats as optional; the cost of failing would be the
    /// provider's whole capacity signal.
    async fn with_subscription_extras(
        &self,
        handle: &CredentialHandle,
        mut usage: Usage,
        started: Instant,
    ) -> Result<Usage, FetchError> {
        let extras = optional_within_fetch(started, async {
            let web_token = self.web_enrichment_token(handle).await?;
            let stats_body = subscription_stats_request(&self.stats_url, &web_token)
                .send(&self.http)
                .await
                .ok()?;
            Some(parse_subscription_extras(&stats_body, Utc::now()))
        })
        .await
        .flatten();
        if let Some(extras) = extras {
            merge_extras(&mut usage, extras);
        }
        require_window(usage)
    }

    async fn fetch_local_bearer(&self, bearer: &str) -> FetchAttempt {
        let started = Instant::now();
        let handle = CredentialHandle::implicit();
        let result = usage_request(&self.usage_url, bearer)
            .send(&self.http)
            .await
            .and_then(|body| self.normalize_for_handle(handle.stable_id(), &body));
        let result = match result {
            Ok(usage) => self.with_subscription_extras(&handle, usage, started).await,
            Err(error) => Err(error),
        };
        match result {
            Ok(usage) => {
                FetchAttempt::success(Some(AccountObservation::new(None, None)), "api", usage)
            }
            Err(error) => FetchAttempt::failure(None, None, error),
        }
    }

    async fn fetch_vault(&self, handle: &CredentialHandle) -> FetchAttempt {
        let started = Instant::now();
        let Some(credential_source) = self.credential_source.as_ref() else {
            return FetchAttempt::unverified_vault_failure(
                crate::credential_source::VaultGetError::Permanent,
            );
        };
        let mut credential = match crate::credential_source::get_vault_credential(
            credential_source,
            handle,
            crate::credential_source::VAULT_READ_MIN_TTL_MS,
        )
        .await
        {
            Ok(credential) => credential,
            Err(error) => return FetchAttempt::unverified_vault_failure(error),
        };
        let record_version = credential.record_version;
        let account_info = credential.account_info();
        let sign_in = handle
            .vault_credential_id()
            .filter(|id| crate::vault_handles::handle_id_names_family(id, OAUTH_FAMILY));
        let account_id = if let Some(id) = sign_in {
            // A listing newer than the served token may name a replacement sign-in.
            self.handle_loader
                .listed_row(id)
                .filter(|row| row.record_version <= record_version)
                .and_then(|row| row.account_id)
        } else {
            credential.account_id.clone()
        };
        let observed = Some(AccountObservation::new(
            canonical_account_id(account_id),
            Some(record_version),
        ));
        let bearer = match crate::credential_source::take_utf8_payload(&mut credential.payload) {
            Ok(value) => value,
            Err(error) => return FetchAttempt::failure(observed, None, error),
        };

        let request = if sign_in.is_some() {
            JsonRequest::get(&self.usage_url)
                .timeout(REQUEST_TIMEOUT)
                .bearer(&bearer)
        } else {
            usage_request(&self.usage_url, &bearer)
        };
        let result = request
            .send_provider_status_first(&self.http, PROVIDER_NAME)
            .await
            .map(|response| response.body)
            .and_then(|body| self.normalize_for_handle(handle.stable_id(), &body));
        if let Err(error) = &result {
            crate::credential_source::report_vault_auth_failure(
                self.credential_source.as_ref(),
                handle,
                record_version,
                error,
            );
        }
        let result = match result {
            Ok(usage) => self.with_subscription_extras(handle, usage, started).await,
            Err(error) => Err(error),
        };
        match result {
            Ok(usage) => {
                FetchAttempt::success(observed, "vault", usage).with_account_info(account_info)
            }
            Err(error) => FetchAttempt::failure(observed, Some("vault".to_string()), error),
        }
    }
}

impl Default for KimiForCodingProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl UsageProvider for KimiForCodingProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
        // An environment key cannot identify its owner, so it may be a second
        // credential for the account already read by a vault sign-in.
        if self.credential_source.is_some() {
            let vault = self.handle_loader.kimi_for_coding_handles()?;
            if !vault.is_empty() {
                return Ok(vault);
            }
        }
        Ok(vec![CredentialHandle::implicit()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.is_vault() {
            return self.fetch_vault(handle).await;
        }

        // Implicit-local lane: `KIMI_CODE_API_KEY` (CodexBar
        // `KimiSettingsReader.swift:4`).
        let api_key = match crate::env::first_env(&[ENV_API_KEY]) {
            Some(key) => key,
            None => {
                return FetchAttempt::failure(
                    None,
                    None,
                    FetchError::NoSession(format!("{ENV_API_KEY} is not set")),
                );
            }
        };
        self.fetch_local_bearer(&api_key).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use crate::credential_source::testkit::{credential, fixed_read as source};
    use crate::credential_source::{VaultCredential, VaultGetError};
    use crate::provider::CredentialResolution;

    fn at(time: &str) -> DateTime<Utc> {
        time.parse().unwrap()
    }

    /// Read at a moment when no month in these fixtures has ended.
    fn normalize_usage(body: &[u8]) -> Result<Usage, FetchError> {
        super::normalize_usage(body, at("2026-06-22T12:00:00Z"))
    }

    fn parse_subscription_extras(body: &[u8]) -> Vec<crate::model::ExtraWindow> {
        super::parse_subscription_extras(body, at("2026-06-22T12:00:00Z"))
    }

    fn test_provider(
        source: Arc<dyn CredentialSource>,
        usage_url: String,
    ) -> KimiForCodingProvider {
        let mut provider = KimiForCodingProvider::new_with_handle_loader(
            Some(source),
            Arc::new(VaultHandleLoader::default()),
        );
        provider.usage_url = usage_url;
        provider
    }

    /// Serve one request and hand back what was sent, at this provider's path.
    ///
    /// Wraps the shared helper so the URL keeps the shape this provider
    /// builds against. The shared reader is used because a single socket read
    /// returns one TCP segment rather than the whole request, which makes any
    /// assertion about what was NOT sent pass without reading it.
    async fn serve_once(status: u16, body: Vec<u8>) -> (String, tokio::task::JoinHandle<String>) {
        let (base, task) = crate::loopback::serve_once(status, body).await;
        (format!("{base}/usages"), task)
    }

    #[test]
    fn normalizes_full_shape_with_string_numerics_and_reset_time() {
        // Exact live shape (CodexBar fixture): `usage.limit`/`used`/`remaining`
        // are JSON strings; `resetTime` is the camelCase reset field.
        let body = br#"{
            "usage": {
                "limit": "100",
                "used": "25",
                "remaining": "75",
                "resetTime": "2026-07-01T12:00:00Z"
            },
            "limits": []
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-07-01T12:00:00Z"));
        assert_eq!(primary.window_minutes, Some(10_080));
        assert!(usage.secondary.is_none());
    }

    // CodexBar 8ab81e2eb, Tests/CodexBarTests/KimiRatioPoolTests.swift,
    // `ratio weekly and session retain established lane ordering`. The fixture
    // places weekly usage in primary and session usage in secondary without counts.
    const RATIO_LANES: &[u8] = br#"{"usages": {
        "limit_7d": {"used_ratio": 0.125, "reset_time": "2026-09-20T00:00:00Z"},
        "limit_5h": {"used_ratio": 0.625}
    }}"#;

    // CodexBar 8ab81e2eb, Tests/CodexBarTests/KimiContradictoryUsageTests.swift,
    // exact quota response from #4306, without credentials or account identifiers.
    // The session counter is exhausted while its matching ratio is zero, and
    // monthly usage is independent of both.
    const CONTRADICTORY_POOLS: &[u8] = br#"{
        "limits": [{ "window": { "duration": 300, "timeUnit": "TIME_UNIT_MINUTE" },
            "detail": { "limit": "100", "used": "100", "resetTime": "2026-10-06T13:23:46.915474Z" } }],
        "usages": {
            "limit_5h": { "used_ratio": 0, "reset_time": "2026-10-06T13:23:46Z" },
            "limit_month_total": { "used_ratio": 0.5531, "reset_time": "2026-10-22T14:26:29Z" },
            "limit_month_code": { "used_ratio": 0, "reset_time": "2026-10-22T14:26:29Z" }
        }
    }"#;

    fn mixed_weekly(counter_reset: &str, ratio_reset: &str, ratio: f64) -> Vec<u8> {
        // Based on the matching-nonzero fixture in KimiRatioPoolTests.swift
        // at CodexBar 8ab81e2eb. Vary the resets to distinguish matching clocks
        // within two seconds from unrelated reset periods.
        serde_json::to_vec(&serde_json::json!({
            "usage": {"limit": "100", "used": "19", "resetTime": counter_reset},
            "usages": {"limit_7d": {"used_ratio": ratio, "reset_time": ratio_reset}}
        }))
        .unwrap()
    }

    #[test]
    fn weekly_ratio_pool_decodes_upstream_fixture_in_primary() {
        let usage = normalize_usage(RATIO_LANES).unwrap();
        let weekly = usage.primary.unwrap();
        assert_eq!(weekly.used_percent, 12.5);
        assert_eq!(weekly.window_minutes, Some(WEEKLY_MINUTES));
        assert_eq!(weekly.window_kind, None);
        assert_eq!(weekly.resets_at.as_deref(), Some("2026-09-20T00:00:00Z"));
    }

    #[test]
    fn session_ratio_pool_decodes_upstream_fixture_in_secondary() {
        let usage = normalize_usage(RATIO_LANES).unwrap();
        let session = usage.secondary.unwrap();
        assert_eq!(session.used_percent, 62.5);
        assert_eq!(session.window_minutes, Some(FIVE_HOUR_MINUTES));
        assert_eq!(session.window_kind, None);
        assert_eq!(session.resets_at, None);
        assert!(usage.extra_rate_windows.is_none());
    }

    #[test]
    fn monthly_ratio_pool_decodes_upstream_fixture() {
        let usage = normalize_usage(CONTRADICTORY_POOLS).unwrap();
        let extras = usage.extra_rate_windows.unwrap();
        assert_eq!(extras.len(), 1);
        let monthly = &extras[0];
        assert_eq!(monthly.id.as_deref(), Some("kimi-monthly"));
        assert_eq!(monthly.title.as_deref(), Some("Total usage"));
        let window = monthly.window.as_ref().unwrap();
        assert!((window.used_percent - 55.31).abs() < 0.00001);
        assert_eq!(window.resets_at.as_deref(), Some("2026-10-22T14:26:29Z"));
        assert_eq!(window.window_kind.as_deref(), Some("monthly"));
        assert_eq!(window.window_minutes, None);
    }

    #[test]
    fn same_duration_resets_one_second_apart_publish_higher_counter() {
        let body = mixed_weekly("2026-09-19T16:45:59Z", "2026-09-19T16:45:58Z", 0.1869);
        let primary = normalize_usage(&body).unwrap().primary.unwrap();
        assert_eq!(primary.used_percent, 19.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-09-19T16:45:59Z"));
    }

    #[test]
    fn same_duration_resets_three_seconds_apart_do_not_merge() {
        // Fractional clocks must also remain distinct just beyond two seconds.
        for reset in ["2026-09-19T16:46:02Z", "2026-09-19T16:46:01.001Z"] {
            let body = mixed_weekly(reset, "2026-09-19T16:45:59Z", 0.1);
            let primary = normalize_usage(&body).unwrap().primary.unwrap();
            assert_eq!(
                primary.used_percent, 10.0,
                "different reset periods must retain the ratio"
            );
            assert_eq!(primary.resets_at.as_deref(), Some("2026-09-19T16:45:59Z"));
            let decoded: KimiCodeApiResponse = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                window_from_detail(decoded.usage.as_ref().unwrap(), Some(WEEKLY_MINUTES))
                    .unwrap()
                    .used_percent,
                19.0
            );
        }
    }

    #[test]
    fn reset_tolerance_includes_exactly_two_seconds() {
        let body = mixed_weekly("2026-09-19T16:46:01Z", "2026-09-19T16:45:59Z", 0.1);
        assert_eq!(
            normalize_usage(&body)
                .unwrap()
                .primary
                .unwrap()
                .used_percent,
            19.0
        );
    }

    #[test]
    fn different_duration_does_not_merge_session_counter() {
        let body = br#"{
            "usage": {"limit": "100", "used": "19"},
            "limits": [{"window": {"duration": 120, "timeUnit": "TIME_UNIT_MINUTE"},
                "detail": {"limit": "100", "used": "80", "resetTime": "2026-09-19T14:45:59Z"}}],
            "usages": {"limit_5h": {"used_ratio": 0.1, "reset_time": "2026-09-19T14:45:59Z"}}
        }"#;
        let usage = normalize_usage(body).unwrap();
        assert_eq!(usage.primary.unwrap().used_percent, 19.0);
        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 10.0);
        assert_eq!(secondary.window_minutes, Some(300));
    }

    /// Kimi's page shows no weekly limit for such a plan, while the old counter
    /// still says 0% with a reset of its own.
    #[test]
    fn a_zero_counter_is_no_weekly_window_when_the_plan_lists_none() {
        let body = |used: u32, usages: &str| {
            format!(
                r#"{{"usage": {{"limit": "100", "used": "{used}", "remaining": "{}",
                    "resetTime": "2026-12-24T18:08:28Z"}}, "usages": {usages}}}"#,
                100 - used
            )
        };
        let weekly = |used, usages| {
            normalize_usage(body(used, usages).as_bytes())
                .unwrap()
                .primary
        };
        const MONTH: &str = r#"{"limit_month_total": {"used_ratio": 0.7337}}"#;
        const MONTH_AND_NULL_WEEK: &str =
            r#"{"limit_7d": null, "limit_month_total": {"used_ratio": 0.7337}}"#;
        const FIVE_HOURS: &str = r#"{"limit_5h": {"used_ratio": 0.31}}"#;
        for usages in [MONTH, MONTH_AND_NULL_WEEK, FIVE_HOURS] {
            assert!(weekly(0, usages).is_none(), "{usages}");
            assert_eq!(weekly(19, usages).unwrap().used_percent, 19.0, "{usages}");
        }
        // A plan that has a weekly limit keeps it at 0%, and so does a reply
        // that doesn't say which limits the plan has.
        const WEEK: &str = r#"{"limit_7d": {"used_ratio": 0.0}}"#;
        const UNREADABLE_WEEK: &str =
            r#"{"limit_7d": "none", "limit_month_total": {"used_ratio": 0.7337}}"#;
        for usages in [WEEK, UNREADABLE_WEEK, "{}", "null"] {
            assert_eq!(weekly(0, usages).unwrap().used_percent, 0.0, "{usages}");
        }
    }

    #[test]
    fn unparseable_reset_does_not_merge_counter() {
        for (counter_reset, ratio_reset) in [
            ("invalid", "2026-09-19T16:45:59Z"),
            ("2026-09-19T16:45:59Z", "invalid"),
        ] {
            let body = mixed_weekly(counter_reset, ratio_reset, 0.1);
            assert_eq!(
                normalize_usage(&body)
                    .unwrap()
                    .primary
                    .unwrap()
                    .used_percent,
                10.0
            );
        }
    }

    #[test]
    fn ratio_higher_than_counter_stays_authoritative() {
        let body = mixed_weekly("2026-09-19T16:45:59Z", "2026-09-19T16:45:58Z", 0.5);
        let primary = normalize_usage(&body).unwrap().primary.unwrap();
        assert_eq!(
            primary.used_percent, 50.0,
            "higher ratio must not be replaced by the counter"
        );
        assert_eq!(primary.resets_at.as_deref(), Some("2026-09-19T16:45:58Z"));
    }

    #[test]
    fn monthly_pool_does_not_suppress_weekly_or_session_correction() {
        // Weekly fixture from KimiRatioPoolTests.swift at CodexBar 8ab81e2eb:
        // monthly usage must not suppress the higher matching weekly counter.
        let weekly = normalize_usage(
            br#"{
            "usage":{"limit":"100","used":"19","resetTime":"2026-09-19T16:45:59Z"},
            "usages":{"limit_7d":{"used_ratio":0,"reset_time":"2026-09-19T16:45:59Z"},
                      "limit_month_total":{"used_ratio":0.0313}}
        }"#,
        )
        .unwrap();
        assert_eq!(weekly.primary.unwrap().used_percent, 19.0);
        let session = normalize_usage(CONTRADICTORY_POOLS).unwrap();
        assert!(session.primary.is_none());
        assert_eq!(session.secondary.unwrap().used_percent, 100.0);
    }

    #[test]
    fn monthly_pool_publishes_separately_without_weekly_or_session() {
        // Monthly-only fixture from KimiRatioPoolTests.swift at CodexBar 8ab81e2eb:
        // no weekly or session reading exists to fill those slots.
        let usage =
            normalize_usage(br#"{"usages":{"limit_month_total":{"used_ratio":1.05}}}"#).unwrap();
        assert!(
            usage.primary.is_none(),
            "monthly pool must not become the weekly primary"
        );
        assert!(usage.secondary.is_none());
        assert!(usage.tertiary.is_none());
        let extras = usage.extra_rate_windows.unwrap();
        assert_eq!(extras.len(), 1);
        assert_eq!(extras[0].id.as_deref(), Some("kimi-monthly"));
        assert_eq!(extras[0].window.as_ref().unwrap().used_percent, 100.0);
    }

    #[test]
    fn no_usages_retains_complete_legacy_fixture() {
        // Extend the existing string-valued weekly counter fixture with the
        // first limits entry, and pin every published field without ratio pools.
        let usage = normalize_usage(br#"{
            "usage": {"limit":"100","used":"25","remaining":"75","resetTime":"2026-07-01T12:00:00Z"},
            "limits": [{"detail":{"limit":"200","used":"50","resetTime":"2026-07-01T13:00:00Z"}}]
        }"#).unwrap();
        let expected_window = |minutes, reset: &str| RateWindow {
            window_kind: None,
            used_percent: 25.0,
            raw_used_percent: None,
            resets_at: Some(reset.to_string()),
            window_minutes: Some(minutes),
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
        };
        let expected = Usage {
            unmetered_pools: None,
            primary: Some(expected_window(WEEKLY_MINUTES, "2026-07-01T12:00:00Z")),
            secondary: Some(expected_window(FIVE_HOUR_MINUTES, "2026-07-01T13:00:00Z")),
            tertiary: None,
            extra_rate_windows: None,
        };
        assert_eq!(
            serde_json::to_value(usage).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        // Use beyond the limit is a full window, also without pools.
        assert_eq!(
            normalize_usage(br#"{"usage":{"limit":3,"used":4}}"#)
                .unwrap()
                .primary
                .unwrap()
                .used_percent,
            100.0
        );
    }

    #[test]
    fn the_code_part_of_the_monthly_total_is_a_breakdown_and_never_a_window() {
        let monthly = |body: &str| {
            let extras = normalize_usage(body.as_bytes())
                .unwrap()
                .extra_rate_windows
                .unwrap();
            assert_eq!(extras.len(), 1, "a router reads every window as a limit");
            extras.into_iter().next().unwrap().window.unwrap()
        };
        let window = monthly(
            r#"{"usages":{"limit_month_total":{"used_ratio":0.4},"limit_month_code":{"used_ratio":0.3}}}"#,
        );
        assert_eq!(window.used_percent, 40.0);
        let rows = window.breakdown.unwrap().rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "limit_month_code");
        assert_eq!(rows[0].share_percent, Some(75.0));

        for body in [
            r#"{"usages":{"limit_month_total":{"used_ratio":0},"limit_month_code":{"used_ratio":0}}}"#,
            r#"{"usages":{"limit_month_total":{"used_ratio":0.4}}}"#,
            r#"{"usages":{"limit_month_total":{"used_ratio":0.4},"limit_month_code":{"used_ratio":"x"}}}"#,
        ] {
            assert_eq!(monthly(body).breakdown, None, "{body}");
        }
    }

    #[test]
    fn limits_after_the_first_are_reported_with_their_length() {
        let body = br#"{"usage":{"limit":"100","used":"3"},"limits":[
            {"window":{"duration":300,"timeUnit":"TIME_UNIT_MINUTE"},"detail":{"limit":"100","used":"9"}},
            {"window":{"duration":31,"timeUnit":"TIME_UNIT_DAY"},"detail":{"limit":"100","used":"100"}},
            {"window":{"duration":1,"timeUnit":"TIME_UNIT_MONTH"}}]}"#;
        normalize_usage(body).unwrap();
        for name in ["limits[1] (44640 minutes)", "limits[2] (unknown length)"] {
            assert!(
                crate::unread_keys::was_reported(PROVIDER_NAME, name),
                "{name}"
            );
        }
        assert!(!crate::unread_keys::was_reported(
            PROVIDER_NAME,
            "limits[0] (300 minutes)"
        ));
    }

    #[test]
    fn a_new_pool_name_is_reported_and_known_names_are_not() {
        let body = br#"{"usage":{"limit":"100","used":"3"},
            "usages":{"limit_5h":{"used_ratio":0.1},"limit_7d":{"used_ratio":0.03},
                "limit_month_total":null,"limit_cycle_probe":{"used_ratio":1.0}}}"#;
        assert_eq!(unread_pool_names(body), ["usages.limit_cycle_probe"]);
        normalize_usage(body).unwrap();
        assert!(crate::unread_keys::was_reported(
            PROVIDER_NAME,
            "usages.limit_cycle_probe"
        ));
    }

    #[test]
    fn malformed_pool_is_skipped_without_discarding_windows() {
        let base = serde_json::json!({
            "usage": {"limit": "100", "used": "25"},
            "usages": {
                "limit_5h": {"used_ratio": 0.625},
                "limit_7d": {"used_ratio": 0.125},
                "limit_month_total": {"used_ratio": 0.42}
            }
        });
        for field in ["limit_5h", "limit_7d", "limit_month_total"] {
            for malformed in [
                serde_json::json!(false),
                serde_json::json!({"used_ratio":"bad"}),
                serde_json::json!({"used_ratio":-0.5}),
                serde_json::json!({"used_ratio":0.2, "reset_time":{}}),
                serde_json::json!({}),
            ] {
                let mut body = base.clone();
                body["usages"][field] = malformed;
                let (usage, refusals) =
                    normalize_with_pool_refusals(&serde_json::to_vec(&body).unwrap(), Utc::now())
                        .unwrap();
                assert_eq!(
                    refusals,
                    vec![match field {
                        "limit_5h" => "usages.limit_5h",
                        "limit_7d" => "usages.limit_7d",
                        _ => "usages.limit_month_total",
                    }]
                );
                assert_eq!(
                    usage.primary.unwrap().used_percent,
                    if field == "limit_7d" { 25.0 } else { 12.5 }
                );
                assert_eq!(usage.secondary.is_some(), field != "limit_5h");
                assert_eq!(
                    usage.extra_rate_windows.is_some(),
                    field != "limit_month_total"
                );
            }
        }
        for usages in [
            serde_json::json!(null),
            serde_json::json!("bad"),
            serde_json::json!({}),
        ] {
            let mut body = base.clone();
            body["usages"] = usages;
            assert_eq!(
                normalize_usage(&serde_json::to_vec(&body).unwrap())
                    .unwrap()
                    .primary
                    .unwrap()
                    .used_percent,
                25.0
            );
        }
    }

    #[test]
    fn legacy_limit_window_uses_stated_duration_and_units() {
        for (duration, unit, expected) in [
            (120, "TIME_UNIT_MINUTE", Some(120)),
            (5, "TIME_UNIT_HOUR", Some(300)),
            (1, "TIME_UNIT_DAY", Some(1440)),
            (0, "TIME_UNIT_MINUTE", None),
            (300, "TIME_UNIT_UNKNOWN", None),
            (i64::MAX, "TIME_UNIT_DAY", None),
        ] {
            let body = serde_json::json!({
                "usage": {"limit": 100, "used": 25},
                "limits": [{"window":{"duration":duration,"timeUnit":unit},
                    "detail":{"limit":100,"used":50}}]
            });
            let secondary = normalize_usage(&serde_json::to_vec(&body).unwrap())
                .unwrap()
                .secondary
                .unwrap();
            assert_eq!(secondary.used_percent, 50.0);
            assert_eq!(secondary.window_minutes, expected);
        }
    }

    #[test]
    fn unreliable_counter_does_not_override_ratio_and_overage_is_clamped() {
        for (counts, expected) in [
            (serde_json::json!({"used":-1}), 10.0),
            (serde_json::json!({"remaining":-1}), 10.0),
            (serde_json::json!({"remaining":101}), 10.0),
            (serde_json::json!({"used":150}), 100.0),
            (serde_json::json!({"used":-1,"remaining":20}), 80.0),
        ] {
            let mut body: serde_json::Value = serde_json::from_slice(&mixed_weekly(
                "2026-09-19T16:45:59Z",
                "2026-09-19T16:45:59Z",
                0.1,
            ))
            .unwrap();
            body["usage"].as_object_mut().unwrap().remove("used");
            body["usage"]
                .as_object_mut()
                .unwrap()
                .extend(counts.as_object().unwrap().clone());
            assert_eq!(
                normalize_usage(&serde_json::to_vec(&body).unwrap())
                    .unwrap()
                    .primary
                    .unwrap()
                    .used_percent,
                expected
            );
        }
    }

    /// The counters alone follow the same rule: a number below zero is no reading,
    /// and use beyond the limit is a full window.
    #[test]
    fn a_counter_without_a_ratio_is_never_outside_the_range() {
        let percent = |counts: &str| {
            let body = format!(r#"{{"usage":{{"limit":100,{counts}}}}}"#);
            normalize_usage(body.as_bytes()).map(|usage| usage.primary.unwrap().used_percent)
        };
        assert_eq!(percent(r#""used":-1,"remaining":20"#).unwrap(), 80.0);
        assert_eq!(percent(r#""used":150"#).unwrap(), 100.0);
        for unusable in [
            r#""used":-1"#,
            r#""remaining":101"#,
            r#""remaining":-9223372036854775808"#,
        ] {
            let error = percent(unusable).unwrap_err();
            assert_eq!(error.error_class(), "decode_failed", "{unusable}");
        }
    }

    #[test]
    fn equal_readings_keep_ratio_reset_metadata() {
        let body = mixed_weekly("2026-09-19T16:45:59Z", "2026-09-19T16:45:58Z", 0.19);
        let primary = normalize_usage(&body).unwrap().primary.unwrap();
        assert_eq!(primary.used_percent, 19.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-09-19T16:45:58Z"));
    }

    #[test]
    fn web_enrichment_cannot_duplicate_or_replace_coding_monthly_pool() {
        let mut usage = normalize_usage(CONTRADICTORY_POOLS).unwrap();
        merge_extras(
            &mut usage,
            parse_subscription_extras(
                br#"{
            "subscriptionBalance":{"amountUsedRatio":0.99},
            "ratelimitCode7d":{"ratio":0.2}
        }"#,
            ),
        );
        let extras = usage.extra_rate_windows.unwrap();
        assert_eq!(extras.len(), 2);
        assert_eq!(extras[0].id.as_deref(), Some("kimi-monthly"));
        assert!((extras[0].window.as_ref().unwrap().used_percent - 55.31).abs() < 0.00001);
        assert_eq!(extras[1].id.as_deref(), Some("kimi-code-7d"));
    }

    /// The one `kimi-monthly` window of a web console reply holding `balance`.
    fn web_monthly(balance: &str) -> RateWindow {
        let extras =
            parse_subscription_extras(format!(r#"{{"subscriptionBalance":{balance}}}"#).as_bytes());
        let ids: Vec<_> = extras
            .iter()
            .filter_map(|extra| extra.id.as_deref())
            .collect();
        assert_eq!(ids, ["kimi-monthly"], "{balance}");
        extras.into_iter().next().unwrap().window.unwrap()
    }

    #[test]
    fn the_web_monthly_window_names_its_period() {
        let window = web_monthly(r#"{"amountUsedRatio":0.5761}"#);
        assert_eq!(window.window_kind.as_deref(), Some("monthly"));
        assert_eq!(window.window_minutes, None);
    }

    /// The ratios are those of CodexBar v0.88.0
    /// `Tests/CodexBarTests/KimiMonthlyBreakdownTests.swift`, which states the
    /// same reading once in each source's form.
    #[test]
    fn the_web_code_share_has_the_api_form_and_is_never_a_window() {
        let web = web_monthly(
            r#"{"feature":"FEATURE_OMNI","type":"SUBSCRIPTION","amountUsedRatio":0.5761,"kimiCodeUsedRatio":0.0426,"expireTime":"2026-10-22T00:00:00Z"}"#,
        );
        assert_eq!(web.used_percent, 57.61);
        let breakdown = web.breakdown.expect("Kimi Code share");
        assert_eq!(breakdown.rows.len(), 1);
        assert_eq!(breakdown.rows[0].key, "limit_month_code");
        // 0.0426 of the 0.5761 consumed, not 4.26% of the limit.
        assert_eq!(breakdown.rows[0].share_percent, Some(7.39));

        let api = normalize_usage(
            br#"{"usages":{"limit_month_total":{"used_ratio":0.5761},"limit_month_code":{"used_ratio":0.0426}}}"#,
        )
        .unwrap()
        .extra_rate_windows
        .unwrap();
        assert_eq!(api[0].window.as_ref().unwrap().breakdown, Some(breakdown));
    }

    /// A share that is missing, unreadable or impossible, or a total with
    /// nothing used, publishes no split and still publishes the window.
    #[test]
    fn an_unusable_web_code_share_leaves_the_monthly_window_alone() {
        for (balance, used_percent) in [
            (r#"{"amountUsedRatio":0.5}"#, 50.0),
            (r#"{"amountUsedRatio":0.5,"kimiCodeUsedRatio":null}"#, 50.0),
            (r#"{"amountUsedRatio":0.5,"kimiCodeUsedRatio":"x"}"#, 50.0),
            (r#"{"amountUsedRatio":0.5,"kimiCodeUsedRatio":-0.1}"#, 50.0),
            (r#"{"amountUsedRatio":0,"kimiCodeUsedRatio":0}"#, 0.0),
        ] {
            let window = web_monthly(balance);
            assert_eq!(window.used_percent, used_percent, "{balance}");
            assert_eq!(window.breakdown, None, "{balance}");
        }
    }

    /// The two sources can read the pool at different moments, so a web share
    /// must not be joined to a total the usage endpoint supplied. CodexBar
    /// v0.88.0 tests the same case in `KimiMonthlyBreakdownTests.swift`.
    #[test]
    fn the_api_monthly_total_never_borrows_the_web_code_share() {
        let mut usage =
            normalize_usage(br#"{"usages":{"limit_month_total":{"used_ratio":0.42}}}"#).unwrap();
        merge_extras(
            &mut usage,
            parse_subscription_extras(
                br#"{"subscriptionBalance":{"amountUsedRatio":0.5761,"kimiCodeUsedRatio":0.0426}}"#,
            ),
        );
        let extras = usage.extra_rate_windows.unwrap();
        assert_eq!(extras.len(), 1);
        let window = extras[0].window.as_ref().unwrap();
        assert_eq!(window.used_percent, 42.0);
        assert_eq!(window.breakdown, None);
    }

    #[test]
    fn normalizes_with_number_numerics_and_reset_at() {
        // `resetAt` is the second-priority field per CodexBar's reset fallbacks.
        let body = br#"{
            "usage": {
                "limit": 200,
                "used": 50,
                "remaining": 150,
                "resetAt": "2026-07-02T00:00:00Z"
            }
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-07-02T00:00:00Z"));
        assert_eq!(primary.window_minutes, Some(10_080));
    }

    #[test]
    fn normalizes_with_snake_case_reset_at_fallback() {
        // `reset_at` (snake_case) is the third-priority field per CodexBar's
        // reset fallbacks.
        let body = br#"{
            "usage": {
                "limit": "100",
                "used": "10",
                "remaining": "90",
                "reset_at": "2026-07-09T06:56:36Z"
            }
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 10.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-07-09T06:56:36Z"));
    }

    #[test]
    fn missing_reset_emits_window_without_resets_at() {
        // No reset field at all: percent-required-reset-optional rule means we
        // still emit the window but omit the reset.
        let body = br#"{
            "usage": { "limit": "50", "used": "5" }
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 10.0);
        assert_eq!(primary.resets_at, None);
        assert_eq!(primary.window_minutes, Some(10_080));
    }

    #[test]
    fn missing_used_and_remaining_is_decode_error() {
        let body = br#"{ "usage": { "limit": "100", "resetTime": "2026-07-01T12:00:00Z" } }"#;
        let err = normalize_usage(body).unwrap_err();
        // Pinned to the window guard rather than to the variant. Both
        // failure paths in this function report Decode, so a bare variant
        // check is also satisfied by the body failing to parse at all --
        // and a field becoming required is enough to move this input there,
        // leaving the test green while it exercises a different rule.
        assert!(
            matches!(&err, FetchError::Decode(m) if m.contains("missing valid weekly window")),
            "expected the window guard, got: {err}"
        );
    }

    #[test]
    fn zero_limit_is_decode_error_no_div_by_zero() {
        let body = br#"{ "usage": { "limit": "0", "used": "5" } }"#;
        let err = normalize_usage(body).unwrap_err();
        assert!(
            matches!(&err, FetchError::Decode(m) if m.contains("missing valid weekly window")),
            "expected the window guard, got: {err}"
        );
    }

    #[test]
    fn missing_limit_is_decode_error() {
        let body = br#"{ "usage": { "used": "5" } }"#;
        let err = normalize_usage(body).unwrap_err();
        assert!(
            matches!(&err, FetchError::Decode(m) if m.contains("missing valid weekly window")),
            "expected the window guard, got: {err}"
        );
    }

    /// A live console payload, captured from this host's browser session on
    /// 2026-08-07. LIVE-OBSERVED, not hand-written: the field spellings, the
    /// ratio scale (a fraction, not a percent) and the nanosecond-precision
    /// timestamps are all as the server sent them.
    const LIVE_SUBSCRIPTION_STATS: &[u8] = br#"{"ratelimitCode5h":{"ratio":0.11,"enabled":true,"resetTime":"2026-08-07T13:08:27.604046432Z"},"ratelimitCode7d":{"ratio":0.1621,"enabled":true,"resetTime":"2026-08-13T18:08:27.604046432Z"},"subscriptionBalance":{"id":"19f902a6-04c2-8306-8000-0000ff64c68f","feature":"FEATURE_OMNI","type":"SUBSCRIPTION","unit":"UNIT_CREDIT","amountUsedRatio":0.1915,"kimiCodeUsedRatio":0.1915,"expireTime":"2026-08-23T18:08:35Z","domain":"DOMAIN_NEXUS"}}"#;

    /// The console's own response yields both extras.
    ///
    /// Pinned against a live capture because the parser was written from the
    /// upstream reference and had never seen a real response: the extras were
    /// requested with the wrong credential, so every attempt was rejected and
    /// silently discarded, and this code path had never once produced a window
    /// in production.
    #[test]
    fn live_console_payload_yields_both_extras() {
        let extras = parse_subscription_extras(LIVE_SUBSCRIPTION_STATS);

        let ids: Vec<_> = extras.iter().filter_map(|e| e.id.as_deref()).collect();
        assert_eq!(ids, vec!["kimi-monthly", "kimi-code-7d"], "{extras:?}");

        // Ratios are fractions on the wire and percents on ours.
        let monthly = extras[0].window.as_ref().expect("monthly window");
        assert_eq!(monthly.used_percent, 19.15);
        assert_eq!(monthly.resets_at.as_deref(), Some("2026-08-23T18:08:35Z"));
        // This account used the monthly pool through Kimi Code alone.
        let rows = &monthly.breakdown.as_ref().expect("Kimi Code share").rows;
        assert_eq!(rows[0].share_percent, Some(100.0));

        let code_7d = extras[1].window.as_ref().expect("7d window");
        assert_eq!(code_7d.used_percent, 16.21);
        assert_eq!(code_7d.window_kind.as_deref(), Some("weekly"));
        assert_eq!(code_7d.window_minutes, Some(WEEKLY_MINUTES));
        assert!(code_7d.resets_at.is_some());
    }

    /// A disabled rate limit contributes no window.
    ///
    /// Without this the extras test above would pass against a parser that
    /// ignored `enabled` entirely, which would publish a window for a limit the
    /// account is not subject to.
    #[test]
    fn a_disabled_rate_limit_is_not_published() {
        let body = br#"{"ratelimitCode7d":{"ratio":0.5,"enabled":false}}"#;
        let extras = parse_subscription_extras(body);
        assert!(extras.is_empty(), "{extras:?}");
    }

    /// A non-subscription balance contributes no monthly window.
    ///
    /// The console returns other balance kinds against the same field, and
    /// treating one as the subscription would report an unrelated allowance as
    /// this account's monthly usage.
    #[test]
    fn a_non_subscription_balance_is_not_published_as_monthly() {
        let body = br#"{"subscriptionBalance":{"feature":"FEATURE_OMNI","type":"WALLET","amountUsedRatio":0.9}}"#;
        let extras = parse_subscription_extras(body);
        assert!(extras.is_empty(), "{extras:?}");
    }

    #[test]
    fn garbage_body_is_decode_error() {
        let err = normalize_usage(b"not json").unwrap_err();
        // The neighbouring failure path, pinned for the same reason: this
        // one must stay on the parse error and must not be satisfied by the
        // window guard.
        assert!(
            matches!(&err, FetchError::Decode(m) if m.contains("not decodable")),
            "expected the parse error, got: {err}"
        );
    }

    #[test]
    fn epoch_seconds_reset_parses_to_iso8601() {
        let body = br#"{
            "usage": {
                "limit": "100",
                "used": "1",
                "remaining": "99",
                "resetTime": "1782135879"
            }
        }"#;
        let usage = normalize_usage(body).unwrap();
        assert_eq!(
            usage.primary.unwrap().resets_at.as_deref(),
            Some("2026-06-22T13:44:39Z")
        );
    }

    #[test]
    fn handles_no_vault_handle_returns_only_implicit_local() {
        // No env, no vault handle: the implicit-local lane is still exposed
        // so a `NoSession` degraded entry is produced by the scheduler.
        let provider = KimiForCodingProvider::new_with_handle_loader(
            None,
            Arc::new(VaultHandleLoader::default()),
        );
        let handles = provider.handles().unwrap();
        assert_eq!(handles, vec![CredentialHandle::implicit()]);
    }

    #[test]
    fn handles_include_vault_entry_when_source_is_wired() {
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[("kimi-for-coding", "oauth")]);
        let (source, _) = source(Err(VaultGetError::Permanent));
        let provider = KimiForCodingProvider::new_with_handle_loader(Some(source), loader);
        let handles = provider.handles().unwrap();
        assert_eq!(handles.len(), 1, "{handles:?}");
        assert_eq!(handles[0].stable_id(), "kimi-for-coding");
        assert!(handles[0].is_vault());
    }

    #[tokio::test]
    async fn vault_happy_path_uses_served_bearer_and_record_version() {
        let body = br#"{
            "usage": { "limit": "100", "used": "30", "remaining": "70", "resetTime": "2026-07-01T12:00:00Z" }
        }"#
        .to_vec();
        let (url, request) = serve_once(200, body).await;
        let (source, _) = source(Ok(credential(b"kimi-coding-vault-token", 27)));
        let provider = test_provider(source, url);
        let attempt = provider
            .fetch_handle(&CredentialHandle::scoped("kimi-for-coding", "oauth"))
            .await;

        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert_eq!(
            attempt.observed.unwrap(),
            AccountObservation::new(None, Some(27))
        );
        let primary = attempt.usage.unwrap().primary.unwrap();
        assert_eq!(primary.used_percent, 30.0);
        assert!(request
            .await
            .unwrap()
            .to_ascii_lowercase()
            .contains("authorization: bearer kimi-coding-vault-token"));
    }

    #[tokio::test]
    async fn the_catalogue_kimi_plan_key_reads_usage_only_without_an_existing_family() {
        let id = "apikey:kimi-code-plan-cn:fixture";
        let body = br#"{"usage":{"limit":"100","used":"30","remaining":"70","resetTime":"2026-07-01T12:00:00Z"}}"#;
        let (base, request) = crate::loopback::serve_once(200, body.to_vec()).await;
        let (source, _) = source(Ok(credential(b"stored-kimi-plan-key", 4)));
        let provider = test_provider(source, format!("{base}/coding/v1/usages"));
        provider
            .handle_loader
            .install_rows_for_test(&[(id, "apikey")]);
        let handles = provider.handles().unwrap();
        assert_eq!(handles, [CredentialHandle::scoped(id, "apikey")]);
        let attempt = provider.fetch_handle(&handles[0]).await;
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert_eq!(attempt.usage.unwrap().primary.unwrap().used_percent, 30.0);
        let request = request.await.unwrap().to_ascii_lowercase();
        assert!(request.starts_with("get /coding/v1/usages "));
        assert!(request.contains("authorization: bearer stored-kimi-plan-key"));

        for existing in ["kimi-for-coding", "apikey:kimi-for-coding"] {
            provider
                .handle_loader
                .install_rows_for_test(&[(id, "apikey"), (existing, "apikey")]);
            assert_eq!(
                provider.handles().unwrap(),
                [CredentialHandle::scoped(existing, "apikey")]
            );
        }
    }

    #[tokio::test]
    async fn a_kimi_sign_in_uses_the_served_token_and_publishes_only_the_listed_account() {
        let id = "oauth:kimi:fixture";
        let plan_key = ("apikey:kimi-code-plan-cn:fixture", "apikey");
        let mut token = credential(b"served-kimi-access-token", 4);
        token.account_id = Some("not-listed".to_string());
        let (source, _) = source(Ok(token));
        let mut provider = test_provider(source, String::new());

        for listed in [Some(" fixture-account "), None] {
            provider
                .handle_loader
                .install_rows_for_test(&[(id, "oauth"), plan_key]);
            let mut snapshot = provider.handle_loader.snapshot().unwrap();
            let row = snapshot
                .rows
                .iter_mut()
                .find(|row| row.credential_id == id)
                .unwrap();
            row.account_id = listed.map(str::to_string);
            provider
                .handle_loader
                .install_snapshot(snapshot, crate::scheduler_now());

            let handles = provider.handles().unwrap();
            assert_eq!(handles, [CredentialHandle::scoped(id, "oauth")]);
            let body = br#"{"usage":{"limit":"100","used":"30"}}"#;
            let (base, request) = crate::loopback::serve_once(200, body.to_vec()).await;
            provider.usage_url = format!("{base}/coding/v1/usages");
            let attempt = provider.fetch_handle(&handles[0]).await;
            assert_eq!(attempt.source.as_deref(), Some("vault"));
            assert_eq!(
                attempt.observed.unwrap(),
                AccountObservation::new(listed.map(|id| id.trim().to_string()), Some(4))
            );
            assert_eq!(attempt.usage.unwrap().primary.unwrap().used_percent, 30.0);
            let request = request.await.unwrap().to_ascii_lowercase();
            assert!(request.starts_with("get /coding/v1/usages "));
            assert!(request.contains("authorization: bearer served-kimi-access-token"));
            assert!(!request.contains("cookie:"));
        }

        for existing in ["kimi-for-coding", "apikey:kimi-for-coding"] {
            provider.handle_loader.install_rows_for_test(&[
                (id, "oauth"),
                plan_key,
                (existing, "apikey"),
            ]);
            assert_eq!(
                provider.handles().unwrap(),
                [CredentialHandle::scoped(existing, "apikey")]
            );
        }
    }

    #[tokio::test]
    async fn a_failed_get_leaves_the_account_unverified() {
        // A failed `credential.get` doesn't say whose account is behind the
        // handle now. The scheduler keeps the reading only if the vault's listing
        // vouches for it, and for that the attempt has to say so.
        let (source, _) = source(Err(VaultGetError::Transient));
        let provider = test_provider(source, "http://unused.invalid".to_string());
        let attempt = provider
            .fetch_handle(&CredentialHandle::scoped("kimi-for-coding", "oauth"))
            .await;
        assert_eq!(
            attempt.credential_resolution,
            CredentialResolution::Unverified
        );
    }

    #[tokio::test]
    async fn vault_401_reports_served_version_while_local_keeps_legacy_error() {
        // Vault 401 → `ProviderStatus(401)` + `report_auth_failure` carries
        // the served `record_version`. Local 401 → byte-identical
        // `Unauthorized("HTTP 401")` legacy string.
        let (source, reports) = source(Ok(credential(b"kimi-coding-vault-token", 44)));
        let mut provider = test_provider(source, String::new());
        for id in ["kimi-for-coding", "oauth:kimi:fixture"] {
            let (vault_url, _) = serve_once(401, Vec::new()).await;
            provider.usage_url = vault_url;
            let vault = provider
                .fetch_handle(&CredentialHandle::scoped(id, "oauth"))
                .await;
            assert!(matches!(
                vault.usage,
                Err(FetchError::ProviderStatus(401, _))
            ));
            for _ in 0..20 {
                if !reports.lock().unwrap().is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(*reports.lock().unwrap(), vec![(401, 44)]);
            reports.lock().unwrap().clear();
        }

        let (local_url, _) = serve_once(401, Vec::new()).await;
        provider.usage_url = local_url;
        let local = provider.fetch_local_bearer("kimi-coding-local-token").await;
        assert!(matches!(
            local.usage,
            Err(FetchError::Unauthorized(message)) if message == "HTTP 401 (no response body)"
        ));
        tokio::task::yield_now().await;
        assert!(reports.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn non_utf8_vault_payload_is_a_verified_decode_failure() {
        let (source, _) = source(Ok(credential(&[0xff, 0xfe], 8)));
        let provider = test_provider(source, "http://unused.invalid".to_string());
        let attempt = provider
            .fetch_handle(&CredentialHandle::scoped("kimi-for-coding", "oauth"))
            .await;
        assert_eq!(
            attempt.credential_resolution,
            CredentialResolution::Verified
        );
        assert_eq!(attempt.observed.unwrap().record_version, Some(8));
        assert!(matches!(attempt.usage, Err(FetchError::Decode(_))));
    }

    /// Serves a fixed cookie header for any scoped id and records which ids
    /// were read, so a test can tell whether the enrichment touched the vault.
    struct WebCookieSource {
        read: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl CredentialSource for WebCookieSource {
        async fn get_scoped(
            &self,
            credential_id: &str,
            _min_ttl_ms: u64,
        ) -> Result<VaultCredential, VaultGetError> {
            self.read.lock().unwrap().push(credential_id.to_string());
            Ok(credential(b"tracker=1; kimi-auth=web-token", 1))
        }
    }

    fn enrichment_provider(rows: &[(&str, &str)]) -> (KimiForCodingProvider, Arc<WebCookieSource>) {
        let source = Arc::new(WebCookieSource {
            read: Mutex::new(Vec::new()),
        });
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(rows);
        let provider = KimiForCodingProvider::new_with_handle_loader(
            Some(Arc::clone(&source) as Arc<dyn CredentialSource>),
            loader,
        );
        (provider, source)
    }

    /// The one `cookie:kimi.com` deposit supplies the console token, read by id
    /// without becoming a handle of this provider.
    #[tokio::test]
    async fn a_kimi_web_deposit_supplies_the_enrichment_token() {
        let (provider, source) = enrichment_provider(&[
            ("apikey:kimi-for-coding", "apikey"),
            ("cookie:kimi.com:work", "cookie"),
        ]);
        let key = CredentialHandle::scoped("apikey:kimi-for-coding", "apikey");
        assert_eq!(
            provider.web_enrichment_token(&key).await.as_deref(),
            Some("web-token")
        );
        assert_eq!(*source.read.lock().unwrap(), vec!["cookie:kimi.com:work"]);
        // Not a lane: the handles are the coding key's alone.
        let handles = provider.handles().unwrap();
        assert!(
            handles
                .iter()
                .all(|handle| handle.vault_credential_id() == Some("apikey:kimi-for-coding")),
            "the web deposit must not become a slot: {handles:?}"
        );
    }

    /// No deposit, no console request: the enrichment is skipped, and the vault
    /// is never asked.
    #[tokio::test]
    async fn without_a_kimi_web_deposit_the_enrichment_is_skipped() {
        let (provider, source) = enrichment_provider(&[("apikey:kimi-for-coding", "apikey")]);
        let key = CredentialHandle::scoped("apikey:kimi-for-coding", "apikey");
        assert_eq!(provider.web_enrichment_token(&key).await, None);
        assert!(source.read.lock().unwrap().is_empty());
    }

    /// Of several web logins only the one with the key's own name is read, in
    /// either order. Without one, the key's usage is published without extras.
    #[tokio::test]
    async fn of_several_web_logins_only_the_one_named_like_the_key_adds_windows() {
        const HOME: &str = "cookie:kimi.com:home";
        const WORK: &str = "cookie:kimi.com:work";
        let usage_body = br#"{"usage":{"limit":"100","used":"30"}}"#;
        let stats_body =
            br#"{"subscriptionBalance":{"amountUsedRatio":1},"ratelimitCode7d":{"ratio":0.1}}"#;
        for (key, kind) in [
            ("apikey:kimi-for-coding:work", "apikey"),
            ("kimi-for-coding:work", "apikey"),
            ("apikey:kimi-code-plan-cn:work", "apikey"),
            ("oauth:kimi:work", "oauth"),
        ] {
            for logins in [[HOME, WORK], [WORK, HOME]] {
                let (mut provider, source) = enrichment_provider(&[
                    (key, kind),
                    (logins[0], "cookie"),
                    (logins[1], "cookie"),
                ]);
                let (usage_url, _) = serve_once(200, usage_body.to_vec()).await;
                let (stats_url, _) = serve_once(200, stats_body.to_vec()).await;
                provider.usage_url = usage_url;
                provider.stats_url = stats_url;
                let handle = CredentialHandle::scoped(key, kind);
                let usage = provider.fetch_handle(&handle).await.usage.unwrap();
                assert_eq!(extra_ids(&usage), ["kimi-monthly", "kimi-code-7d"]);
                assert_eq!(*source.read.lock().unwrap(), [key, WORK]);
            }
        }
        for (key, logins) in [
            ("apikey:kimi-for-coding:other", [HOME, WORK]),
            ("apikey:kimi-for-coding", [HOME, WORK]),
            ("apikey:kimi-for-coding", ["cookie:kimi.com", WORK]),
        ] {
            let (mut provider, source) = enrichment_provider(&[
                (key, "apikey"),
                (logins[0], "cookie"),
                (logins[1], "cookie"),
            ]);
            let (usage_url, _) = serve_once(200, usage_body.to_vec()).await;
            provider.usage_url = usage_url;
            provider.stats_url = "http://127.0.0.1:9/unused".to_string();
            let handle = CredentialHandle::scoped(key, "apikey");
            let usage = provider.fetch_handle(&handle).await.usage.unwrap();
            assert_eq!(usage.primary.as_ref().unwrap().used_percent, 30.0);
            assert_eq!(usage.extra_rate_windows, None, "{key}");
            assert_eq!(*source.read.lock().unwrap(), [key]);
        }
    }

    /// Only a non-empty `kimi-auth` pair is a token.
    #[test]
    fn the_token_is_the_kimi_auth_value() {
        assert_eq!(
            kimi_auth_token("a=1; kimi-auth=t0k=; b=2").as_deref(),
            Some("t0k=")
        );
        assert_eq!(kimi_auth_token("a=1; kimi-auth="), None);
        assert_eq!(kimi_auth_token("a=1"), None);
    }

    fn extra_ids(usage: &Usage) -> Vec<&str> {
        usage
            .extra_rate_windows
            .iter()
            .flatten()
            .filter_map(|extra| extra.id.as_deref())
            .collect()
    }

    const MONTH_ONLY: &[u8] = br#"{"usages":{
        "limit_month_total":{"used_ratio":1,"reset_time":"2026-10-22T14:26:29Z"},
        "limit_month_code":{"used_ratio":0.5,"reset_time":"2026-10-22T14:26:29Z"}
    }}"#;

    #[test]
    fn an_ended_month_from_the_api_key_is_not_published() {
        let before = at("2026-10-22T14:26:28Z");
        for body in [CONTRADICTORY_POOLS, MONTH_ONLY] {
            let usage = super::normalize_usage(body, before).unwrap();
            assert_eq!(extra_ids(&usage), ["kimi-monthly"]);
        }
        for now in [at("2026-10-22T14:26:29Z"), at("2026-10-22T14:27:29Z")] {
            let usage = super::normalize_usage(CONTRADICTORY_POOLS, now).unwrap();
            assert_eq!(usage.secondary.unwrap().used_percent, 100.0);
            assert_eq!(usage.extra_rate_windows, None);

            let error = super::normalize_usage(MONTH_ONLY, now).unwrap_err();
            assert_eq!(error.error_class(), "no_quota_reported", "{error}");
        }
    }

    #[test]
    fn an_ended_code_share_leaves_a_live_month_without_a_split() {
        let body = String::from_utf8(MONTH_ONLY.to_vec()).unwrap().replace(
            r#""used_ratio":0.5,"reset_time":"2026-10-22"#,
            r#""used_ratio":0.5,"reset_time":"2026-09-22"#,
        );
        let split = |now: &str| {
            let usage = super::normalize_usage(body.as_bytes(), at(now)).unwrap();
            let month = usage.extra_rate_windows.unwrap().remove(0).window.unwrap();
            assert_eq!(month.used_percent, 100.0);
            month.breakdown
        };
        assert!(split("2026-09-22T14:26:28Z").is_some());
        assert_eq!(split("2026-09-22T14:26:29Z"), None);
    }

    #[test]
    fn an_ended_month_from_the_web_session_is_not_published() {
        let ids = |now: &str| -> Vec<String> {
            super::parse_subscription_extras(LIVE_SUBSCRIPTION_STATS, at(now))
                .into_iter()
                .filter_map(|extra| extra.id)
                .collect()
        };
        assert_eq!(
            ids("2026-08-23T18:08:34Z"),
            ["kimi-monthly", "kimi-code-7d"]
        );
        for now in ["2026-08-23T18:08:35Z", "2026-08-23T18:09:35Z"] {
            assert_eq!(ids(now), ["kimi-code-7d"], "{now}");
        }
    }

    /// The web console takes the connection and never answers. The usage that was
    /// read before still gets out within the fetch's own limit.
    #[tokio::test(start_paused = true)]
    async fn a_silent_web_console_does_not_cost_the_usage() {
        let (mut provider, _) = enrichment_provider(&[
            ("apikey:kimi-for-coding", "apikey"),
            ("cookie:kimi.com", "cookie"),
        ]);
        let silent = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        provider.stats_url = format!("http://{}/stats", silent.local_addr().unwrap());
        let usage = serde_json::from_str(r#"{"primary":{"usedPercent":25}}"#).unwrap();
        let started = Instant::now() - Duration::from_secs(32);
        let key = CredentialHandle::scoped("apikey:kimi-for-coding", "apikey");
        let usage = provider
            .with_subscription_extras(&key, usage, started)
            .await;
        assert_eq!(usage.unwrap().primary.unwrap().used_percent, 25.0);
        assert!(started.elapsed() < crate::refresh::FETCH_DEADLINE);
    }

    /// Whether anything is left to publish is decided after the web session was
    /// asked, because it can state windows that the API key's reply lacks.
    #[tokio::test]
    async fn an_ended_api_month_still_lets_the_web_session_supply_its_windows() {
        let ended = String::from_utf8(MONTH_ONLY.to_vec())
            .unwrap()
            .replace("2026-10-22", "2020-10-22");
        const WEB: &str =
            r#"{"subscriptionBalance":{"amountUsedRatio":0.2},"ratelimitCode7d":{"ratio":0.1}}"#;
        const WEB_ENDED: &str =
            r#"{"subscriptionBalance":{"amountUsedRatio":1,"expireTime":"2020-10-22T14:26:29Z"}}"#;
        for (web, expected) in [
            (WEB, Ok(vec!["kimi-monthly", "kimi-code-7d"])),
            (WEB_ENDED, Err("no_quota_reported")),
        ] {
            let (mut provider, _) = enrichment_provider(&[
                ("apikey:kimi-for-coding", "apikey"),
                ("cookie:kimi.com", "cookie"),
            ]);
            let (usage_url, usage_request) = serve_once(200, ended.clone().into_bytes()).await;
            let (stats_url, stats_request) = serve_once(200, web.as_bytes().to_vec()).await;
            provider.usage_url = usage_url;
            provider.stats_url = stats_url;
            let handle = provider.handles().unwrap().remove(0);
            let usage = provider.fetch_handle(&handle).await.usage;
            usage_request.await.unwrap();
            stats_request.await.unwrap();
            match &usage {
                Ok(usage) => assert_eq!(Ok(extra_ids(usage)), expected),
                Err(error) => assert_eq!(Err(error.error_class()), expected),
            }
        }
    }
}
