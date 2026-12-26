//! Anthropic (Claude) OAuth usage fetcher.
//!
//! Reads account-specific rate windows and optional display inventory:
//!   - Implicit-local session source: opencode's unified auth.json (`anthropic`
//!     OAuth entry), NOT a provider-native file. Vault handles use the bare bearer
//!     bytes served by the injected credential source. CodexBar reads the macOS
//!     Keychain; we prefer
//!     opencode's cross-platform store, which already holds the same token.
//!   - Endpoint: `GET https://api.anthropic.com/api/oauth/usage?cedar_ember=1`
//!     with the beta header and a Claude CLI identity; unsupported inventory
//!     requests fall back once to the ordinary Claude Code identity.
//!   - Response: NAMED windows (`five_hour`, `seven_day`, `seven_day_sonnet`, ...)
//!     where `utilization` is ALREADY a 0-100 percent and `resets_at` is ALREADY
//!     ISO 8601 — unlike codex's int-percent + epoch. So normalization is a
//!     near-passthrough here, mapping window names to known window lengths.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use serde::Deserialize;

use crate::config::LiveQuotaConfig;
#[cfg(any(test, feature = "test-hooks"))]
use crate::config::QuotaConfig;
use crate::credential_source::CredentialSource;
use crate::provider::{AccountObservation, CredentialHandle, FetchAttempt, RateLimited};
use crate::saved_resets::reading::LimitKind;
use crate::vault_handles::VaultHandleLoader;
use crate::LOG_TAG;
use crate::{
    http::{Header, JsonRequest, Refusal},
    model::{
        Amount, BreakdownRow, CreditExpiry, Pool, PoolBasis, PoolFunding, RateWindow,
        SavedResetKind, SavedResets, Usage, UsageBreakdown,
    },
    opencode_auth::{self, OpencodeAuth},
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "claude";
const OPENCODE_PROVIDER: &str = "anthropic";
const USAGE_URL: &str = "https://api.anthropic.com/api/oauth/usage";
/// OPAQUE-UPSTREAM-CONSTANT: copied from the upstream, unvalidatable here.
///
/// Dated opt-in header. Dated values get superseded, and the supersession is
/// invisible here until a request is refused.
pub(crate) const BETA_HEADER: &str = "oauth-2025-04-20";
/// The Claude Code version this module identifies as. Anthropic gates the
/// saved-reset inventory on it.
///
/// Measured 2026-10-06 on five accounts, four of which hold a reset: as
/// `claude-code/2.1.0` (CodexBar's fallback when no Claude Code is installed)
/// every account answered `cedar_ember: {eligible: false, grants: []}`; as
/// `claude-code/2.1.282` (the version installed on that host) four answered
/// eligible with one reset each and the fifth eligible with its one grant used
/// up. The usage windows were the same under both.
///
/// So an old version here silently hides every saved reset. If it ever happens
/// again, the "saved-reset block counted nothing: eligible=false" log line is
/// the signal; raise this to the current Claude Code release.
const CLAUDE_CODE_UA: &str = "claude-code/2.1.282";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Where a saved reset is spent:
/// `{RESET_ORGANIZATIONS_URL}/{organization}/reset_rate_limits`.
const RESET_ORGANIZATIONS_URL: &str = "https://api.anthropic.com/api/organizations";
/// Claude Code's own timeout for the redemption request.
const REDEEM_TIMEOUT: Duration = Duration::from_secs(25);

/// The identity the saved-reset inventory is requested under, and the one a
/// reset is spent under.
fn cli_user_agent() -> String {
    format!(
        "{} (external, cli)",
        CLAUDE_CODE_UA.replace("claude-code/", "claude-cli/")
    )
}

const FIVE_HOUR_MINUTES: i64 = 5 * 60;
const SEVEN_DAY_MINUTES: i64 = 7 * 24 * 60;

/// One named window in the response. `utilization` is already a 0-100 percent.
#[derive(Debug, Default, Deserialize)]
struct OAuthWindow {
    utilization: Option<f64>,
    /// Raw, so a value of another type costs only the exact figure.
    utilization_precise: Option<serde_json::Value>,
    resets_at: Option<String>,
}

/// The exact percent where Claude sends one that belongs to its whole percent,
/// and whether it did.
///
/// Claude rounds the whole one UP (32.2 is sent as 33, seen on 2026-12-24), so
/// 100 can stand for 99.1, and an account that still has room looks used up. An
/// exact value that isn't in the whole one's point means something else than
/// assumed here, and then the whole one stays.
fn exact_percent(whole: Option<f64>, exact: Option<&serde_json::Value>) -> Option<(f64, bool)> {
    let whole = whole?;
    let exact = exact.and_then(serde_json::Value::as_f64);
    let exact = exact.filter(|exact| *exact >= 0.0 && *exact <= whole && *exact > whole - 1.0);
    Some((exact.unwrap_or(whole), exact.is_some()))
}

/// The `/api/oauth/usage` response (the windows we normalize).
#[derive(Debug, Deserialize)]
struct OAuthUsageResponse {
    five_hour: Option<OAuthWindow>,
    seven_day: Option<OAuthWindow>,
    seven_day_opus: Option<OAuthWindow>,
    seven_day_sonnet: Option<OAuthWindow>,
    /// The scoped weekly limits (one row per model, such as Fable), read by
    /// [`limit_entries`].
    ///
    /// Held as raw JSON and decoded one element at a time, so an element of a
    /// shape this decoder does not expect costs that element alone. Typed here,
    /// a single `null` entry or a Boolean `percent` would fail the whole
    /// response, and the account would publish no windows at all.
    limits: Option<serde_json::Value>,
    /// Paid overage ("extra usage"), read into a spend pool by [`overage_pool`].
    ///
    /// Held as raw JSON and decoded separately, so a shape this decoder does not
    /// expect costs the pool and never the rate windows above. Money is the
    /// secondary fact on this endpoint; the windows are the primary one.
    spend: Option<serde_json::Value>,
    /// Only `spend_limit_reached` is read from here; see [`overage_pool`].
    extra_usage: Option<serde_json::Value>,
    /// The `seven_day` window's consumption split by surface, read by
    /// [`weekly_breakdown`].
    ///
    /// Held as raw JSON for the same reason as `spend`: a shape this decoder
    /// does not expect costs the split and never the rate windows.
    seven_day_breakdown: Option<serde_json::Value>,
    /// Optional display inventory; unreadable data never invalidates windows.
    cedar_ember: Option<serde_json::Value>,
}

/// The `seven_day_breakdown` object. Every field is optional because none of
/// them is documented upstream; only the observed shape is known.
#[derive(Debug, Deserialize)]
struct OAuthBreakdown {
    as_of: Option<String>,
    window_started_at: Option<String>,
    /// Kept as raw rows so one unreadable row is dropped on its own instead of
    /// discarding the whole split.
    rows: Option<Vec<serde_json::Value>>,
}

/// One row of `seven_day_breakdown.rows`. The row's `display_name` is not read:
/// it is UI text, and `key` is the identity.
#[derive(Debug, Deserialize)]
struct OAuthBreakdownRow {
    key: Option<String>,
    /// Raw, so a non-numeric figure leaves this row's share unstated rather
    /// than dropping the row.
    percent: Option<serde_json::Value>,
}

/// Read `seven_day_breakdown` into the weekly window's split.
///
/// Never an error: the split is secondary to the windows, so anything that
/// cannot be read publishes no split (`None`) and leaves the fetch alone. `None`
/// also covers "not sent" and "no usable rows", because absence on the wire
/// means unpublished, and an empty split would read as a statement that
/// nothing was consumed.
fn weekly_breakdown(raw: Option<serde_json::Value>) -> Option<UsageBreakdown> {
    let breakdown: OAuthBreakdown = serde_json::from_value(raw?).ok()?;
    let rows: Vec<BreakdownRow> = breakdown
        .rows?
        .into_iter()
        .filter_map(|row| serde_json::from_value::<OAuthBreakdownRow>(row).ok())
        .filter_map(|row| {
            // A row without a key cannot say which surface it is, so it is
            // dropped. The key is published verbatim, never mapped.
            let key = row.key?;
            // A missing, non-numeric, non-finite or out-of-range figure stays
            // unstated. Defaulting it to 0 would claim the surface consumed
            // nothing, which the upstream did not say.
            let share_percent = row
                .percent
                .as_ref()
                .and_then(serde_json::Value::as_f64)
                .filter(|share| share.is_finite() && (0.0..=100.0).contains(share));
            Some(BreakdownRow { key, share_percent })
        })
        .collect();
    if rows.is_empty() {
        return None;
    }
    Some(UsageBreakdown {
        as_of: breakdown.as_of,
        window_started_at: breakdown.window_started_at,
        rows,
    })
}

/// One money figure in the `spend` object: integer minor units, a currency, and
/// the number of decimal places the minor units carry.
#[derive(Debug, Deserialize)]
struct SpendAmount {
    amount_minor: Option<i64>,
    currency: Option<String>,
    exponent: Option<u8>,
}

/// The `spend` object, as observed on an account with extra usage enabled. It
/// states no period and no reset, so the overage it describes is a pool rather
/// than a window.
#[derive(Debug, Deserialize)]
struct OverageSpend {
    used: Option<SpendAmount>,
    limit: Option<SpendAmount>,
    enabled: Option<bool>,
}

/// The one field read from `extra_usage`.
#[derive(Debug, Deserialize)]
struct ExtraUsage {
    spend_limit_reached: Option<bool>,
}

/// Why a `spend` the provider did send was not turned into a pool.
///
/// Kept apart from "nothing stated" (`spend` absent or `null`) so the two kinds
/// of silence can be told apart in the log. Every variant still publishes no
/// pool; only the diagnostic differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefusalReason {
    /// `spend` is not an object of the expected field types.
    Unparseable,
    /// `limit` is absent, or lacks its amount, currency or exponent.
    LimitMissing,
    /// `used` is absent, or lacks its amount, currency or exponent.
    UsedMissing,
    /// `limit` or `used` carries an amount below zero.
    NegativeAmount,
    /// `limit` and `used` are in different currencies.
    CurrencyMismatch,
    /// `limit` and `used` carry a different number of decimal places.
    ExponentMismatch,
}

impl RefusalReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unparseable => "unparseable",
            Self::LimitMissing => "limit missing",
            Self::UsedMissing => "used missing",
            Self::NegativeAmount => "negative amount",
            Self::CurrencyMismatch => "currency mismatch",
            Self::ExponentMismatch => "exponent mismatch",
        }
    }
}

/// A present `spend` that was refused: the reason, plus the sorted key names of
/// the object so the log can show its shape. Key names only, never values, so
/// no amount or provider text ever reaches the log.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OverageRefusal {
    reason: RefusalReason,
    spend_keys: Vec<String>,
}

/// What is wrong with one money figure, before it is known whether it is the
/// limit or the usage.
enum AmountProblem {
    Missing,
    Negative,
}

/// A usable money figure: every part present and the amount not negative.
fn spend_amount(amount: Option<SpendAmount>) -> Result<(i64, u8, String), AmountProblem> {
    let amount = amount.ok_or(AmountProblem::Missing)?;
    let minor = amount.amount_minor.ok_or(AmountProblem::Missing)?;
    let exponent = amount.exponent.ok_or(AmountProblem::Missing)?;
    let currency = amount.currency.ok_or(AmountProblem::Missing)?;
    if minor < 0 {
        return Err(AmountProblem::Negative);
    }
    Ok((minor, exponent, currency))
}

/// Build the paid-overage pool, or say why there is none.
///
/// `Ok(None)` means the provider stated nothing (`spend` absent or `null`);
/// `Err` means it sent a `spend` this code cannot use. Neither is an error to
/// the fetch, because failing the fetch would take the rate windows down with
/// it: both publish no pool. That includes an account without extra usage: its
/// `spend` shape has not been observed, so rather than guess at it, anything
/// without a readable `limit` publishes no pool.
fn overage_pool(
    spend: Option<serde_json::Value>,
    extra_usage: Option<serde_json::Value>,
) -> Result<Option<Pool>, OverageRefusal> {
    let spend = match spend {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(value) => value,
    };
    let mut spend_keys: Vec<String> = spend
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    spend_keys.sort();
    let refuse = |reason| OverageRefusal {
        reason,
        spend_keys: spend_keys.clone(),
    };
    // `"limit": null` is the provider stating there is no overage limit, not a
    // shape this code failed to read. Every Claude account on the host this
    // was measured on sends it (the refusal log named `limit` among the keys
    // and reported it missing on all five), and the one account known to have
    // overage off publishes no pool either way. So it is "nothing stated" and
    // stays silent. An absent `limit` key, or a `limit` object missing its
    // parts, is still a refusal: those are shapes nobody has observed.
    if spend.get("limit").is_some_and(serde_json::Value::is_null) {
        return Ok(None);
    }
    let spend: OverageSpend =
        serde_json::from_value(spend).map_err(|_| refuse(RefusalReason::Unparseable))?;
    let (limit, limit_exponent, limit_unit) = spend_amount(spend.limit).map_err(|problem| {
        refuse(match problem {
            AmountProblem::Missing => RefusalReason::LimitMissing,
            AmountProblem::Negative => RefusalReason::NegativeAmount,
        })
    })?;
    let (used, used_exponent, used_unit) = spend_amount(spend.used).map_err(|problem| {
        refuse(match problem {
            AmountProblem::Missing => RefusalReason::UsedMissing,
            AmountProblem::Negative => RefusalReason::NegativeAmount,
        })
    })?;
    // The remainder is only meaningful when both figures are in the same unit at
    // the same scale. Nothing is converted: a mismatch publishes no pool.
    if limit_unit != used_unit {
        return Err(refuse(RefusalReason::CurrencyMismatch));
    }
    if limit_exponent != used_exponent {
        return Err(refuse(RefusalReason::ExponentMismatch));
    }
    // Overage can run past its limit; a pool never goes below empty.
    let remaining = limit.saturating_sub(used).max(0);
    let spend_limit_reached = extra_usage
        .and_then(|value| serde_json::from_value::<ExtraUsage>(value).ok())
        .and_then(|extra| extra.spend_limit_reached);
    // Any one sign that overage is closed is enough. A used-up limit is such a
    // sign because `spend_limit_reached` can stay false after the limit is used
    // up, while Claude already refuses paid requests. Money left never opens the
    // pool: it can still be switched off, so without both switches the answer is
    // left unstated rather than guessed.
    let closed = spend.enabled == Some(false) || spend_limit_reached == Some(true) || used >= limit;
    let spendable = match (spend.enabled, spend_limit_reached) {
        _ if closed => Some(false),
        (Some(_), Some(_)) => Some(true),
        _ => None,
    };
    Ok(Some(Pool {
        id: "extra_usage".to_string(),
        label: "Extra usage".to_string(),
        // Overage is billed after it is used. None of granted, purchased or
        // subscription says that (purchased would claim it was bought in
        // advance), and there is no post-paid kind to use instead. `Unknown` is
        // the value every consumer already reads conservatively.
        funding: PoolFunding::Unknown,
        remaining: Some(Amount {
            minor: remaining,
            exponent: limit_exponent,
            unit: limit_unit.clone(),
        }),
        total: Some(Amount {
            minor: limit,
            exponent: limit_exponent,
            unit: limit_unit,
        }),
        // A limit minus a usage figure, not a remainder the provider states.
        basis: PoolBasis::Derived,
        spendable,
        resets_at: None,
        expires_at: None,
        unlimited: None,
    }))
}

/// Whether a handle's refusal state change deserves a log line.
///
/// The provider polls every account every minute, so logging each refusal
/// would repeat the same line forever. Instead a line is written when a refusal
/// first appears, when its reason changes, and when it clears (the `spend`
/// became readable or stopped being stated). `None` means not refused.
fn refusal_needs_log(previous: Option<RefusalReason>, current: Option<RefusalReason>) -> bool {
    previous != current
}

/// One element of `limits`.
///
/// Every leaf is raw JSON and read by type afterwards ([`json_str`],
/// [`limit_percent`]), so a field of an unexpected type reads as absent rather
/// than discarding the entry. `scope` and `model` stay typed so the unread-key
/// report can still name keys inside them; an entry whose `scope` or `model` is
/// not an object is dropped, which costs nothing, because such an entry has no
/// model name and could never become a row.
#[derive(Debug, Deserialize)]
struct ApiLimitEntry {
    kind: Option<serde_json::Value>,
    group: Option<serde_json::Value>,
    percent: Option<serde_json::Value>,
    percent_precise: Option<serde_json::Value>,
    resets_at: Option<serde_json::Value>,
    scope: Option<ApiLimitScope>,
}

#[derive(Debug, Deserialize)]
struct ApiLimitScope {
    model: Option<ApiLimitModel>,
}

#[derive(Debug, Deserialize)]
struct ApiLimitModel {
    id: Option<serde_json::Value>,
    display_name: Option<serde_json::Value>,
}

/// One `limits` element wrapped back under its own key.
///
/// The wrapper exists so each element decodes at the path it has in the full
/// body: the unread-key report then names a key inside an entry as
/// `limits[].<key>`, exactly as it did when `limits` was decoded with the rest
/// of the response.
#[derive(Debug, Deserialize)]
struct LimitsView {
    limits: Option<Vec<ApiLimitEntry>>,
}

/// Decode the raw `limits` value one element at a time.
///
/// Anything other than an array publishes no entries, and an element that does
/// not decode (a non-object, or a `scope` that is not an object) is skipped
/// without touching its siblings. Keys insula does not read inside the decoded
/// entries are reported like the rest of the response's.
fn limit_entries(raw: Option<&serde_json::Value>) -> Vec<ApiLimitEntry> {
    let Some(serde_json::Value::Array(elements)) = raw else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    let mut unread = Vec::new();
    for element in elements {
        let Ok(body) = serde_json::to_vec(&serde_json::json!({ "limits": [element] })) else {
            continue;
        };
        let (decoded, names) = crate::unread_keys::decode_collecting_unread::<LimitsView>(&body);
        // A failed element reports nothing, matching the whole-body decode,
        // which only reports keys for a response it actually uses.
        let Ok(LimitsView { limits }) = decoded else {
            continue;
        };
        entries.extend(limits.into_iter().flatten());
        unread.extend(names);
    }
    crate::unread_keys::report_unread(PROVIDER_NAME, unread);
    entries
}

/// A raw leaf as a string, or `None` when it is absent or not a string.
fn json_str(raw: Option<&serde_json::Value>) -> Option<&str> {
    raw?.as_str()
}

/// A limit's `percent`, or `None` when it is absent or not a JSON number.
///
/// `serde_json` keeps Booleans apart from numbers, so `true` is never read as
/// 1% here. CodexBar's parser did read it that way until v0.78.0 (a Swift
/// `NSNumber` cast accepts Booleans), which is why the case has a test.
fn limit_percent(raw: Option<&serde_json::Value>) -> Option<f64> {
    raw?.as_f64()
}

fn slug(value: &str) -> String {
    let mut result = String::new();
    let mut last_was_dash = false;
    for character in value.trim().to_ascii_lowercase().chars() {
        if character.is_ascii_alphanumeric() {
            result.push(character);
            last_was_dash = false;
        } else if !last_was_dash {
            result.push('-');
            last_was_dash = true;
        }
    }
    result.trim_matches('-').to_string()
}

fn is_all_models_scope(model_id: Option<&str>, model_name: &str) -> bool {
    if slug(model_name) == "all-models" {
        return true;
    }
    let Some(model_id) = model_id else {
        return false;
    };
    let id_slug = slug(model_id);
    id_slug == "all-models" || id_slug.ends_with("-all-models")
}

/// `rounded` gets the models of which Claude stated only the whole percent.
fn scoped_weekly_extras(
    limits: &[ApiLimitEntry],
    rounded: &mut Vec<LimitKind>,
) -> Option<Vec<crate::model::ExtraWindow>> {
    let mut seen = HashSet::new();
    let extras: Vec<_> = limits
        .iter()
        // Match CodexBar's ClaudeScopedWeeklyLimitMapper: filter on group +
        // kind only. Do NOT filter on `is_active` — that flag marks which single
        // limit is *currently binding* (the tightest one), not whether a window
        // is valid to show. A Fable window with `is_active:false` still carries a
        // real percent and reset and must be reported (the account has that
        // weekly limit); dropping it hides Fable for every account not currently
        // walled on Fable. The named `seven_day`/`five_hour` windows are shown
        // regardless of their own `is_active`, so honoring it only here was an
        // inconsistency, not a rule.
        .filter(|entry| {
            json_str(entry.kind.as_ref()) == Some("weekly_scoped")
                && json_str(entry.group.as_ref()).unwrap_or("weekly") == "weekly"
        })
        .filter_map(|entry| {
            let model = entry.scope.as_ref()?.model.as_ref()?;
            let display_name = json_str(model.display_name.as_ref())
                .map(str::trim)
                .filter(|name| !name.is_empty())?;
            let model_id = json_str(model.id.as_ref())
                .map(str::trim)
                .filter(|id| !id.is_empty());
            if is_all_models_scope(model_id, display_name) {
                return None;
            }
            let identity = model_id.unwrap_or(display_name).to_string();
            let (percent, exact) = exact_percent(
                limit_percent(entry.percent.as_ref()),
                entry.percent_precise.as_ref(),
            )?;
            if !percent.is_finite() || !seen.insert(identity.clone()) {
                return None;
            }
            if !exact {
                rounded.push(LimitKind::Model(identity.clone()));
            }
            Some(crate::model::ExtraWindow {
                title: Some(format!("7 Day ({display_name})")),
                id: Some(identity),
                window: Some(RateWindow {
                    window_kind: Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
                    // Not raised to zero: below zero is no reading, and is
                    // taken out where entries are published.
                    used_percent: percent.min(100.0),
                    raw_used_percent: None,
                    resets_at: json_str(entry.resets_at.as_ref()).map(str::to_string),
                    window_minutes: Some(SEVEN_DAY_MINUTES),
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: Some(cortexkit_provider_usage::model_scope::SUBSET.to_string()),
                }),
            })
        })
        .collect();
    (!extras.is_empty()).then_some(extras)
}

fn to_window(
    window: Option<&OAuthWindow>,
    window_minutes: i64,
    kind: &str,
    model_scope: Option<&str>,
) -> Option<RateWindow> {
    let window = window?;
    // CodexBar's makeWindow (ClaudeUsageFetcher.swift:945-956) builds a window
    // from `utilization` alone and leaves resetsAt nil when absent — an idle
    // session window reports `utilization: 0.0, resets_at: null` (nothing pending
    // to reset), and CodexBar shows it. So require only the percent; carry the
    // reset through when present, omit it otherwise. Never fabricate a reset.
    let (used_percent, _) = exact_percent(window.utilization, window.utilization_precise.as_ref())?;
    Some(RateWindow {
        window_kind: Some(kind.to_string()),
        used_percent,
        raw_used_percent: None,
        resets_at: window.resets_at.clone(),
        window_minutes: Some(window_minutes),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: model_scope.map(str::to_owned),
    })
}

/// Normalize the `/api/oauth/usage` body to [`Usage`]. Pure — unit-testable.
///
/// Mapping: `five_hour` → primary (the session window), `seven_day` → secondary
/// (the weekly all-models window), and the model-scoped weekly (`seven_day_opus`
/// preferred, else `seven_day_sonnet`) → tertiary.
///
/// **This is where slot holes come from.** Each slot is filled from its own
/// independent optional field, so an account with a model-scoped weekly limit and
/// no all-models one emits `secondary: None` beside `tertiary: Some(..)`. The
/// three slots are positions, not a ranking, and nothing here fills a gap or
/// compacts the rest upward.
///
/// Anything walking these slots must therefore visit all three rather than stop
/// at the first absent one — see [`crate::model::windows`], which exists to make
/// that structural. A walk written as a search rather than a filter reads a
/// sparse account as having less usage than it does, and a consumer that stops
/// early reports the wrong constraint as binding.
pub fn normalize_usage(body: &[u8]) -> Result<Usage, FetchError> {
    normalize_response(body).map(|(usage, _)| usage)
}

/// Parse only the account-wide windows carried on model responses. Missing or
/// malformed utilization means no update, not an empty or zero-usage window.
pub fn call_windows(headers: &std::collections::BTreeMap<String, String>) -> Usage {
    let window = |suffix: &str, minutes, kind| {
        let prefix = format!("anthropic-ratelimit-unified-{suffix}");
        let fraction = headers
            .get(&format!("{prefix}-utilization"))?
            .parse::<f64>()
            .ok()?;
        if !fraction.is_finite() || fraction < 0.0 {
            return None;
        }
        let resets_at = headers
            .get(&format!("{prefix}-reset"))
            .and_then(|s| s.parse::<i64>().ok())
            .and_then(crate::env::epoch_to_iso8601);
        to_window(
            Some(&OAuthWindow {
                utilization: Some(fraction_to_percent(fraction)),
                resets_at,
                ..OAuthWindow::default()
            }),
            minutes,
            kind,
            None,
        )
    };
    Usage {
        unmetered_pools: None,
        primary: window(
            "5h",
            FIVE_HOUR_MINUTES,
            cortexkit_provider_usage::window_kind::FIVE_HOUR,
        ),
        secondary: window(
            "7d",
            SEVEN_DAY_MINUTES,
            cortexkit_provider_usage::window_kind::WEEKLY,
        ),
        tertiary: None,
        extra_rate_windows: None,
    }
}

/// A header utilization fraction as a percent, rounded to six decimal places.
///
/// Multiplying a decimal fraction by 100 in floating point leaves binary noise
/// (`0.14` becomes `14.000000000000002`), which then reaches the wire and every
/// renderer. The header states at most a few decimal places, so rounding to six
/// keeps every digit it gave while removing the noise.
fn fraction_to_percent(fraction: f64) -> f64 {
    (fraction.min(1.0) * 100.0 * 1e6).round() / 1e6
}

/// Normalize the body to its rate windows and the paid-overage pool, if any.
///
/// The pool never fails this call: see [`overage_pool`].
fn normalize_response(body: &[u8]) -> Result<(Usage, Option<Pool>), FetchError> {
    normalize_with_overage(body).map(|(usage, overage)| (usage, overage.unwrap_or(None)))
}

/// [`normalize_response`], keeping the reason a present `spend` was refused so
/// the provider can log it.
fn normalize_with_overage(
    body: &[u8],
) -> Result<(Usage, Result<Option<Pool>, OverageRefusal>), FetchError> {
    normalize_inventory(body).map(|(usage, _, pool, _, _, _)| (usage, pool))
}

/// Windows, the ones of which Claude stated only the whole percent, overage pool,
/// saved resets, a description of why a present
/// saved-reset block counted nothing (see [`inventory_shape`]), and the grants
/// held in memory for redemption (see [`crate::claude_resets::held_resets`]).
type NormalizedInventory = (
    Usage,
    Vec<LimitKind>,
    Result<Option<Pool>, OverageRefusal>,
    Result<Option<SavedResets>, &'static str>,
    Option<String>,
    Option<crate::claude_resets::HeldResets>,
);

fn normalize_inventory(body: &[u8]) -> Result<NormalizedInventory, FetchError> {
    let response: OAuthUsageResponse =
        crate::unread_keys::decode_reporting_unread(PROVIDER_NAME, body)
            .map_err(|e| FetchError::Decode(format!("anthropic usage not decodable: {e}")))?;
    let now = chrono::Utc::now();
    let shape = inventory_shape(response.cedar_ember.as_ref(), now);
    let held = crate::claude_resets::held_resets(response.cedar_ember.as_ref());
    let resets = saved_resets(response.cedar_ember, now);
    let pool = overage_pool(response.spend, response.extra_usage);
    let mut rounded: Vec<_> = [
        (LimitKind::FiveHours, &response.five_hour),
        (LimitKind::Week, &response.seven_day),
    ]
    .into_iter()
    .filter_map(|(kind, window)| {
        let window = window.as_ref()?;
        let (_, exact) = exact_percent(window.utilization, window.utilization_precise.as_ref())?;
        (!exact).then_some(kind)
    })
    .collect();
    let usage = Usage {
        unmetered_pools: None,
        primary: to_window(
            response.five_hour.as_ref(),
            FIVE_HOUR_MINUTES,
            cortexkit_provider_usage::window_kind::FIVE_HOUR,
            Some(cortexkit_provider_usage::model_scope::ALL),
        ),
        // The split describes `seven_day` only, so it goes on that window and
        // nowhere else.
        secondary: to_window(
            response.seven_day.as_ref(),
            SEVEN_DAY_MINUTES,
            cortexkit_provider_usage::window_kind::WEEKLY,
            Some(cortexkit_provider_usage::model_scope::ALL),
        )
        .map(|mut window| {
            window.breakdown = weekly_breakdown(response.seven_day_breakdown);
            window
        }),
        tertiary: to_window(
            response
                .seven_day_opus
                .as_ref()
                .or(response.seven_day_sonnet.as_ref()),
            SEVEN_DAY_MINUTES,
            cortexkit_provider_usage::window_kind::WEEKLY,
            Some(cortexkit_provider_usage::model_scope::SUBSET),
        ),
        extra_rate_windows: scoped_weekly_extras(
            &limit_entries(response.limits.as_ref()),
            &mut rounded,
        ),
    };
    Ok((usage, rounded, pool, resets, shape, held))
}

/// A successful attempt carrying the windows and, when there is one, the pool.
///
/// No pool leaves `pools` absent rather than empty: an empty list would state
/// that the provider reports no pools, which an unreadable or unobserved
/// `spend` does not establish.
fn success_attempt(
    observed: Option<AccountObservation>,
    source: &str,
    usage: Usage,
    pool: Option<Pool>,
) -> FetchAttempt {
    let mut attempt = FetchAttempt::success(observed, source, usage);
    attempt.pools = pool.map(|pool| vec![pool]);
    attempt
}

/// Count unpaused, started, unexpired resets on eligible accounts, bounded to
/// 200 grant records and 50 resets as in CodexBar v0.72.0. Identifiers and
/// `usable_now` are not read: this is inventory, not redemption eligibility.
fn saved_resets(
    raw: Option<serde_json::Value>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<SavedResets>, &'static str> {
    let Some(raw) = raw else { return Ok(None) };
    let eligible = raw
        .get("eligible")
        .and_then(serde_json::Value::as_bool)
        .ok_or("eligible")?;
    let grants = raw
        .get("grants")
        .and_then(serde_json::Value::as_array)
        .ok_or("grants")?;
    if grants.len() > 200 {
        return Err("grants");
    }
    if !eligible {
        return Ok(None);
    }
    let mut count = 0u32;
    let mut expiries = Vec::new();
    // Per kind, in publication order: how many resets and their expiries.
    let mut kinds: Vec<(&'static str, u32, Vec<chrono::DateTime<chrono::Utc>>)> =
        crate::claude_resets::KINDS
            .iter()
            .map(|kind| (*kind, 0, Vec::new()))
            .collect();
    for raw in grants {
        let Ok((resets_left, ends)) = grant_outcome(raw, now) else {
            continue;
        };
        if resets_left > i64::from(50 - count) {
            return Err("resets_left");
        }
        count += resets_left as u32;
        let kind = crate::claude_resets::grant_kind(raw);
        let group = kinds
            .iter_mut()
            .find(|(known, _, _)| *known == kind)
            .expect("grant_kind returns one of KINDS");
        group.1 += resets_left as u32;
        if let Some(end) = ends {
            expiries.extend(std::iter::repeat_n(end, resets_left as usize));
            group.2.push(end);
        }
    }
    // CodexBar omits empty usable inventories. Keep that absence on the wire
    // instead of turning an unknown or unusable grant count into a zero claim.
    if count == 0 {
        return Ok(None);
    }
    expiries.sort_unstable();
    Ok(Some(SavedResets {
        available_count: count,
        soonest_expires_at: expiries.first().copied().map(crate::rfc3339_canonical),
        credits: expiries
            .into_iter()
            .map(|date| CreditExpiry {
                expires_at: crate::rfc3339_canonical(date),
            })
            .collect(),
        // Every counted reset lands in exactly one kind, so the kinds' counts
        // add up to `available_count`.
        kinds: kinds
            .into_iter()
            .filter(|(_, count, _)| *count > 0)
            .map(|(kind, count, ends)| SavedResetKind {
                kind: kind.to_string(),
                available_count: count,
                soonest_expires_at: ends.into_iter().min().map(crate::rfc3339_canonical),
            })
            .collect(),
    }))
}

/// The resets one grant contributes and its expiry, or why it contributes none.
///
/// Mirrors CodexBar's `ClaudeLimitResetGrantResponse`: `resets_left` and `paused`
/// are required, `resets_total` and both bounds are optional, a bound that is
/// present but unreadable makes the grant malformed, and paused, used-up,
/// not-yet-started and expired grants are unavailable. `usable_now` is not read:
/// a saved reset counts even while Claude gates redemption.
///
/// The reason names a field and the JSON type it held, plus the date for a
/// timing exclusion. It never carries a grant's id or label: the id is a
/// redemption handle, and the label is the account's own text.
fn grant_outcome(
    raw: &serde_json::Value,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(i64, Option<chrono::DateTime<chrono::Utc>>), String> {
    let Some(grant) = raw.as_object() else {
        return Err(format!("grant is {}", json_kind(Some(raw))));
    };
    let resets_left = grant
        .get("resets_left")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| format!("resets_left is {}", json_kind(grant.get("resets_left"))))?;
    let paused = grant
        .get("paused")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| format!("paused is {}", json_kind(grant.get("paused"))))?;
    let resets_total = match grant.get("resets_total") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            value
                .as_i64()
                .ok_or_else(|| format!("resets_total is {}", json_kind(Some(value))))?,
        ),
    };
    let starts = reset_bound(grant, "starts_at")?;
    let ends = reset_bound(grant, "ends_at")?;
    if resets_left < 0 || resets_total.is_some_and(|total| total < resets_left) {
        return Err("resets_left outside 0..=resets_total".to_string());
    }
    if paused {
        return Err("paused".to_string());
    }
    if resets_left == 0 {
        return Err("used up".to_string());
    }
    if let Some(start) = starts.filter(|start| *start > now) {
        return Err(format!("starts {}", crate::rfc3339_canonical(start)));
    }
    if let Some(end) = ends.filter(|end| *end <= now) {
        return Err(format!("expired {}", crate::rfc3339_canonical(end)));
    }
    Ok((resets_left, ends))
}

/// An absent or null bound is open; a present one must be an RFC 3339 string.
fn reset_bound(
    grant: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
    match grant.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(raw)) => chrono::DateTime::parse_from_rfc3339(raw)
            .map(|date| Some(date.with_timezone(&chrono::Utc)))
            .map_err(|_| format!("{field} {raw:?} is not RFC 3339")),
        Some(other) => Err(format!("{field} is {}", json_kind(Some(other)))),
    }
}

fn json_kind(value: Option<&serde_json::Value>) -> &'static str {
    match value {
        None => "absent",
        Some(serde_json::Value::Null) => "null",
        Some(serde_json::Value::Bool(_)) => "a boolean",
        Some(serde_json::Value::Number(_)) => "a number",
        Some(serde_json::Value::String(_)) => "a string",
        Some(serde_json::Value::Array(_)) => "an array",
        Some(serde_json::Value::Object(_)) => "an object",
    }
}

/// Why a readable saved-reset block counted nothing, or `None` when it counted
/// something, was absent, or was unreadable (that case is logged by
/// [`AnthropicProvider::settle_resets`]).
///
/// Without this, "no saved resets" on the wire is a disjunction nobody can
/// read: an ineligible account, an account with none, and a grant shape this
/// decoder rejects all publish the same absence.
fn inventory_shape(
    raw: Option<&serde_json::Value>,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<String> {
    let raw = raw?;
    let eligible = raw.get("eligible")?.as_bool()?;
    let grants = raw.get("grants")?.as_array()?;
    if !eligible {
        return Some(format!("eligible=false, {} grant(s)", grants.len()));
    }
    if grants.is_empty() {
        return Some("eligible=true, no grants".to_string());
    }
    let mut reasons: Vec<String> = Vec::new();
    for grant in grants {
        match grant_outcome(grant, now) {
            Ok(_) => return None,
            Err(reason) => reasons.push(reason),
        }
    }
    Some(format!(
        "eligible=true, {} grant(s), none counted: {}",
        grants.len(),
        reasons.join("; ")
    ))
}

fn canonical_account_id(account_id: Option<String>) -> Option<String> {
    account_id
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// The organization a Claude account id names, if it names one.
///
/// The vault writes a per-organization Claude login's `account_id` as
/// `<account uuid>:<organization uuid>`; a login with one organization keeps
/// the bare account uuid and names none (`Ok(None)`). The OAuth token is the
/// same for every organization of a login, so a spend must address the
/// organization in the account id: the profile names only one of them. An id
/// with a colon that isn't exactly two uuids is an error rather than `None`,
/// so a malformed id never falls back to the profile's organization.
fn organization_in_account(account_id: &str) -> Result<Option<&str>, &'static str> {
    let Some((account, organization)) = account_id.split_once(':') else {
        return Ok(None);
    };
    // `Uuid::parse_str` also accepts the 32-digit, braced and `urn:uuid:`
    // spellings; only the hyphenated 36-character form belongs in a URL path.
    let is_uuid = |part: &str| part.len() == 36 && uuid::Uuid::parse_str(part).is_ok();
    if is_uuid(account) && is_uuid(organization) {
        Ok(Some(organization))
    } else {
        Err("account id names no valid organization")
    }
}

fn usage_request(url: &str, bearer: &str, user_agent: &str) -> JsonRequest {
    JsonRequest::get(url)
        .timeout(REQUEST_TIMEOUT)
        .bearer(bearer)
        .header(Header::new("Accept", "application/json"))
        .header(Header::new("Content-Type", "application/json"))
        .header(Header::new("anthropic-beta", BETA_HEADER))
        .header(Header::new("User-Agent", user_agent))
}

/// Names read off a usage-endpoint 429 as evidence: `retry-after` and every
/// header starting with this prefix.
///
/// An allow-list of response header names, so nothing else in the response --
/// and nothing from the request, including its `Authorization` header -- can
/// reach an error message or a log line through this path.
const RATE_LIMIT_HEADER_PREFIX: &str = "anthropic-ratelimit-";
/// At most this many rate-limit headers are kept from one response.
const MAX_RATE_LIMIT_HEADERS: usize = 16;
/// Characters kept from each rate-limit header value.
const RATE_LIMIT_VALUE_CHARS: usize = 80;
/// Byte limit on the header text placed in front of a 429's message. The
/// rendered prefix can run slightly longer: the brackets and, when cut, the
/// truncation marker are added around it.
const RATE_LIMIT_EVIDENCE_BYTES: usize = 512;

/// What a usage-endpoint 429 said about the limit being enforced.
///
/// Recorded because nobody knew whether Anthropic sends `retry-after` on this
/// endpoint or how long its window is: a restart once locked two accounts out
/// for over seventeen minutes with nothing logged that could say why
/// (insula#36). The headers ride in the attempt's error message, where the
/// stale-episode health metric and the logs show them.
struct RateLimitEvidence {
    rate_limited: RateLimited,
    /// `(name, value)`, `retry-after` first and the rest ordered by name, each
    /// value bounded.
    headers: Vec<(String, String)>,
}

impl RateLimitEvidence {
    fn from_refusal(refusal: &Refusal, now: chrono::DateTime<chrono::Utc>) -> Self {
        let retry_after = refusal.header("retry-after");
        let mut limits: Vec<(String, String)> = refusal
            .headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
            .filter(|(name, _)| name.starts_with(RATE_LIMIT_HEADER_PREFIX))
            .collect();
        limits.sort();
        let headers = retry_after
            .map(|value| ("retry-after".to_string(), value.to_string()))
            .into_iter()
            .chain(limits)
            .take(MAX_RATE_LIMIT_HEADERS)
            .map(|(name, value)| {
                let value: String = value.trim().chars().take(RATE_LIMIT_VALUE_CHARS).collect();
                (name, value)
            })
            .collect();
        Self {
            rate_limited: RateLimited {
                retry_after_secs: retry_after
                    .and_then(|value| crate::http::retry_after_seconds(value, now)),
            },
            headers,
        }
    }

    /// `[retry-after: 600; anthropic-ratelimit-...: ...]`, or `None` when the
    /// response carried none of the recorded headers.
    fn rendered(&self) -> Option<String> {
        if self.headers.is_empty() {
            return None;
        }
        let pairs: Vec<String> = self
            .headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}"))
            .collect();
        Some(format!(
            "[{}]",
            crate::text::truncate_for_wire(&pairs.join("; "), RATE_LIMIT_EVIDENCE_BYTES)
        ))
    }

    /// Which recorded headers were present, without their values. Values such
    /// as a reset time change on every refusal, so logging on a value change
    /// would log every 429; a change in which headers arrive is worth a line.
    fn header_names(&self) -> String {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        names.join(",")
    }

    /// Put the headers in front of the refusal's own words, so a reader of a
    /// bounded message (the health metric keeps a 160-byte prefix) sees them
    /// before the body is cut. A 429 that carried none is left untouched.
    fn annotate(&self, error: FetchError) -> FetchError {
        let Some(prefix) = self.rendered() else {
            return error;
        };
        let join = |rest: String| {
            if rest.trim().is_empty() {
                format!("{prefix} (no response body)")
            } else {
                format!("{prefix} {rest}")
            }
        };
        match error {
            FetchError::ProviderStatus(status, body) => {
                FetchError::ProviderStatus(status, join(body))
            }
            FetchError::Upstream(detail) => FetchError::Upstream(join(detail)),
            FetchError::Unreachable(detail) => FetchError::Unreachable(join(detail)),
            FetchError::Known(known) if known.cause.legacy() == crate::causes::Legacy::Upstream => {
                FetchError::known(join(known.detail), known.cause)
            }
            other => other,
        }
    }
}

/// The wait after an automatic use failed before any request was sent. It is
/// short because the reset may end within the 30 minutes of the spend bound.
const AUTO_USE_LOOKUP_RETRY_SECS: i64 = 5 * 60;

/// When the wait after a failed automatic use ends, and the reason logged until
/// then.
type AutoUseWait = (chrono::DateTime<chrono::Utc>, &'static str);

/// What [`AnthropicProvider::prepare_spend`] read for one redemption request.
/// It has no `Debug`: `bearer` must not be printed.
struct PreparedSpend {
    bearer: String,
    organization: String,
    record_version: u64,
}

/// The anthropic usage provider.
///
/// A clone shares every table, so a use of a saved reset can run on after the
/// poll that decided it; see [`AnthropicProvider::start_auto_use`].
#[derive(Clone)]
pub struct AnthropicProvider {
    /// Read at each decision, never kept, so a settings change applies live.
    config: LiveQuotaConfig,
    http: reqwest::Client,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    usage_url: String,
    /// The last `spend` refusal logged per handle stable id; a handle whose
    /// `spend` is readable or unstated has no entry. See [`refusal_needs_log`].
    overage_refusals: Arc<Mutex<HashMap<String, RefusalReason>>>,
    reset_refusals: Arc<Mutex<HashMap<String, &'static str>>>,
    /// Per handle stable id, the status with which the saved-reset opt-in was
    /// last refused; absent while the opt-in is accepted. See
    /// [`AnthropicProvider::settle_fallback`].
    inventory_fallbacks: Arc<Mutex<HashMap<String, u16>>>,
    /// Per handle stable id, the last logged reason a readable saved-reset
    /// block counted nothing. See [`inventory_shape`].
    inventory_shapes: Arc<Mutex<HashMap<String, String>>>,
    /// Per handle stable id, the rate-limit header names of the 429 last
    /// logged; absent while the usage endpoint is answering. See
    /// [`AnthropicProvider::settle_rate_limit`].
    rate_limits: Arc<Mutex<HashMap<String, String>>>,
    subscription: Arc<crate::claude_subscription::SubscriptionCache>,
    /// Per handle stable id, the account and the grants its latest successful
    /// poll stated; see [`AnthropicProvider::hold_grants`]. Memory only: a
    /// restart drops them until the next poll.
    held_grants: Arc<Mutex<HashMap<String, (String, crate::claude_resets::HeldResets)>>>,
    /// Per handle stable id and account, the organization the OAuth profile
    /// named, read when a reset is first spent. Memory only.
    organizations: Arc<Mutex<HashMap<(String, String), String>>>,
    reset_organizations_url: String,
    /// The redemption journal shared with Codex, opened on the first spend.
    reset_coordinator:
        Arc<std::sync::OnceLock<Result<Arc<crate::codex_resets::ResetCoordinator>, String>>>,
    /// Per account, the automatic use last started for it.
    auto_uses: Arc<Mutex<HashMap<String, tokio::task::JoinHandle<()>>>>,
    /// Per account, the time before which a failed automatic use is not
    /// followed by another. Memory only: after a restart the journal still
    /// holds a sent request back for the spend bound. A cooldown that Claude
    /// stated for longer is forgotten then, so one more request can be sent in
    /// it. Claude answers that with the cooldown again and nothing is used.
    auto_use_backoff: Arc<Mutex<HashMap<String, AutoUseWait>>>,
    /// Accounts an automatic request was sent for, until the scheduler takes
    /// them; see [`UsageProvider::take_redeemed_accounts`].
    redeemed: Arc<Mutex<Vec<String>>>,
    /// Uses by the older setting, until the registry takes them.
    automatic_uses: Arc<Mutex<Vec<crate::saved_resets::AutomaticUse>>>,
}

/// The shared rule's side of Claude: sending a use that it decided.
#[path = "anthropic_automatic.rs"]
mod automatic;

impl AnthropicProvider {
    /// A provider whose every Anthropic endpoint is under `base_url` (a local
    /// mock), with its redemption journal at `journal_path` instead of the
    /// environment's. For tests only.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn redemption_fixture(
        source: Arc<dyn CredentialSource>,
        base_url: &str,
        journal_path: std::path::PathBuf,
        resolution_time: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Self {
        let mut provider = Self::new_with_handle_loader(
            QuotaConfig::default(),
            Some(source),
            Arc::new(VaultHandleLoader::default()),
        );
        provider.usage_url = format!("{base_url}/api/oauth/usage");
        provider.reset_organizations_url = format!("{base_url}/api/organizations");
        provider.subscription = crate::claude_subscription::SubscriptionCache::with_profile_url(
            format!("{base_url}/api/oauth/profile"),
        );
        let journal = crate::codex_resets::RedemptionJournal::new(journal_path);
        let journal = match resolution_time {
            Some(at) => journal.with_resolution_time(at),
            None => journal,
        };
        let coordinator = crate::codex_resets::ResetCoordinator::new(journal)
            .map(Arc::new)
            .map_err(|error| error.to_string());
        let _ = provider.reset_coordinator.set(coordinator);
        provider
    }

    /// Decide automatic uses on `config`. For tests only.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn with_config(mut self, config: LiveQuotaConfig) -> Self {
        self.config = config;
        self
    }

    /// Wait until every automatic use started so far has ended. For tests only.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub async fn settle_auto_uses(&self) {
        let started: Vec<_> = self
            .auto_uses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .collect();
        for (_, task) in started {
            task.await.expect("an automatic use must not panic");
        }
    }

    /// Let `by` of every wait after a failed automatic use pass.
    #[cfg(test)]
    pub(crate) fn age_auto_use_wait(&self, by: chrono::Duration) {
        let mut waits = self.auto_use_backoff.lock().unwrap();
        for (until, _) in waits.values_mut() {
            *until -= by;
        }
    }

    #[cfg(test)]
    pub(crate) fn subscription_fixture(
        source: Arc<dyn CredentialSource>,
        loader: Arc<VaultHandleLoader>,
        usage_url: String,
        subscription: Arc<crate::claude_subscription::SubscriptionCache>,
    ) -> Self {
        let mut provider =
            Self::new_with_handle_loader(QuotaConfig::default(), Some(source), loader);
        provider.usage_url = usage_url;
        provider.subscription = subscription;
        provider
    }

    pub(crate) fn new_with_handle_loader(
        config: impl Into<LiveQuotaConfig>,
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            config: config.into(),
            http: crate::http::provider_client(),
            credential_source,
            handle_loader,
            usage_url: USAGE_URL.to_string(),
            overage_refusals: Arc::default(),
            reset_refusals: Arc::default(),
            inventory_fallbacks: Arc::default(),
            inventory_shapes: Arc::default(),
            rate_limits: Arc::default(),
            subscription: crate::claude_subscription::SubscriptionCache::new(),
            held_grants: Arc::default(),
            organizations: Arc::default(),
            reset_organizations_url: RESET_ORGANIZATIONS_URL.to_string(),
            reset_coordinator: Arc::default(),
            auto_uses: Arc::default(),
            auto_use_backoff: Arc::default(),
            redeemed: Arc::default(),
            automatic_uses: Arc::default(),
        }
    }

    /// Log a handle's `spend` refusal when it first appears, changes, or clears,
    /// and hand back the pool to publish (none when refused).
    fn settle_overage(
        &self,
        handle_id: &str,
        overage: Result<Option<Pool>, OverageRefusal>,
    ) -> Option<Pool> {
        let current = overage.as_ref().err().map(|refusal| refusal.reason);
        let mut refusals = self
            .overage_refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = refusals.get(handle_id).copied();
        if refusal_needs_log(previous, current) {
            match &overage {
                Err(refusal) => eprintln!(
                    "{LOG_TAG} warning: anthropic spend refused ({handle_id}): {}; spend keys [{}]; no overage pool published",
                    refusal.reason.as_str(),
                    refusal.spend_keys.join(", ")
                ),
                Ok(_) => eprintln!(
                    "{LOG_TAG} anthropic spend no longer refused ({handle_id})"
                ),
            }
        }
        match current {
            Some(reason) => refusals.insert(handle_id.to_string(), reason),
            None => refusals.remove(handle_id),
        };
        overage.unwrap_or(None)
    }

    fn settle_resets(
        &self,
        handle_id: &str,
        resets: Result<Option<SavedResets>, &'static str>,
    ) -> Option<SavedResets> {
        let current = resets.as_ref().err().copied();
        let mut refusals = self
            .reset_refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if refusals.get(handle_id).copied() != current {
            if let Some(field) = current {
                eprintln!("{LOG_TAG} warning: anthropic cedar_ember unreadable ({handle_id}): {field}; no saved resets published");
            }
        }
        match current {
            Some(field) => {
                refusals.insert(handle_id.to_string(), field);
            }
            None => {
                refusals.remove(handle_id);
            }
        }
        resets.unwrap_or(None)
    }

    /// Log, once per change, why this handle's saved-reset block counted
    /// nothing, and log once when it starts counting again.
    fn settle_shape(&self, handle_id: &str, shape: Option<String>) {
        let mut shapes = self
            .inventory_shapes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if shapes.get(handle_id) == shape.as_ref() {
            return;
        }
        match shape {
            Some(shape) => {
                eprintln!("{LOG_TAG} anthropic ({handle_id}): the saved-reset block counted nothing: {shape}");
                shapes.insert(handle_id.to_string(), shape);
            }
            None => {
                eprintln!("{LOG_TAG} anthropic ({handle_id}): the saved-reset block counts again");
                shapes.remove(handle_id);
            }
        }
    }

    /// Record whether this handle's saved-reset opt-in was refused, logging only
    /// when that changes. A refused opt-in costs a second request on every poll
    /// against Anthropic's per-account rate limit, and nothing on the wire shows
    /// it: the windows still publish and `savedResets` is simply absent, which
    /// is also what an account with no resets looks like.
    fn settle_fallback(&self, handle_id: &str, refused_with: Option<u16>) {
        let mut fallbacks = self
            .inventory_fallbacks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if fallbacks.get(handle_id).copied() == refused_with {
            return;
        }
        match refused_with {
            Some(status) => {
                eprintln!("{LOG_TAG} anthropic ({handle_id}): the saved-reset opt-in was refused with HTTP {status}; each poll now makes a second, ordinary usage request");
                fallbacks.insert(handle_id.to_string(), status);
            }
            None => {
                eprintln!("{LOG_TAG} anthropic ({handle_id}): the saved-reset opt-in is accepted again; one usage request per poll");
                fallbacks.remove(handle_id);
            }
        }
    }

    /// Log a usage-endpoint 429's headers when this handle starts being rate
    /// limited or the set of headers it is refused with changes, and log once
    /// when the endpoint answers again. `None` means the endpoint answered.
    fn settle_rate_limit(&self, handle_id: &str, evidence: Option<&RateLimitEvidence>) {
        let mut limits = self
            .rate_limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = evidence.map(RateLimitEvidence::header_names);
        if limits.get(handle_id) == current.as_ref() {
            return;
        }
        match (evidence, current) {
            (Some(evidence), Some(names)) => {
                let headers = evidence.rendered().unwrap_or_else(|| {
                    "no retry-after or anthropic-ratelimit-* headers".to_string()
                });
                eprintln!("{LOG_TAG} warning: anthropic usage endpoint answered HTTP 429 ({handle_id}): {headers}");
                limits.insert(handle_id.to_string(), names);
            }
            _ => {
                eprintln!("{LOG_TAG} anthropic usage endpoint answering again after HTTP 429 ({handle_id})");
                limits.remove(handle_id);
            }
        }
    }

    /// The optional query and CLI identity are rejected by some accounts or tiers.
    /// Retry only 400 and non-profile-scope 403, once, with the ordinary identity.
    /// 401 cannot change authentication; retrying 429 would spend Anthropic's
    /// per-account usage endpoint rate limit without helping the caller.
    ///
    /// A 429 also returns what it said about the limit, so the scheduler can
    /// use the upstream's requested wait within its own bounds; every other
    /// outcome returns `None` beside it.
    async fn inventory_body(
        &self,
        handle_id: &str,
        bearer: &str,
        vault: bool,
    ) -> (Result<Vec<u8>, FetchError>, Option<RateLimited>) {
        let url = format!("{}?cedar_ember=1", self.usage_url);
        let cli_ua = cli_user_agent();
        let mut result = usage_request(&url, bearer, &cli_ua)
            .send_provider_status_first_keeping_headers(&self.http, PROVIDER_NAME)
            .await;
        // The HTTP helper exposes only the first 200 characters of a refusal.
        // If a 403's missing user:profile permission appears later, retry once:
        // the ordinary request cannot change token permissions, so it returns
        // and publishes the same refusal. Anthropic's real scope error is shorter.
        let refused_with = match &result {
            Err(Refusal {
                error: FetchError::ProviderStatus(400, _),
                ..
            }) => Some(400),
            Err(Refusal {
                error: FetchError::ProviderStatus(403, excerpt),
                ..
            }) if !excerpt.contains("user:profile") => Some(403),
            _ => None,
        };
        // Only a decided outcome moves the record: a 401, 429 or transport
        // failure says nothing about whether the opt-in is accepted.
        if refused_with.is_some() || result.is_ok() {
            self.settle_fallback(handle_id, refused_with);
        }
        if refused_with.is_some() {
            result = usage_request(&self.usage_url, bearer, CLAUDE_CODE_UA)
                .send_provider_status_first_keeping_headers(&self.http, PROVIDER_NAME)
                .await;
        }
        let refusal = match result {
            Ok(response) => {
                self.settle_rate_limit(handle_id, None);
                return (Ok(response.body), None);
            }
            Err(refusal) => refusal,
        };
        let evidence = matches!(refusal.error, FetchError::ProviderStatus(429, _))
            .then(|| RateLimitEvidence::from_refusal(&refusal, chrono::Utc::now()));
        let mut error = refusal.error;
        if !vault {
            if let FetchError::ProviderStatus(status, excerpt) = error {
                error = crate::http::status_error(status, excerpt.as_bytes());
            }
        }
        match evidence {
            Some(evidence) => {
                self.settle_rate_limit(handle_id, Some(&evidence));
                (Err(evidence.annotate(error)), Some(evidence.rate_limited))
            }
            None => (Err(error), None),
        }
    }

    fn report_auth_failure(
        &self,
        handle: &CredentialHandle,
        record_version: u64,
        error: &FetchError,
    ) {
        crate::credential_source::report_vault_auth_failure(
            self.credential_source.as_ref(),
            handle,
            record_version,
            error,
        );
    }

    /// Keep the grants this handle's poll just read, for a later spend, or
    /// forget them when the poll stated none or named no account. A failed
    /// poll never reaches here, so the last readable grants stay held.
    fn hold_grants(
        &self,
        handle_id: &str,
        observed: Option<&AccountObservation>,
        held: Option<crate::claude_resets::HeldResets>,
    ) {
        let account = observed.and_then(|observed| observed.account_id.clone());
        let mut table = self
            .held_grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match (account, held) {
            (Some(account), Some(held)) => {
                table.insert(handle_id.to_string(), (account, held));
            }
            _ => {
                table.remove(handle_id);
            }
        }
    }

    /// Choose a grant for a new spend. The journal instead supplies the grant
    /// for a retry, even if it no longer appears in this inventory.
    fn grant_to_spend(
        &self,
        handle_id: &str,
        account_id: &str,
        kind: &str,
    ) -> (Option<String>, bool) {
        let table = self
            .held_grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((held_for, held)) = table.get(handle_id) else {
            return (None, false);
        };
        if held_for != account_id {
            return (None, false);
        }
        let now = chrono::Utc::now();
        (
            crate::claude_resets::choose_grant(held, kind, now).map(|grant| grant.id.clone()),
            held.proves_no_reset_left(now),
        )
    }

    /// The organization `account_id` belongs to, read once per handle and
    /// account from the same OAuth profile endpoint the subscription-dates
    /// check reads.
    async fn organization(
        &self,
        handle_id: &str,
        account_id: &str,
        bearer: &str,
    ) -> Result<String, &'static str> {
        let key = (handle_id.to_string(), account_id.to_string());
        if let Some(organization) = self
            .organizations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned()
        {
            return Ok(organization);
        }
        let organization = self.subscription.oauth_organization(bearer).await?;
        self.organizations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, organization.clone());
        Ok(organization)
    }

    /// Send one redemption request and hand back the 2xx body.
    async fn post_redeem(
        &self,
        bearer: &str,
        organization: &str,
        grant_id: &str,
        request_id: &str,
    ) -> Result<Vec<u8>, FetchError> {
        let url = format!(
            "{}/{organization}/reset_rate_limits",
            self.reset_organizations_url
        );
        JsonRequest::post_json(url, crate::claude_resets::redeem_body(grant_id, request_id))
            .timeout(REDEEM_TIMEOUT)
            .bearer(bearer)
            .redact_in_refusals(grant_id)
            .header(Header::new("anthropic-beta", BETA_HEADER))
            .header(Header::new("User-Agent", cli_user_agent()))
            .send_provider_status_first(&self.http, PROVIDER_NAME)
            .await
            .map(|response| response.body)
    }

    pub(crate) fn reset_coordinator(
        &self,
    ) -> Result<&Arc<crate::codex_resets::ResetCoordinator>, crate::codex_resets::SavedResetError>
    {
        self.reset_coordinator
            .get_or_init(|| {
                crate::codex_resets::ResetCoordinator::from_env()
                    .map(Arc::new)
                    .map_err(|error| error.to_string())
            })
            .as_ref()
            .map_err(|error| {
                crate::codex_resets::SavedResetError::ProviderUnavailable(error.clone())
            })
    }

    /// Apply `claude.auto_use_resets` to what one successful poll of an account
    /// read. The use runs in its own task, so the reading is handed over
    /// without waiting for it. One account has one such task at a time.
    fn start_auto_use(
        &self,
        handle: &CredentialHandle,
        account_id: Option<&str>,
        held: Option<&crate::claude_resets::HeldResets>,
        usage: &Usage,
        count: Option<u32>,
    ) {
        let policy = self.config.claude();
        let (true, Some(account_id), Some(held)) = (policy.is_enabled(), account_id, held) else {
            return;
        };
        let limit_secs = policy.older_limit_secs();
        let now = chrono::Utc::now();
        let Some(choice) = crate::claude_resets::auto_use(account_id, held, usage, limit_secs, now)
        else {
            return;
        };
        let mut started = self
            .auto_uses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if started
            .get(account_id)
            .is_some_and(|task| !task.is_finished())
        {
            return;
        }
        let (provider, handle, account) = (self.clone(), handle.clone(), account_id.to_string());
        let (held, usage) = (held.clone(), usage.clone());
        let task = tokio::spawn(async move {
            provider
                .run_auto_use(&handle, &account, choice, &held, &usage, count)
                .await;
        });
        started.insert(account_id.to_string(), task);
    }

    /// Send the chosen use, or log why it is withheld when that changed.
    /// `held` and `usage` are the reading that it was chosen from, and `count` is
    /// how many resets it published.
    async fn run_auto_use(
        &self,
        handle: &CredentialHandle,
        account_id: &str,
        choice: crate::claude_resets::AutoUse,
        held: &crate::claude_resets::HeldResets,
        usage: &Usage,
        count: Option<u32>,
    ) {
        use crate::codex_resets::{
            ClaudeSpendFence, ConsumeOutcome, SavedResetError, SPEND_BOUND_SECS,
        };
        let handle_id = handle.stable_id();
        let what = format!(
            "the {} saved reset ending {}",
            choice.kind,
            crate::rfc3339_canonical(choice.ends_at)
        );
        let now = chrono::Utc::now();
        let last_wait = self
            .auto_use_backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(account_id)
            .copied();
        let waiting = last_wait.filter(|(until, _)| *until > now);
        let spend_bound = chrono::Duration::seconds(SPEND_BOUND_SECS);
        let line = |reason| crate::claude_resets::withheld_line(account_id, reason, &what);
        // Without a readable journal nothing would stop a second use. The
        // cause is not logged: a decoding error can quote the journal's text.
        let Ok(coordinator) = self.reset_coordinator() else {
            // It stays so until a restart, so one line is enough.
            if last_wait.is_none() {
                self.back_off_auto_use(account_id, now + spend_bound, "journal_unusable");
                eprintln!("{LOG_TAG} {}", line("journal_unusable"));
            }
            return;
        };
        let withhold = |reason| {
            coordinator.announce_withheld(account_id, Some(&line(reason)));
        };
        // Something that may take a while to clear. The wait keeps its reason,
        // so it is logged once and not again as a wait.
        let withhold_and_wait = |reason, wait| {
            self.back_off_auto_use(account_id, chrono::Utc::now() + wait, reason);
            withhold(reason);
        };
        let lookup_retry = chrono::Duration::seconds(AUTO_USE_LOOKUP_RETRY_SECS);
        if let Some(reason) = choice.withheld.or(waiting.map(|(_, reason)| reason)) {
            return withhold(reason);
        }
        // With the setting and the time as they are at each call.
        let may_repeat = |grant_id: &str| {
            let limit_secs = self.config.claude().older_limit_secs();
            crate::claude_resets::may_repeat(held, grant_id, usage, limit_secs, chrono::Utc::now())
        };
        let chosen_grant = choice.grant_id.clone();
        let mut repeated_grant = None;
        let mut repeats_own_use = false;
        let fence =
            coordinator.claude_spend_fence(account_id, &choice.request_id, &chosen_grant, now);
        let (request_id, grant, action) = match fence {
            Ok(ClaudeSpendFence::Open { request_id }) => {
                (request_id, Some(choice.grant_id), "automatic use of")
            }
            // The journal supplies the grant that this request named first.
            Ok(ClaudeSpendFence::Unfinished {
                request_id,
                grant_id,
            }) => {
                if !may_repeat(&grant_id) {
                    return withhold("pending");
                }
                let same_use =
                    crate::claude_resets::request_number(&choice.request_id, &request_id).is_some();
                repeats_own_use = same_use;
                let action = if same_use {
                    "automatic use of"
                } else {
                    "an earlier unfinished request was repeated before"
                };
                repeated_grant = Some(grant_id);
                (request_id, None, action)
            }
            Ok(ClaudeSpendFence::Recent) => return withhold("spend_bound"),
            Ok(ClaudeSpendFence::LimitNotReached) => return withhold("limit_not_reached"),
            Ok(ClaudeSpendFence::Answered) => return withhold("already_answered"),
            Err(_) => return withhold_and_wait("journal_unusable", spend_bound),
        };
        let prepared = self
            .prepare_spend(handle, account_id, &request_id, grant.is_some(), false)
            .await;
        let spent = match prepared {
            Ok(prepared) => {
                // READ AGAIN AT THE MOMENT OF DECIDING. The vault read and the
                // organization lookup can take seconds, and a setting changed
                // or refused in that time must stop this use. The coordinator
                // asks once more when it holds the journal lock.
                let permitted = || {
                    self.config.check_user_file();
                    let limit_secs = self.config.claude().older_limit_secs();
                    let now = chrono::Utc::now();
                    crate::claude_resets::qualifies(held, &chosen_grant, usage, limit_secs, now)
                        && repeated_grant.as_deref().is_none_or(may_repeat)
                };
                if !permitted() {
                    return;
                }
                let prepared = &prepared;
                let spent = coordinator
                    .redeem_claude_if_permitted(
                        account_id,
                        &request_id,
                        chrono::Utc::now(),
                        grant.as_deref(),
                        permitted,
                        move |request_id, grant| {
                            self.post_spend(handle, prepared, request_id, grant)
                        },
                    )
                    .await;
                let Some(spent) = spent else { return };
                if !spent.consume_attempted {
                    return match spent.result {
                        // A request on another path got in first.
                        Ok(_)
                        | Err(
                            SavedResetError::RecentlyReset(_) | SavedResetError::RecentlySpent(_),
                        ) => withhold("spend_bound"),
                        Err(_) => withhold_and_wait("journal_unusable", spend_bound),
                    };
                }
                spent
            }
            Err(decided) => {
                return match decided.result {
                    Ok(_) => withhold("spend_bound"),
                    Err(SavedResetError::UnknownAccount) => {
                        withhold_and_wait("account_changed", lookup_retry)
                    }
                    // The credential or the organization is not known.
                    Err(_) => withhold_and_wait("lookup_failed", lookup_retry),
                };
            }
        };
        // Whatever the answer: after a lost one the reset may have happened.
        self.redeemed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(account_id.to_string());
        // To a first request, `already_redeemed` says that something else used
        // the reset. A manual request that was only repeated here isn't insula's.
        let own_use = match spent.result {
            Ok((ConsumeOutcome::Reset, _)) => repeated_grant.is_none() || repeats_own_use,
            Ok((ConsumeOutcome::AlreadyRedeemed, _)) => repeats_own_use,
            _ => false,
        };
        if own_use {
            self.automatic_uses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(crate::saved_resets::AutomaticUse {
                    provider: PROVIDER_NAME.to_string(),
                    credential_ref: handle.vault_credential_id().map(str::to_string),
                    request_id: request_id.clone(),
                    why: crate::saved_resets::Why::BeforeExpiry,
                    remaining: count.and_then(|count| count.checked_sub(1)),
                });
        }
        let outcome = match spent.result {
            Ok((outcome, _)) => outcome.as_code(),
            Err(error) => {
                let until = match &error {
                    SavedResetError::ProviderCooldown(Some(until)) => *until,
                    _ => chrono::Utc::now() + spend_bound,
                };
                self.back_off_auto_use(account_id, until, "backoff");
                crate::claude_resets::failure_word(&error)
            }
        };
        coordinator.announce_withheld(account_id, None);
        eprintln!("{LOG_TAG} anthropic ({handle_id}): {action} {what}: {outcome}");
    }

    fn back_off_auto_use(
        &self,
        account_id: &str,
        until: chrono::DateTime<chrono::Utc>,
        reason: &'static str,
    ) {
        self.auto_use_backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(account_id.to_string(), (until, reason));
    }

    /// Spend one of `account_id`'s saved resets of `kind`, on a caller's
    /// request. The automatic rule picks its own grant and never comes here.
    async fn spend_saved_reset(
        &self,
        handle: &CredentialHandle,
        account_id: &str,
        request_id: &str,
        kind: Option<&str>,
    ) -> crate::codex_resets::SavedResetResult {
        use crate::codex_resets::{SavedResetError, SavedResetResult};
        let Some(kind) = kind.and_then(crate::claude_resets::known_kind) else {
            return SavedResetResult::before_post(SavedResetError::InvalidRequest(format!(
                "kind must be one of {}",
                crate::claude_resets::KINDS.join(", ")
            )));
        };
        if !crate::claude_resets::valid_request_id(request_id) {
            return SavedResetResult::before_post(SavedResetError::InvalidRequest(
                "request_id must be at most 64 ASCII letters, digits, hyphens or underscores"
                    .to_string(),
            ));
        }
        let (grant, no_reset_left) = self.grant_to_spend(handle.stable_id(), account_id, kind);
        let prepared = match self
            .prepare_spend(
                handle,
                account_id,
                request_id,
                grant.is_some(),
                no_reset_left,
            )
            .await
        {
            Ok(prepared) => prepared,
            Err(decided) => return decided,
        };
        let coordinator = match self.reset_coordinator() {
            Ok(coordinator) => coordinator,
            Err(error) => return SavedResetResult::before_post(error),
        };
        let prepared = &prepared;
        coordinator
            .manual_redeem(
                PROVIDER_NAME,
                account_id,
                request_id,
                chrono::Utc::now(),
                grant.as_deref(),
                move |request_id, grant| self.post_spend(handle, prepared, request_id, grant),
            )
            .await
    }

    /// Everything a spend needs before it is written to the journal, or the
    /// result when it is decided without a request.
    async fn prepare_spend(
        &self,
        handle: &CredentialHandle,
        account_id: &str,
        request_id: &str,
        has_grant: bool,
        no_reset_left: bool,
    ) -> Result<PreparedSpend, crate::codex_resets::SavedResetResult> {
        use crate::codex_resets::{ConsumeOutcome, SavedResetError, SavedResetResult};
        let coordinator = self
            .reset_coordinator()
            .map_err(SavedResetResult::before_post)?;
        // A request id already answered replays its outcome before anything
        // else is read, so a retry needs no credential and sends nothing.
        match coordinator.saved_reset_outcome_for(PROVIDER_NAME, account_id, request_id) {
            Ok(Some(outcome)) => {
                return Err(SavedResetResult {
                    result: Ok(outcome),
                    consume_attempted: false,
                    no_reset_left: false,
                })
            }
            Ok(None) => {}
            Err(error) => {
                return Err(SavedResetResult::before_post(
                    SavedResetError::ProviderUnavailable(error.to_string()),
                ))
            }
        }
        if !has_grant {
            match coordinator.has_pending_saved_reset_for(PROVIDER_NAME, account_id) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(SavedResetResult {
                        result: Ok((ConsumeOutcome::NothingToReset, chrono::Utc::now())),
                        consume_attempted: false,
                        no_reset_left,
                    })
                }
                Err(error) => {
                    return Err(SavedResetResult::before_post(
                        SavedResetError::ProviderUnavailable(error.to_string()),
                    ))
                }
            }
        }
        self.read_spend_sign_in(handle, account_id)
            .await
            .map_err(SavedResetResult::before_post)
    }

    /// Read the sign-in and the organization that a use of `account_id`'s saved
    /// reset is sent with.
    async fn read_spend_sign_in(
        &self,
        handle: &CredentialHandle,
        account_id: &str,
    ) -> Result<PreparedSpend, crate::codex_resets::SavedResetError> {
        use crate::codex_resets::SavedResetError;
        let handle_id = handle.stable_id();
        let (Some(source), true) = (self.credential_source.as_ref(), handle.is_vault()) else {
            return Err(SavedResetError::UnknownAccount);
        };
        let mut credential = match crate::credential_source::get_vault_credential(
            source,
            handle,
            crate::credential_source::VAULT_READ_MIN_TTL_MS,
        )
        .await
        {
            Ok(credential) => credential,
            Err(_) => {
                return Err(SavedResetError::ProviderUnavailable(
                    "credential unavailable".into(),
                ))
            }
        };
        // A credential can rotate after the poll that held these grants. Never
        // spend through a replacement identity using the old account's grant.
        if canonical_account_id(credential.account_id.clone()).as_deref() != Some(account_id) {
            return Err(SavedResetError::UnknownAccount);
        }
        let record_version = credential.record_version;
        let Ok(bearer) = crate::credential_source::take_utf8_payload(&mut credential.payload)
        else {
            return Err(SavedResetError::ProviderUnavailable(
                "credential unreadable".into(),
            ));
        };
        let organization = match organization_in_account(account_id) {
            Ok(Some(organization)) => Ok(organization.to_string()),
            Ok(None) => self.organization(handle_id, account_id, &bearer).await,
            Err(reason) => Err(reason),
        };
        match organization {
            Ok(organization) => Ok(PreparedSpend {
                bearer,
                organization,
                record_version,
            }),
            Err(reason) => Err(SavedResetError::ProviderUnavailable(format!(
                "organization unavailable: {reason}"
            ))),
        }
    }

    /// Send the reserved request and read Claude's answer. The journal supplies
    /// both ids: a repeated request keeps the grant that it named first.
    async fn post_spend(
        &self,
        handle: &CredentialHandle,
        prepared: &PreparedSpend,
        request_id: String,
        grant: Option<String>,
    ) -> Result<crate::codex_resets::ConsumeOutcome, crate::codex_resets::SavedResetError> {
        use crate::codex_resets::SavedResetError;
        let bearer = &prepared.bearer;
        let grant = grant.expect("a Claude POST requires a reserved grant");
        match self
            .post_redeem(bearer, &prepared.organization, &grant, &request_id)
            .await
        {
            Ok(body) => match crate::claude_resets::map_reply(&body) {
                Err(SavedResetError::UndecidedRefusal(_)) => Err(
                    SavedResetError::UndecidedRefusal(crate::http::scrubbed_refusal_excerpt(
                        &body,
                        [bearer.as_str(), grant.as_str()],
                    )),
                ),
                Err(SavedResetError::ProviderDeclined { result, reason }) => {
                    let reason = reason.map(|reason| {
                        if reason.contains(grant.as_str()) || reason.contains(bearer.as_str()) {
                            "unrecognized".to_string()
                        } else {
                            reason
                        }
                    });
                    Err(SavedResetError::ProviderDeclined { result, reason })
                }
                answer => answer,
            },
            Err(error) => {
                self.report_auth_failure(handle, prepared.record_version, &error);
                Err(crate::claude_resets::map_failure(error))
            }
        }
    }

    async fn fetch_local_bearer(&self, handle_id: &str, bearer: &str) -> FetchAttempt {
        let (body, rate_limited) = self.inventory_body(handle_id, bearer, false).await;
        let result = body.and_then(|body| normalize_inventory(&body));
        match result {
            Ok((usage, rounded, overage, resets, shape, _)) => {
                self.settle_shape(handle_id, shape);
                let reading = crate::saved_resets::LimitReading::claude(&usage, &rounded, None);
                success_attempt(
                    Some(AccountObservation::new(None, None)),
                    "oauth",
                    usage,
                    self.settle_overage(handle_id, overage),
                )
                .with_limit_reading(reading)
                .with_saved_resets(self.settle_resets(handle_id, resets))
            }
            Err(error) => FetchAttempt::failure(None, None, error).with_rate_limited(rate_limited),
        }
    }

    async fn fetch_vault(&self, handle: &CredentialHandle) -> FetchAttempt {
        let handle_id = handle.stable_id();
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
            Err(error) => {
                // Name the failure class: the attempt only says that the account
                // wasn't confirmed, so without this nobody sees the cause when a
                // reading goes stale or disappears.
                eprintln!(
                    "{LOG_TAG} warning: anthropic vault credential.get failed ({handle_id}): {error:?}"
                );
                return FetchAttempt::unverified_vault_failure(error);
            }
        };
        let record_version = credential.record_version;
        let account_info = credential.account_info();
        let observed = Some(AccountObservation::new(
            canonical_account_id(credential.account_id.clone()),
            Some(record_version),
        ));
        let bearer = match crate::credential_source::take_utf8_payload(&mut credential.payload) {
            Ok(value) => value,
            Err(error) => return FetchAttempt::failure(observed, None, error),
        };

        // Billing works independently: a slow or expired web session must not
        // hold up this account's OAuth usage windows.
        self.subscription.queue(
            Arc::clone(credential_source),
            &self.handle_loader,
            handle,
            &credential,
            &bearer,
        );

        let (body, rate_limited) = self.inventory_body(handle_id, &bearer, true).await;
        let result = body.and_then(|body| normalize_inventory(&body));
        if let Err(error) = &result {
            self.report_auth_failure(handle, record_version, error);
        }
        match result {
            Ok((usage, rounded, overage, resets, shape, held)) => {
                let count = resets
                    .as_ref()
                    .ok()
                    .and_then(|resets| resets.as_ref())
                    .map(|resets| resets.available_count);
                self.settle_shape(handle_id, shape);
                let account_id = observed
                    .as_ref()
                    .and_then(|observed| observed.account_id.as_deref());
                self.start_auto_use(handle, account_id, held.as_ref(), &usage, count);
                let inventory = account_id
                    .zip(held.as_ref())
                    .map(|(account, held)| held.inventory(account, count, chrono::Utc::now()));
                let reading =
                    crate::saved_resets::LimitReading::claude(&usage, &rounded, inventory);
                self.hold_grants(handle_id, observed.as_ref(), held);
                let pool = self.settle_overage(handle_id, overage);
                let mut attempt = success_attempt(observed, "vault", usage, pool)
                    .with_limit_reading(reading)
                    .with_account_info(account_info)
                    .with_saved_resets(self.settle_resets(handle_id, resets));
                self.subscription
                    .apply(&self.handle_loader, handle, &credential, &mut attempt);
                attempt
            }
            Err(error) => FetchAttempt::failure(observed, Some("vault".to_string()), error)
                .with_rate_limited(rate_limited),
        }
    }
}

#[async_trait]
impl UsageProvider for AnthropicProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn reset_journal(&self) -> Option<Arc<crate::codex_resets::ResetCoordinator>> {
        self.reset_coordinator().ok().cloned()
    }

    async fn send_saved_reset(
        &self,
        order: crate::saved_resets::SavedResetOrder,
    ) -> crate::saved_resets::OrderResult {
        self.send_order(order).await
    }

    fn take_automatic_uses(&self) -> Vec<crate::saved_resets::AutomaticUse> {
        std::mem::take(
            &mut *self
                .automatic_uses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    fn take_redeemed_accounts(&self) -> Vec<String> {
        std::mem::take(
            &mut *self
                .redeemed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
        if self.credential_source.is_some() {
            let vault = self.handle_loader.anthropic_handles()?;
            if !vault.is_empty() {
                // Vault-only custody once anthropic vault handles exist: the
                // implicit-local lane (opencode auth.json) can never resolve an
                // account_id (opaque token, no identity in the usage payload),
                // so keeping it alongside labeled vault lanes would force the
                // emission gate to collapse every account into one unlabeled
                // entry. The vault also owns refresh, so its lanes strictly
                // dominate the local token for availability.
                return Ok(vault);
            }
        }
        Ok(vec![CredentialHandle::implicit()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.is_vault() {
            return self.fetch_vault(handle).await;
        }

        use crate::causes::{CredentialKind, Program};
        let (access, kind) = match opencode_auth::read_provider(OPENCODE_PROVIDER) {
            Ok(Some(OpencodeAuth::Oauth { access, .. })) => {
                (access, CredentialKind::Local(Program::OpenCode))
            }
            Ok(Some(OpencodeAuth::Api { key })) => (key, CredentialKind::Key),
            Ok(None) => {
                return FetchAttempt::failure(
                    None,
                    None,
                    FetchError::NoSession("no anthropic entry in opencode auth.json".to_string()),
                );
            }
            Err(error) => return FetchAttempt::failure(None, None, error),
        };
        let mut attempt = self.fetch_local_bearer(handle.stable_id(), &access).await;
        attempt.credential_kind = Some(kind);
        attempt
    }

    async fn use_saved_reset(
        &self,
        handle: &CredentialHandle,
        account_id: &str,
        // Claude accounts are never split into seats.
        _person_id: Option<&str>,
        request_id: &str,
        kind: Option<&str>,
    ) -> crate::codex_resets::SavedResetResult {
        self.spend_saved_reset(handle, account_id, request_id, kind)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use crate::credential_source::{VaultCredential, VaultGetError};
    use crate::provider::CredentialResolution;
    use crate::refresh::{next_slot_after_attempt, Incarnation, ProviderSlot};

    type Reports = Arc<Mutex<Vec<(u16, u64)>>>;

    #[test]
    fn vault_usage_defaults_to_the_anthropic_origin() {
        let (source, _) = source(Err(VaultGetError::Permanent));
        let provider = AnthropicProvider::new_with_handle_loader(
            QuotaConfig::default(),
            Some(source),
            Arc::new(VaultHandleLoader::default()),
        );
        let url = reqwest::Url::parse(&provider.usage_url).unwrap();
        assert_eq!(
            url.origin().ascii_serialization(),
            "https://api.anthropic.com"
        );
    }

    struct MockCredentialSource {
        get_result: Result<VaultCredential, VaultGetError>,
        reports: Reports,
    }

    #[async_trait]
    impl CredentialSource for MockCredentialSource {
        async fn get_scoped(
            &self,
            _credential_id: &str,
            min_ttl_ms: u64,
        ) -> Result<VaultCredential, VaultGetError> {
            assert_eq!(min_ttl_ms, 120_000);
            self.get_result.clone()
        }

        async fn report_auth_failure_scoped(
            &self,
            _credential_id: &str,
            provider_status: u16,
            record_version: u64,
        ) {
            self.reports
                .lock()
                .unwrap()
                .push((provider_status, record_version));
        }
    }

    fn source(
        get_result: Result<VaultCredential, VaultGetError>,
    ) -> (Arc<dyn CredentialSource>, Reports) {
        let reports = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(MockCredentialSource {
                get_result,
                reports: Arc::clone(&reports),
            }),
            reports,
        )
    }

    fn credential(payload: &[u8], record_version: u64) -> VaultCredential {
        VaultCredential {
            person_id: None,
            payload: payload.to_vec(),
            expires_at_ms: None,
            record_version,
            account_id: Some("   ".to_string()),
            email: None,
            org_name: None,
            project_id: None,
        }
    }

    fn test_provider(source: Arc<dyn CredentialSource>, usage_url: String) -> AnthropicProvider {
        let mut provider = AnthropicProvider::new_with_handle_loader(
            QuotaConfig::default(),
            Some(source),
            Arc::new(VaultHandleLoader::default()),
        );
        provider.usage_url = usage_url;
        provider
    }

    struct VaultOnlyProvider {
        provider: AnthropicProvider,
        handle: CredentialHandle,
    }

    #[async_trait]
    impl UsageProvider for VaultOnlyProvider {
        fn name(&self) -> &str {
            PROVIDER_NAME
        }

        fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
            Ok(vec![self.handle.clone()])
        }

        async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
            self.provider.fetch_handle(handle).await
        }
    }

    /// Serve one request and hand back what was sent, at this provider's path.
    ///
    /// Wraps the shared helper so the URL keeps the shape this provider
    /// builds against. The shared reader is used because a single socket read
    /// returns one TCP segment rather than the whole request, which makes any
    /// assertion about what was NOT sent pass without reading it.
    async fn serve_once(status: u16, body: Vec<u8>) -> (String, tokio::task::JoinHandle<String>) {
        let (base, task) = crate::loopback::serve_once(status, body).await;
        (format!("{base}/usage"), task)
    }

    async fn inventory_fetch(
        responses: Vec<(u16, String)>,
    ) -> (FetchAttempt, Vec<String>, Reports) {
        let responses = responses
            .into_iter()
            .map(|(status, body)| (status, String::new(), body))
            .collect();
        inventory_fetch_with_headers(responses).await
    }

    /// [`inventory_fetch`], with extra response header lines (each ending in
    /// `\r\n`) per response.
    async fn inventory_fetch_with_headers(
        responses: Vec<(u16, String, String)>,
    ) -> (FetchAttempt, Vec<String>, Reports) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}/usage", listener.local_addr().unwrap());
        let stop = tokio_util::sync::CancellationToken::new();
        let server_stop = stop.clone();
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            loop {
                let (mut stream, _) = tokio::select! {
                    _ = server_stop.cancelled() => break,
                    result = listener.accept() => result.unwrap(),
                };
                let request = crate::loopback::read_request(&mut stream).await;
                let (status, headers, body) = responses.get(requests.len()).cloned().unwrap_or((
                    500,
                    String::new(),
                    "unexpected retry".into(),
                ));
                requests.push(request);
                let response = format!("HTTP/1.1 {status} Response\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            requests
        });
        let (source, reports) = source(Ok(credential(b"synthetic-reset-token", 44)));
        let attempt = test_provider(source, url)
            .fetch_handle(&CredentialHandle::scoped("oauth:anthropic", "oauth"))
            .await;
        // Yield so the asynchronously dispatched vault auth-failure report
        // can reach the mock before the test examines its recorded calls.
        tokio::task::yield_now().await;
        stop.cancel();
        (attempt, server.await.unwrap(), reports)
    }

    fn inventory_payload(block: Option<serde_json::Value>) -> String {
        let mut body = serde_json::json!({
            "five_hour": {"utilization":12,"resets_at":"2099-01-01T00:00:00Z"},
            "seven_day": {"utilization":48,"resets_at":"2099-01-02T00:00:00Z"},
            "seven_day_breakdown": {"rows":[{"key":"claude_code","percent":100}]},
            "extra_usage": {"is_enabled":true,"monthly_limit":1000,"used_credits":300}
        });
        if let Some(block) = block {
            body["cedar_ember"] = block;
        }
        body.to_string()
    }

    // Synthetic eligible grants, including paused, expired and future grants,
    // derived from CodexBar v0.72.0
    // Tests/CodexBarTests/ClaudeOAuthResetCreditsTests.swift's eligibleBlock.
    // No live cedar_ember capture is available yet.
    fn eligible_inventory() -> serde_json::Value {
        serde_json::json!({"eligible":true,"grants":[
            {"id":"redemption-handle","label":"private grant","resets_left":2,"resets_total":2,
             "starts_at":"2020-01-01T00:00:00Z","ends_at":"2099-01-01T00:00:00Z","paused":false,"usable_now":false},
            {"resets_left":1,"paused":true},
            {"resets_left":1,"paused":false,"ends_at":"2020-01-01T00:00:00Z"},
            {"resets_left":1,"paused":false,"starts_at":"2099-01-01T00:00:00Z"}
        ]})
    }

    #[tokio::test]
    async fn first_request_opts_into_inventory_with_external_cli_identity() {
        let (attempt, requests, _) =
            inventory_fetch(vec![(200, inventory_payload(Some(eligible_inventory())))]).await;
        assert!(attempt.usage.is_ok());
        assert_eq!(requests.len(), 1);
        let request = requests[0].to_ascii_lowercase();
        assert!(request.starts_with("get /usage?cedar_ember=1 http/1.1\r\n"));
        assert!(request.contains("user-agent: claude-cli/2.1.282 (external, cli)\r\n"));
        assert!(request.contains("authorization: bearer synthetic-reset-token\r\n"));
        assert!(request.contains("anthropic-beta: oauth-2025-04-20\r\n"));
        assert!(request.contains("accept: application/json\r\n"));
        assert!(request.contains("content-type: application/json\r\n"));
    }

    async fn assert_inventory_fallback(status: u16) {
        let (attempt, requests, _) = inventory_fetch(vec![
            (status, "unsupported inventory".into()),
            (200, inventory_payload(None)),
        ])
        .await;
        assert_eq!(requests.len(), 2);
        assert!(requests[1].starts_with("GET /usage HTTP/1.1\r\n"));
        assert!(requests[1].contains("user-agent: claude-code/2.1.282\r\n"));
        assert!(requests[1].contains("authorization: Bearer synthetic-reset-token\r\n"));
        assert_eq!(attempt.usage.unwrap().primary.unwrap().used_percent, 12.0);
    }

    /// A 400, or a 403 that is not a missing-scope refusal, retries once with
    /// the ordinary identity and publishes the retry's windows.
    #[tokio::test]
    async fn inventory_400_or_403_without_profile_scope_retries_once() {
        for status in [400, 403] {
            assert_inventory_fallback(status).await;
        }
    }

    #[tokio::test]
    async fn inventory_403_with_profile_scope_never_retries() {
        // This missing user:profile permission error fits the HTTP helper's
        // 200-character excerpt. A diagnosis beyond that boundary deliberately
        // incurs one extra ordinary retry without changing token permissions.
        let body = SCOPE_REFUSAL.to_string();
        let (attempt, requests, reports) = inventory_fetch(vec![(403, body.clone())]).await;
        assert_eq!(requests.len(), 1);
        assert!(reports.lock().unwrap().is_empty());
        assert!(
            matches!(attempt.usage, Err(FetchError::ProviderStatus(403, excerpt)) if excerpt == body)
        );
    }

    const SCOPE_REFUSAL: &str = r#"{"type":"error","error":{"type":"permission_error","message":"OAuth token does not meet scope requirement user:profile"}}"#;

    #[tokio::test]
    async fn local_inventory_403_keeps_unauthorized_classification_and_scope_refusal() {
        let (url, request) = serve_once(403, SCOPE_REFUSAL.as_bytes().to_vec()).await;
        let (source, reports) = source(Ok(credential(b"synthetic-reset-token", 44)));
        let attempt = test_provider(source, url)
            .fetch_local_bearer("implicit", "synthetic-reset-token")
            .await;
        assert!(
            matches!(attempt.usage, Err(FetchError::Unauthorized(detail)) if detail == format!("HTTP 403: {SCOPE_REFUSAL}"))
        );
        assert!(request
            .await
            .unwrap()
            .starts_with("GET /usage?cedar_ember=1 HTTP/1.1\r\n"));
        assert!(reports.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn inventory_401_never_retries_and_reports_vault_auth_failure_once() {
        let (attempt, requests, reports) =
            inventory_fetch(vec![(401, "expired token".into())]).await;
        assert_eq!(requests.len(), 1);
        assert!(
            matches!(attempt.usage, Err(FetchError::ProviderStatus(401, body)) if body == "expired token")
        );
        assert_eq!(*reports.lock().unwrap(), vec![(401, 44)]);
    }

    #[tokio::test]
    async fn inventory_429_never_retries_and_keeps_rate_limit_status_and_excerpt() {
        let (attempt, requests, reports) = inventory_fetch(vec![
            (429, "per-account rate limit".into()),
            (200, inventory_payload(None)),
        ])
        .await;
        assert_eq!(requests.len(), 1);
        assert!(
            matches!(attempt.usage, Err(FetchError::ProviderStatus(429, body)) if body == "per-account rate limit")
        );
        assert!(reports.lock().unwrap().is_empty());
    }

    /// Anthropic's own 429 body, as observed: indented JSON naming the error.
    const RATE_LIMIT_REFUSAL: &str =
        "{\n  \"type\": \"error\",\n  \"error\": {\n    \"type\": \"rate_limit_error\"\n  }\n}";

    /// Drive one vault 429 through the provider and the scheduler, as the
    /// refresher does, and return the attempt's error text, the slot's health
    /// message and how far out the next attempt was scheduled.
    async fn claude_429_through_the_scheduler(headers: String) -> (String, String, Duration) {
        let (attempt, requests, reports) =
            inventory_fetch_with_headers(vec![(429, headers, RATE_LIMIT_REFUSAL.to_string())])
                .await;
        assert_eq!(requests.len(), 1, "a 429 must never be retried in-fetch");
        assert!(reports.lock().unwrap().is_empty());
        let error = attempt
            .usage
            .as_ref()
            .expect_err("a 429 is a failed attempt")
            .to_string();
        let start = std::time::Instant::now();
        let slot = next_slot_after_attempt(
            &ProviderSlot::due_now(start, Incarnation::from_counter(1)),
            PROVIDER_NAME,
            attempt,
            start,
            start,
        );
        (
            error,
            slot.last_failure_message.unwrap_or_default(),
            slot.next_due_at.saturating_duration_since(start),
        )
    }

    #[tokio::test]
    async fn a_429_with_retry_after_600_schedules_the_next_attempt_600_seconds_out() {
        let (_, _, wait) =
            claude_429_through_the_scheduler("retry-after: 600\r\n".to_string()).await;
        assert_eq!(
            wait,
            Duration::from_secs(600),
            "the usage endpoint's retry-after must set the next attempt"
        );
    }

    #[tokio::test]
    async fn a_429_with_an_http_date_retry_after_schedules_from_that_date() {
        let at = chrono::Utc::now() + chrono::Duration::seconds(600);
        let header = format!(
            "retry-after: {}\r\n",
            at.format("%a, %d %b %Y %H:%M:%S GMT")
        );
        let (_, _, wait) = claude_429_through_the_scheduler(header).await;
        // Whole seconds on the wire and the time the fetch took can each cost
        // one second, never more.
        assert!(
            (Duration::from_secs(597)..=Duration::from_secs(600)).contains(&wait),
            "an HTTP-date retry-after must set the next attempt: {wait:?}"
        );
    }

    #[tokio::test]
    async fn a_429_records_its_rate_limit_headers_in_the_error_message() {
        let headers = "retry-after: 600\r\n\
                       anthropic-ratelimit-unified-status: rejected\r\n\
                       anthropic-ratelimit-unified-reset: 1790000000\r\n\
                       x-unrelated: not recorded\r\n"
            .to_string();
        let (error, health, _) = claude_429_through_the_scheduler(headers).await;
        assert!(
            error.starts_with(
                "provider returned HTTP 429: [retry-after: 600; \
                 anthropic-ratelimit-unified-reset: 1790000000; \
                 anthropic-ratelimit-unified-status: rejected] {"
            ),
            "a 429's rate-limit headers must lead its error message: {error}"
        );
        assert!(error.contains("rate_limit_error"), "{error}");
        // Only the allow-listed response headers, and never the request's
        // credential.
        assert!(!error.contains("x-unrelated"), "{error}");
        assert!(!error.contains("synthetic-reset-token"), "{error}");
        assert!(
            !error.to_ascii_lowercase().contains("authorization"),
            "{error}"
        );
        // The health metric keeps a 160-byte prefix; the stated wait is in it.
        assert!(health.contains("retry-after: 600"), "{health}");
    }

    #[tokio::test]
    async fn a_429_without_rate_limit_headers_still_marks_the_attempt_rate_limited() {
        let (attempt, _, _) = inventory_fetch(vec![(429, RATE_LIMIT_REFUSAL.to_string())]).await;
        assert_eq!(
            attempt.rate_limited,
            Some(RateLimited {
                retry_after_secs: None
            })
        );
        // Nothing to record, so the message is the refusal's own words alone.
        assert!(
            matches!(attempt.usage, Err(FetchError::ProviderStatus(429, body)) if body == RATE_LIMIT_REFUSAL)
        );
    }

    #[tokio::test]
    async fn only_a_429_marks_the_attempt_rate_limited() {
        for status in [401, 403, 500, 503] {
            let (attempt, _, _) = inventory_fetch_with_headers(vec![(
                status,
                "retry-after: 600\r\n".to_string(),
                "refused".to_string(),
            )])
            .await;
            assert_eq!(attempt.rate_limited, None, "HTTP {status}");
        }
        let (attempt, _, _) = inventory_fetch(vec![(200, inventory_payload(None))]).await;
        assert!(attempt.usage.is_ok());
        assert_eq!(attempt.rate_limited, None);
    }

    #[tokio::test]
    async fn a_local_bearer_429_carries_retry_after_and_its_headers_too() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}/usage", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            crate::loopback::read_request(&mut stream).await;
            let response = format!(
                "HTTP/1.1 429 Too Many Requests\r\nretry-after: 900\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{RATE_LIMIT_REFUSAL}",
                RATE_LIMIT_REFUSAL.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        let (source, _) = source(Ok(credential(b"synthetic-reset-token", 44)));
        let attempt = test_provider(source, url)
            .fetch_local_bearer("implicit", "synthetic-reset-token")
            .await;
        server.await.unwrap();
        assert_eq!(
            attempt.rate_limited,
            Some(RateLimited {
                retry_after_secs: Some(900)
            })
        );
        let error = attempt.usage.expect_err("a 429 is a failed attempt");
        assert!(
            error.is_legacy(crate::causes::Legacy::Upstream),
            "{error:?}"
        );
        assert!(
            error
                .to_string()
                .starts_with("upstream error: [retry-after: 900] HTTP 429: {"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn inventory_fallback_refusal_publishes_retry_status_and_never_retries_twice() {
        for status in [400, 403, 401, 429, 500] {
            let (attempt, requests, reports) = inventory_fetch(vec![
                (400, "optional inventory refused".into()),
                (status, "ordinary usage refused".into()),
            ])
            .await;
            assert_eq!(requests.len(), 2);
            assert!(
                matches!(attempt.usage, Err(FetchError::ProviderStatus(code, body)) if code == status && body == "ordinary usage refused")
            );
            assert_eq!(reports.lock().unwrap().len(), usize::from(status == 401));
        }
    }

    #[tokio::test]
    async fn present_inventory_publishes_available_count_and_expiries_without_relaxing_windows() {
        let (attempt, _, _) =
            inventory_fetch(vec![(200, inventory_payload(Some(eligible_inventory())))]).await;
        let saved = attempt.saved_resets.unwrap();
        assert_eq!(saved.available_count, 2);
        assert_eq!(
            saved.soonest_expires_at.as_deref(),
            Some("2099-01-01T00:00:00.000000000+00:00")
        );
        assert_eq!(saved.credits.len(), 2);
        assert!(saved
            .credits
            .iter()
            .all(|credit| credit.expires_at == "2099-01-01T00:00:00.000000000+00:00"));
        let primary = attempt.usage.unwrap().primary.unwrap();
        assert_eq!(primary.used_percent, 12.0);
        assert_eq!(primary.raw_used_percent, None);
    }

    #[tokio::test]
    async fn absent_inventory_publishes_no_saved_resets_not_zero() {
        let (attempt, _, _) = inventory_fetch(vec![(200, inventory_payload(None))]).await;
        assert!(attempt.saved_resets.is_none());
        assert_eq!(attempt.usage.unwrap().primary.unwrap().used_percent, 12.0);
    }

    #[tokio::test]
    async fn malformed_inventory_publishes_no_saved_resets_and_preserves_rate_windows() {
        for block in [
            serde_json::json!({}),
            serde_json::json!({"eligible":true}),
            serde_json::json!({"eligible":true,"grants":"unreadable"}),
            serde_json::json!({"eligible":"yes","grants":[]}),
        ] {
            let (attempt, _, _) =
                inventory_fetch(vec![(200, inventory_payload(Some(block)))]).await;
            assert!(attempt.saved_resets.is_none());
            assert_eq!(
                serde_json::to_value(attempt.usage.unwrap()).unwrap(),
                serde_json::to_value(normalize_usage(inventory_payload(None).as_bytes()).unwrap())
                    .unwrap()
            );
        }
    }

    #[test]
    fn malformed_grants_are_skipped_without_hiding_valid_grants() {
        let mut block = eligible_inventory();
        block["grants"].as_array_mut().unwrap().extend([
            serde_json::json!({"resets_left":1}),
            serde_json::json!({"resets_left":-1,"paused":false}),
            serde_json::json!({"resets_left":3,"resets_total":2,"paused":false}),
            serde_json::json!({"resets_left":1,"paused":false,"ends_at":"invalid"}),
            serde_json::json!({"resets_left":1,"paused":false,"starts_at":42}),
            serde_json::json!("broken grant"),
        ]);
        assert_eq!(
            saved_resets(Some(block), chrono::Utc::now())
                .unwrap()
                .unwrap()
                .available_count,
            2
        );
    }

    #[test]
    fn inventory_bounds_and_unknown_counts_never_become_zero() {
        let now = chrono::Utc::now();
        for block in [
            serde_json::json!({"eligible":true,"grants":vec![serde_json::json!({});201]}),
            serde_json::json!({"eligible":true,"grants":[{"resets_left":51,"paused":false}]}),
        ] {
            assert!(saved_resets(Some(block), now).is_err());
        }
        for block in [
            serde_json::json!({"eligible":false,"grants":[]}),
            serde_json::json!({"eligible":true,"grants":[]}),
            serde_json::json!({"eligible":true,"grants":[{}]}),
        ] {
            assert!(saved_resets(Some(block), now).unwrap().is_none());
        }
        // The grant-count bound is inclusive: 200 grants are read, and only the
        // 201st above refuses the block.
        let at_bound =
            serde_json::json!({"eligible":true,"grants":vec![serde_json::json!({});200]});
        assert!(saved_resets(Some(at_bound), now).is_ok());
        let block =
            serde_json::json!({"eligible":true,"grants":[{"resets_left":50,"paused":false}]});
        let saved = saved_resets(Some(block), now).unwrap().unwrap();
        assert_eq!(saved.available_count, 50);
        assert!(saved.credits.is_empty());
        assert!(saved.soonest_expires_at.is_none());
    }

    /// A readable block that counts nothing says why, grant by grant, so an
    /// account with no resets can be told apart from a grant shape this decoder
    /// rejects. The description must never carry a grant's id or label.
    #[test]
    fn a_block_that_counts_nothing_names_each_grants_reason_without_ids() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-10-06T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let block = serde_json::json!({"eligible":true,"grants":[
            {"id":"redemption-handle","label":"private grant","resets_left":1,"paused":true},
            {"id":"redemption-handle","resets_left":1},
            {"resets_left":1,"paused":false,"ends_at":"Oct 12"},
            {"resets_left":1,"paused":false,"starts_at":"2026-10-07T00:00:00Z"},
            {"resets_left":0,"paused":false}
        ]});
        let shape = inventory_shape(Some(&block), now).unwrap();
        assert_eq!(
            shape,
            "eligible=true, 5 grant(s), none counted: paused; paused is absent; \
             ends_at \"Oct 12\" is not RFC 3339; \
             starts 2026-10-07T00:00:00.000000000+00:00; used up"
        );
        assert!(!shape.contains("redemption-handle") && !shape.contains("private grant"));
        // The same grants publish no inventory, which is what the line explains.
        assert!(saved_resets(Some(block), now).unwrap().is_none());

        assert_eq!(
            inventory_shape(
                Some(&serde_json::json!({"eligible":false,"grants":[{}]})),
                now
            )
            .as_deref(),
            Some("eligible=false, 1 grant(s)")
        );
        // Any counted grant means there is nothing to explain.
        let counted = serde_json::json!({"eligible":true,"grants":[
            {"resets_left":1,"paused":true},
            {"resets_left":1,"paused":false}
        ]});
        assert_eq!(inventory_shape(Some(&counted), now), None);
        assert_eq!(inventory_shape(None, now), None);
    }

    /// Counted resets are grouped by what they restore, by Claude Code's rule,
    /// and the groups add up to the total. Uncounted grants (paused here)
    /// join no group, while `usable_now` changes neither count.
    #[test]
    fn counted_resets_are_grouped_by_kind_and_the_kinds_add_up() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-10-06T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let block = serde_json::json!({"eligible":true,"next_grant_id":"g1","grants":[
            {"id":"g1","label":"private grant","resets_left":2,"paused":false,"type":"session",
             "ends_at":"2026-12-01T00:00:00Z"},
            {"id":"g2","resets_left":1,"paused":false,"clears":["five_hour"],
             "ends_at":"2026-11-01T00:00:00Z"},
            {"id":"g3","resets_left":1,"paused":false,"clears":["seven_day","seven_day_opus"]},
            {"id":"g4","resets_left":1,"paused":false,"gives_back_weekly":true,"type":"weekly",
             "ends_at":"2026-10-20T00:00:00Z"},
            {"id":"g5","resets_left":1,"paused":false,"clears":["five_hour","seven_day"],
             "usable_now":false},
            {"id":"g6","resets_left":1,"paused":true,"type":"weekly"}
        ]});
        let saved = saved_resets(Some(block), now).unwrap().unwrap();
        assert_eq!(saved.available_count, 6);
        let kinds = serde_json::to_value(&saved.kinds).unwrap();
        assert_eq!(
            kinds,
            serde_json::json!([
                {"kind":"session","availableCount":3,
                 "soonestExpiresAt":"2026-11-01T00:00:00.000000000+00:00"},
                {"kind":"weekly","availableCount":1},
                {"kind":"full","availableCount":1},
                {"kind":"model_weekly","availableCount":1,
                 "soonestExpiresAt":"2026-10-20T00:00:00.000000000+00:00"}
            ])
        );
        assert_eq!(
            saved
                .kinds
                .iter()
                .map(|kind| kind.available_count)
                .sum::<u32>(),
            saved.available_count
        );
        let wire = serde_json::to_string(&saved).unwrap();
        for secret in ["g1", "g2", "g4", "private grant", "next_grant"] {
            assert!(!wire.contains(secret), "{secret} reached the wire: {wire}");
        }
    }

    #[tokio::test]
    async fn grant_ids_never_appear_in_serialized_account_entry() {
        let (url, _) = serve_once(
            200,
            inventory_payload(Some(eligible_inventory())).into_bytes(),
        )
        .await;
        let (source, _) = source(Ok(credential(b"synthetic-reset-token", 44)));
        let registry = crate::Registry::new(vec![Box::new(VaultOnlyProvider {
            provider: test_provider(source, url),
            handle: CredentialHandle::scoped("oauth:anthropic", "oauth"),
        })]);
        registry
            .refresh_tick(&tokio_util::sync::CancellationToken::new())
            .await;
        let entries = registry.get_usage(Some(PROVIDER_NAME)).await;
        let wire = serde_json::to_value(&entries[0]).unwrap();
        assert_eq!(wire["savedResets"]["availableCount"], 2);
        // A grant stating neither a type nor what it clears is a full reset.
        assert_eq!(
            wire["savedResets"]["kinds"],
            serde_json::json!([{"kind": "full", "availableCount": 2,
                "soonestExpiresAt": "2099-01-01T00:00:00.000000000+00:00"}])
        );
        let json = wire.to_string();
        assert!(!json.contains("redemption-handle"));
        assert!(!json.contains("private grant"));
        assert!(!json.contains("cedar_ember"));
    }

    /// A refused opt-in is recorded per handle and cleared when a later poll's
    /// opt-in succeeds, so the log line marks each transition once rather than
    /// every poll. 401 and 429 must not move the record either way.
    #[tokio::test]
    async fn opt_in_refusal_is_recorded_per_handle_and_cleared_when_accepted() {
        let (unused_source, _) = source(Err(VaultGetError::Permanent));
        let provider = test_provider(unused_source, "unused".into());
        provider.settle_fallback("account-a", Some(400));
        provider.settle_fallback("account-b", Some(403));
        assert_eq!(
            provider
                .inventory_fallbacks
                .lock()
                .unwrap()
                .get("account-a"),
            Some(&400)
        );
        provider.settle_fallback("account-a", None);
        assert_eq!(
            *provider.inventory_fallbacks.lock().unwrap(),
            HashMap::from([("account-b".to_string(), 403)])
        );

        // Through the real request path: an accepted opt-in clears nothing it
        // never set, and a 429 leaves an existing refusal record in place.
        let (url, _) = serve_once(429, b"per-account rate limit".to_vec()).await;
        let (token_source, _) = source(Ok(credential(b"token", 1)));
        let provider = test_provider(token_source, url);
        provider.settle_fallback("h", Some(400));
        let _ = provider.inventory_body("h", "token", true).await;
        assert_eq!(
            provider.inventory_fallbacks.lock().unwrap().get("h"),
            Some(&400)
        );
    }

    #[test]
    fn inventory_refusal_state_is_per_handle_and_clears_when_readable() {
        let (source, _) = source(Err(VaultGetError::Permanent));
        let provider = test_provider(source, "unused".into());
        for _ in 0..2 {
            assert!(provider.settle_resets("account-a", Err("grants")).is_none());
        }
        assert_eq!(
            provider.reset_refusals.lock().unwrap().get("account-a"),
            Some(&"grants")
        );
        provider.settle_resets("account-b", Err("eligible"));
        provider.settle_resets("account-a", Ok(None));
        assert_eq!(provider.reset_refusals.lock().unwrap().len(), 1);
        assert_eq!(
            provider.reset_refusals.lock().unwrap().get("account-b"),
            Some(&"eligible")
        );
    }

    #[test]
    fn vault_handles_replace_the_implicit_local_lane() {
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[
            ("oauth:anthropic", "oauth"),
            ("oauth:anthropic:ufuk2", "oauth"),
            ("oauth:xai", "oauth"),
        ]);
        let (source, _) = source(Err(VaultGetError::Permanent));
        let provider =
            AnthropicProvider::new_with_handle_loader(QuotaConfig::default(), Some(source), loader);
        let handles = provider.handles().unwrap();
        assert_eq!(handles.len(), 2);
        assert!(handles.iter().all(CredentialHandle::is_vault));
        assert_eq!(handles[0].stable_id(), "oauth:anthropic");
        assert_eq!(handles[1].stable_id(), "oauth:anthropic:ufuk2");
    }

    #[test]
    fn implicit_local_lane_survives_when_no_vault_handles_are_mapped() {
        let (source, _) = source(Err(VaultGetError::Permanent));
        let provider = AnthropicProvider::new_with_handle_loader(
            QuotaConfig::default(),
            Some(source),
            Arc::new(VaultHandleLoader::default()),
        );
        assert_eq!(
            provider.handles().unwrap(),
            vec![CredentialHandle::implicit()]
        );
    }

    #[tokio::test]
    async fn vault_happy_path_uses_served_bearer_and_record_version() {
        let body = br#"{"five_hour":{"utilization":12.0,"resets_at":null}}"#.to_vec();
        let (url, request) = serve_once(200, body).await;
        let mut vault_credential = credential(b"anthropic-vault-token", 27);
        vault_credential.email = Some("user@example.com".to_string());
        vault_credential.org_name = Some("Example Org".to_string());
        let (source, _) = source(Ok(vault_credential));
        let provider = test_provider(source, url);
        let attempt = provider
            .fetch_handle(&CredentialHandle::scoped("oauth:anthropic", "oauth"))
            .await;

        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert_eq!(
            attempt.observed.unwrap(),
            AccountObservation::new(None, Some(27))
        );
        let account_info = attempt.account_info.as_ref().unwrap();
        assert_eq!(account_info.email.as_deref(), Some("user@example.com"));
        assert_eq!(account_info.org_name.as_deref(), Some("Example Org"));
        assert_eq!(account_info.plan_type, None);
        assert_eq!(attempt.usage.unwrap().primary.unwrap().used_percent, 12.0);
        assert!(request
            .await
            .unwrap()
            .to_ascii_lowercase()
            .contains("authorization: bearer anthropic-vault-token"));
    }

    #[tokio::test]
    async fn vault_happy_path_serves_one_unlabeled_entry() {
        let body = br#"{"five_hour":{"utilization":7.0,"resets_at":null}}"#.to_vec();
        let (url, _) = serve_once(200, body).await;
        let (source, _) = source(Ok(credential(b"anthropic-vault-token", 28)));
        let handle = CredentialHandle::scoped("oauth:anthropic", "oauth");
        let registry = crate::Registry::new(vec![Box::new(VaultOnlyProvider {
            provider: test_provider(source, url),
            handle,
        })]);

        registry
            .refresh_tick(&tokio_util::sync::CancellationToken::new())
            .await;
        let entries = registry.get_usage(Some(PROVIDER_NAME)).await;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].account, None);
        assert_eq!(
            entries[0]
                .usage
                .as_ref()
                .unwrap()
                .primary
                .as_ref()
                .unwrap()
                .used_percent,
            7.0
        );
    }

    #[tokio::test]
    async fn failed_get_is_unverified_and_clears_prior_observation() {
        let (source, _) = source(Err(VaultGetError::Transient));
        let provider = test_provider(source, "http://unused.invalid".to_string());
        let attempt = provider
            .fetch_handle(&CredentialHandle::scoped("oauth:anthropic", "oauth"))
            .await;
        assert_eq!(
            attempt.credential_resolution,
            CredentialResolution::Unverified
        );

        let now = std::time::Instant::now();
        let cold = ProviderSlot::due_now(now, Incarnation::from_counter(1));
        let prior = next_slot_after_attempt(
            &cold,
            PROVIDER_NAME,
            FetchAttempt::success(
                Some(AccountObservation::new(
                    Some("prior-account".to_string()),
                    Some(1),
                )),
                "vault",
                Usage::default(),
            ),
            now,
            now,
        );
        let next = next_slot_after_attempt(&prior, PROVIDER_NAME, attempt, now, now);
        // The prior account's USAGE must not survive an unverified identity. The
        // entry itself does survive, as a verdict carrying no account and no
        // windows: dropping it too publishes the ABSENT shape for a credential
        // this module reached and found unusable, which a consumer reads as "not
        // fetched yet" (insula#8, measured).
        let entry = next.entry.as_ref().expect("the verdict stays visible");
        assert!(entry.usage.is_none(), "no window may cross an identity");
        assert!(entry.account.is_none(), "and it attributes nothing");
        assert!(entry.error.is_some(), "the failure is stated, not implied");
        assert!(next.label_in_flux);
        assert!(next.last_success_at.is_none());
    }

    #[tokio::test]
    async fn vault_401_reports_served_version_while_local_keeps_legacy_error() {
        let (vault_url, _) = serve_once(401, Vec::new()).await;
        let (source, reports) = source(Ok(credential(b"anthropic-vault-token", 44)));
        let mut provider = test_provider(Arc::clone(&source), vault_url);
        let vault = provider
            .fetch_handle(&CredentialHandle::scoped("oauth:anthropic", "oauth"))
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
        let (local_url, _) = serve_once(401, Vec::new()).await;
        provider.usage_url = local_url;
        let local = provider
            .fetch_local_bearer("implicit", "anthropic-local-token")
            .await;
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
            .fetch_handle(&CredentialHandle::scoped("oauth:anthropic", "oauth"))
            .await;
        assert_eq!(
            attempt.credential_resolution,
            CredentialResolution::Verified
        );
        assert_eq!(attempt.observed.unwrap().record_version, Some(8));
        assert!(matches!(attempt.usage, Err(FetchError::Decode(_))));
    }

    #[test]
    fn normalizes_real_shaped_payload() {
        // Shaped exactly like the live HTTP 200 we captured: utilization is
        // already a percent, resets_at already ISO8601, named windows.
        let body = br#"{
            "five_hour": { "utilization": 16.0, "resets_at": "2026-06-22T17:00:00.175593+00:00" },
            "seven_day": { "utilization": 48.0, "resets_at": "2026-06-24T14:00:00.175619+00:00" },
            "seven_day_oauth_apps": null,
            "seven_day_opus": null,
            "seven_day_sonnet": { "utilization": 4.0, "resets_at": "2026-06-24T14:00:00.175629+00:00" },
            "seven_day_breakdown": {"as_of":"2026-09-27T08:37:37.083733+00:00","rows":[{"key":"claude_code","percent":100},{"key":"chat","percent":0},{"key":"cowork","percent":0},{"key":"other","percent":0}],"window_started_at":"2026-09-23T14:00:00.060894+00:00"}
        }"#;
        let usage = normalize_usage(body).unwrap();
        // The split is the weekly window's, and only the weekly window's.
        let breakdown = usage
            .secondary
            .as_ref()
            .unwrap()
            .breakdown
            .as_ref()
            .unwrap();
        assert_eq!(
            breakdown.as_of.as_deref(),
            Some("2026-09-27T08:37:37.083733+00:00")
        );
        assert_eq!(
            breakdown.window_started_at.as_deref(),
            Some("2026-09-23T14:00:00.060894+00:00")
        );
        let rows: Vec<(&str, Option<f64>)> = breakdown
            .rows
            .iter()
            .map(|row| (row.key.as_str(), row.share_percent))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("claude_code", Some(100.0)),
                ("chat", Some(0.0)),
                ("cowork", Some(0.0)),
                ("other", Some(0.0)),
            ]
        );
        assert!(usage.primary.as_ref().unwrap().breakdown.is_none());
        assert!(usage.tertiary.as_ref().unwrap().breakdown.is_none());
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 16.0); // already a percent, NOT /100
        assert_eq!(primary.window_kind.as_deref(), Some("five_hour"));
        assert_eq!(primary.window_minutes, Some(300));
        assert_eq!(
            primary.resets_at.as_deref(),
            Some("2026-06-22T17:00:00.175593+00:00")
        );
        assert_eq!(
            usage.secondary.as_ref().unwrap().window_kind.as_deref(),
            Some("weekly")
        );
        assert_eq!(
            usage.tertiary.as_ref().unwrap().window_kind.as_deref(),
            Some("weekly")
        );
        assert_eq!(usage.secondary.unwrap().used_percent, 48.0);
        assert!(usage.extra_rate_windows.is_none());
        // opus is null, so tertiary falls back to sonnet.
        assert_eq!(usage.tertiary.unwrap().used_percent, 4.0);
    }

    const BREAKDOWN_WINDOWS: &str = r#"
        "five_hour": { "utilization": 16.0, "resets_at": "2026-06-22T17:00:00Z" },
        "seven_day": { "utilization": 48.0, "resets_at": "2026-06-24T14:00:00Z" }"#;

    fn with_breakdown(breakdown: &str) -> Usage {
        normalize_usage(
            format!("{{{BREAKDOWN_WINDOWS},\n\"seven_day_breakdown\": {breakdown}}}").as_bytes(),
        )
        .unwrap()
    }

    fn weekly_rows(usage: &Usage) -> Vec<(String, Option<f64>)> {
        usage
            .secondary
            .as_ref()
            .unwrap()
            .breakdown
            .as_ref()
            .unwrap()
            .rows
            .iter()
            .map(|row| (row.key.clone(), row.share_percent))
            .collect()
    }

    #[test]
    fn a_breakdown_row_without_a_percent_publishes_no_share_not_zero() {
        let usage = with_breakdown(
            r#"{"rows":[{"key":"claude_code","percent":100},{"key":"chat"},{"key":"cowork","percent":"n/a"}]}"#,
        );
        assert_eq!(
            weekly_rows(&usage),
            vec![
                ("claude_code".to_string(), Some(100.0)),
                ("chat".to_string(), None),
                ("cowork".to_string(), None),
            ]
        );
    }

    #[test]
    fn an_out_of_range_share_is_unstated_and_a_keyless_row_is_dropped() {
        let usage = with_breakdown(
            r#"{"rows":[{"key":"claude_code","percent":140},{"key":"chat","percent":-1},{"percent":50},{"key":"other","percent":12.5}]}"#,
        );
        assert_eq!(
            weekly_rows(&usage),
            vec![
                ("claude_code".to_string(), None),
                ("chat".to_string(), None),
                ("other".to_string(), Some(12.5)),
            ]
        );
    }

    #[test]
    fn a_malformed_breakdown_publishes_no_split_and_leaves_the_windows_alone() {
        for malformed in [
            r#""claude_code""#,
            "[1,2]",
            r#"{"rows":"none"}"#,
            r#"{"rows":[]}"#,
            r#"{"rows":[{"percent":100}]}"#,
            "null",
        ] {
            let usage = with_breakdown(malformed);
            let primary = usage.primary.as_ref().unwrap();
            let secondary = usage.secondary.as_ref().unwrap();
            assert_eq!(primary.used_percent, 16.0, "{malformed}");
            assert_eq!(secondary.used_percent, 48.0, "{malformed}");
            assert_eq!(
                secondary.window_minutes,
                Some(SEVEN_DAY_MINUTES),
                "{malformed}"
            );
            assert!(secondary.breakdown.is_none(), "{malformed}");
            assert!(primary.breakdown.is_none(), "{malformed}");
        }
    }

    #[test]
    fn no_breakdown_on_the_wire_publishes_no_split() {
        let usage = normalize_usage(format!("{{{BREAKDOWN_WINDOWS}}}").as_bytes()).unwrap();
        assert_eq!(usage.secondary.as_ref().unwrap().used_percent, 48.0);
        assert!(usage.secondary.as_ref().unwrap().breakdown.is_none());
    }

    /// The upstream reports each window independently, so a filled `tertiary`
    /// beside an empty `secondary` is a shape this provider really produces.
    ///
    /// The slots are positions rather than a contiguous list, and this is the
    /// payload that proves it: anything walking them until the first empty one
    /// would miss the 91% window entirely and read this account as idle.
    #[test]
    fn an_absent_weekly_leaves_a_hole_above_a_filled_tertiary() {
        // A live-shaped body with seven_day absent while an opus weekly is
        // present -- each field is independently optional upstream.
        let body = br#"{
            "five_hour": { "utilization": 3.0, "resets_at": "2026-06-22T17:00:00Z" },
            "seven_day": null,
            "seven_day_opus": { "utilization": 91.0, "resets_at": "2026-06-24T14:00:00Z" },
            "seven_day_sonnet": null
        }"#;

        let usage = normalize_usage(body).unwrap();

        assert_eq!(usage.primary.as_ref().unwrap().used_percent, 3.0);
        assert!(usage.secondary.is_none(), "the hole is the point");
        assert_eq!(usage.tertiary.as_ref().unwrap().used_percent, 91.0);

        // What any consumer of this shape must see: the worst window is past the
        // hole, so the account is at 91%, not the 3% its first slot reports.
        let worst = crate::model::windows(&usage)
            .map(|window| window.used_percent)
            .fold(f64::MIN, f64::max);
        assert_eq!(worst, 91.0);
    }

    #[test]
    fn scoped_weekly_limits_become_named_extra_windows() {
        let usage = normalize_usage(
            br#"{
                "five_hour": {"utilization": 12.0, "resets_at": "2026-07-18T12:00:00Z"},
                "seven_day": {"utilization": 60.0, "resets_at": "2026-07-20T12:00:00Z"},
                "seven_day_opus": {"utilization": 28.0, "resets_at": "2026-07-20T12:00:00Z"},
                "limits": [
                    {
                        "kind": "weekly_scoped",
                        "percent": 100.0,
                        "resets_at": "2026-07-18T12:00:00Z",
                        "scope": {"model": {"display_name": "Fable"}},
                        "is_active": true
                    },
                    {
                        "kind": "weekly_scoped",
                        "percent": 20.0,
                        "resets_at": "2026-07-18T12:00:00Z",
                        "scope": {"model": {"display_name": "Fable"}},
                        "is_active": true
                    },
                    {
                        "kind": "weekly_scoped",
                        "percent": 80.0,
                        "scope": {"model": {}},
                        "is_active": true
                    }
                ]
            }"#,
        )
        .unwrap();
        let extras = usage.extra_rate_windows.unwrap();
        assert_eq!(extras.len(), 1);
        assert_eq!(extras[0].title.as_deref(), Some("7 Day (Fable)"));
        assert_eq!(extras[0].id.as_deref(), Some("Fable"));
        let window = extras[0].window.as_ref().unwrap();
        assert_eq!(window.used_percent, 100.0);
        assert_eq!(window.window_kind.as_deref(), Some("weekly"));
        assert_eq!(window.window_minutes, Some(SEVEN_DAY_MINUTES));
        assert_eq!(
            [
                usage.primary.unwrap().model_scope.as_deref(),
                usage.secondary.unwrap().model_scope.as_deref(),
                usage.tertiary.unwrap().model_scope.as_deref(),
                window.model_scope.as_deref(),
            ],
            [Some("all"), Some("all"), Some("subset"), Some("subset")],
        );
    }

    #[test]
    fn inactive_scoped_weekly_window_is_still_reported() {
        // The exact live bug: an account not currently walled on Fable returns
        // its Fable weekly_scoped entry with `is_active: false` and a real
        // percent. It must still be reported — `is_active` marks which limit is
        // currently binding, not whether a window is valid. CodexBar's mapper
        // does not filter on it.
        let usage = normalize_usage(
            br#"{
                "seven_day": {"utilization": 5.0, "resets_at": "2026-07-29T04:00:00Z"},
                "limits": [{
                    "kind": "weekly_scoped",
                    "group": "weekly",
                    "percent": 6.0,
                    "resets_at": "2026-07-29T04:00:00Z",
                    "scope": {"model": {"display_name": "Fable"}},
                    "is_active": false
                }]
            }"#,
        )
        .unwrap();
        let extras = usage.extra_rate_windows.expect("Fable window must be kept");
        assert_eq!(extras.len(), 1);
        assert_eq!(extras[0].title.as_deref(), Some("7 Day (Fable)"));
        assert_eq!(extras[0].window.as_ref().unwrap().used_percent, 6.0);
    }

    #[test]
    fn all_models_scopes_are_skipped() {
        let usage = normalize_usage(
            br#"{
                "seven_day": {"utilization": 10.0, "resets_at": "2026-07-20T12:00:00Z"},
                "limits": [{
                    "kind": "weekly_scoped",
                    "group": "weekly",
                    "percent": 50.0,
                    "scope": {"model": {"id": "claude-all-models", "display_name": "All Models"}}
                }]
            }"#,
        )
        .unwrap();
        assert!(usage.extra_rate_windows.is_none());
    }

    #[test]
    fn non_weekly_scopes_are_skipped() {
        let usage = normalize_usage(
            br#"{
                "limits": [{
                    "kind": "weekly_scoped",
                    "group": "session",
                    "percent": 50.0,
                    "scope": {"model": {"id": "fable", "display_name": "Fable"}}
                }]
            }"#,
        )
        .unwrap();
        assert!(usage.extra_rate_windows.is_none());
    }

    #[test]
    fn absent_group_keeps_weekly_scoped_window() {
        let usage = normalize_usage(
            br#"{
                "limits": [{
                    "kind": "weekly_scoped",
                    "percent": 25.0,
                    "scope": {"model": {"id": "fable-v1", "display_name": "Fable"}}
                }]
            }"#,
        )
        .unwrap();
        let extras = usage.extra_rate_windows.unwrap();
        assert_eq!(extras.len(), 1);
        assert_eq!(extras[0].title.as_deref(), Some("7 Day (Fable)"));
    }

    #[test]
    fn scoped_windows_deduplicate_by_model_id() {
        let usage = normalize_usage(
            br#"{
                "limits": [
                    {
                        "kind": "weekly_scoped", "group": "weekly", "percent": 10.0,
                        "scope": {"model": {"id": "fable-v1", "display_name": "Fable"}}
                    },
                    {
                        "kind": "weekly_scoped", "group": "weekly", "percent": 20.0,
                        "scope": {"model": {"id": "fable-v1", "display_name": "Fable"}}
                    },
                    {
                        "kind": "weekly_scoped", "group": "weekly", "percent": 30.0,
                        "scope": {"model": {"id": "fable-v2", "display_name": "Fable"}}
                    }
                ]
            }"#,
        )
        .unwrap();
        let extras = usage.extra_rate_windows.unwrap();
        assert_eq!(extras.len(), 2);
        assert_eq!(extras[0].id.as_deref(), Some("fable-v1"));
        assert_eq!(extras[1].id.as_deref(), Some("fable-v2"));
    }

    #[test]
    fn missing_anthropic_limits_do_not_add_extra_windows() {
        let usage =
            normalize_usage(br#"{"five_hour":{"utilization":1.0,"resets_at":null}}"#).unwrap();
        assert!(usage.extra_rate_windows.is_none());
    }

    /// A body shaped like Anthropic's, with live session and weekly windows and
    /// the given raw `limits` value.
    fn limits_body(limits: &str) -> Vec<u8> {
        format!(
            r#"{{
                "five_hour": {{"utilization": 12.0, "resets_at": "2026-07-18T12:00:00Z"}},
                "seven_day": {{"utilization": 60.0, "resets_at": "2026-07-20T12:00:00Z"}},
                "limits": {limits}
            }}"#
        )
        .into_bytes()
    }

    /// The session and weekly percents, which a bad `limits` must never cost.
    fn main_windows(usage: &Usage) -> (Option<f64>, Option<f64>) {
        (
            usage.primary.as_ref().map(|window| window.used_percent),
            usage.secondary.as_ref().map(|window| window.used_percent),
        )
    }

    /// Bad `limits` entries cost nothing but themselves: the main windows stay,
    /// and only the valid scoped entry becomes a row. Each bad sibling carries
    /// its own id, so one wrongly kept would show as a second row.
    #[test]
    fn a_valid_scoped_entry_survives_bad_siblings() {
        let usage = normalize_usage(&limits_body(
            r#"[
                null,
                "weekly_scoped",
                {"kind": 7, "percent": 90.0,
                    "scope": {"model": {"id": "other", "display_name": "Other"}}},
                {"kind": "weekly_scoped", "percent": false,
                    "scope": {"model": {"id": "fable-v0", "display_name": "Fable"}}},
                {"kind": "weekly_scoped", "percent": "12",
                    "scope": {"model": {"id": "fable-string", "display_name": "Fable"}}},
                {"kind": "weekly_scoped", "percent": true,
                    "scope": {"model": {"id": "fable-boolean", "display_name": "Fable"}}},
                {"kind": "weekly_scoped", "percent": 30.0, "scope": "fable"},
                {"kind": "weekly_scoped", "percent": 40.0, "resets_at": 5,
                    "scope": {"model": {"id": "fable-v1", "display_name": "Fable"}}}
            ]"#,
        ))
        .expect("bad entries must not fail the response");
        assert_eq!(main_windows(&usage), (Some(12.0), Some(60.0)));
        let extras = usage
            .extra_rate_windows
            .expect("the valid Fable entry must be kept");
        // A string percent reads as absent, and a Boolean `true` is not 1%.
        assert_eq!(extras.len(), 1, "a bad limits entry must not become a row");
        assert_eq!(extras[0].title.as_deref(), Some("7 Day (Fable)"));
        assert_eq!(extras[0].id.as_deref(), Some("fable-v1"));
        let window = extras[0].window.as_ref().unwrap();
        assert_eq!(window.used_percent, 40.0);
        // A reset that is not a string is unstated, not a reason to drop the row.
        assert_eq!(window.resets_at, None);
    }

    #[test]
    fn a_non_array_limits_keeps_the_main_windows_and_adds_no_rows() {
        for limits in [
            r#"{"kind": "weekly_scoped", "percent": 40.0,
                "scope": {"model": {"id": "fable-v1", "display_name": "Fable"}}}"#,
            r#""weekly_scoped""#,
            "null",
        ] {
            let usage = normalize_usage(&limits_body(limits))
                .unwrap_or_else(|e| panic!("limits {limits} must not fail the response: {e:?}"));
            assert_eq!(
                main_windows(&usage),
                (Some(12.0), Some(60.0)),
                "limits {limits}"
            );
            assert!(usage.extra_rate_windows.is_none(), "limits {limits}");
        }
    }

    #[test]
    fn unread_keys_inside_limits_entries_are_still_reported() {
        // The key name is unique to this test because the reported set is
        // shared by the whole process.
        normalize_usage(&limits_body(
            r#"[null, {"kind": "weekly_scoped", "percent": 5.0,
                "limits_entry_unread_probe": 1,
                "scope": {"model": {"id": "fable-v1", "display_name": "Fable"}}}]"#,
        ))
        .expect("a bad limits entry must not fail the response");
        assert!(crate::unread_keys::was_reported(
            PROVIDER_NAME,
            "limits[].limits_entry_unread_probe"
        ));
        assert!(!crate::unread_keys::was_reported(
            PROVIDER_NAME,
            "limits[].percent"
        ));
    }

    #[test]
    fn window_without_utilization_is_dropped() {
        let body = br#"{ "five_hour": { "resets_at": "2026-06-22T17:00:00Z" } }"#;
        let usage = normalize_usage(body).unwrap();
        assert!(usage.primary.is_none());
    }

    #[test]
    fn idle_zero_percent_window_with_null_reset_is_kept() {
        // The exact live shape Anthropic returns for an idle session: five_hour
        // utilization 0.0 with resets_at: null (nothing pending to reset). CodexBar
        // shows this 0% window; we keep it reset-less rather than dropping it, so
        // the headline session window does not vanish when simply empty.
        let body = br#"{
            "five_hour": { "utilization": 0.0, "resets_at": null },
            "seven_day": { "utilization": 91.0, "resets_at": "2026-06-24T14:00:00Z" }
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.expect("idle 0% window kept");
        assert_eq!(primary.used_percent, 0.0);
        assert_eq!(primary.resets_at, None);
        assert_eq!(primary.window_kind.as_deref(), Some("five_hour"));
        assert_eq!(primary.window_minutes, Some(300));
        // The active weekly window is unaffected.
        assert_eq!(usage.secondary.unwrap().used_percent, 91.0);
    }

    #[test]
    fn missing_windows_yield_empty_usage() {
        let usage = normalize_usage(br#"{}"#).unwrap();
        assert!(usage.primary.is_none());
        assert!(usage.secondary.is_none());
        assert!(usage.tertiary.is_none());
    }

    /// `extra_usage` exactly as captured from an account with extra usage enabled
    /// (2026-09-24T20:37:23Z).
    const CAPTURED_EXTRA_USAGE: &str = r#"{"is_enabled":true,"monthly_limit":10000,"used_credits":1277,"utilization":12.770000000000001,"currency":"USD","decimal_places":2,"disabled_reason":null,"user_disabled":false,"spend_limit_reached":false,"credits_ever_enabled":true,"daily":null,"weekly":null}"#;

    /// `spend` exactly as captured in the same response.
    const CAPTURED_SPEND: &str = r#"{"used":{"amount_minor":1277,"currency":"USD","exponent":2},"limit":{"amount_minor":10000,"currency":"USD","exponent":2},"percent":13,"severity":"normal","enabled":true,"disabled_reason":null,"cap":{"money":null,"credits":{"amount_minor":10000,"exponent":2}},"balance":null,"auto_reload":null,"disclaimer":"…","can_purchase_credits":false,"can_toggle":false}"#;

    /// A usage body with a live session window, the given `extra_usage`, and the
    /// given `spend` (omitted entirely when `None`).
    fn overage_body(extra_usage: &str, spend: Option<&str>) -> Vec<u8> {
        let spend = spend
            .map(|spend| format!(r#","spend":{spend}"#))
            .unwrap_or_default();
        format!(
            r#"{{"five_hour":{{"utilization":42.0,"resets_at":"2026-09-24T22:00:00Z"}},"extra_usage":{extra_usage}{spend}}}"#
        )
        .into_bytes()
    }

    fn usd(minor: i64) -> Amount {
        Amount {
            minor,
            exponent: 2,
            unit: "USD".to_string(),
        }
    }

    /// Normalize a body, asserting the session window survived whatever the
    /// money fields held, and return the pool.
    fn pool_beside_windows(body: &[u8]) -> Option<Pool> {
        let (usage, pool) = normalize_response(body).expect("the windows must still parse");
        assert_eq!(usage.primary.expect("five_hour").used_percent, 42.0);
        pool
    }

    #[test]
    fn captured_overage_account_publishes_one_extra_usage_pool() {
        let pool = pool_beside_windows(&overage_body(CAPTURED_EXTRA_USAGE, Some(CAPTURED_SPEND)))
            .expect("an overage-enabled account publishes its pool");
        assert_eq!(pool.id, "extra_usage");
        assert_eq!(pool.label, "Extra usage");
        assert_eq!(pool.total, Some(usd(10000)));
        assert_eq!(pool.remaining, Some(usd(8723)));
        assert_eq!(pool.basis, PoolBasis::Derived);
        assert_eq!(pool.funding, PoolFunding::Unknown);
        assert_eq!(pool.spendable, Some(true));
    }

    #[test]
    fn overage_at_its_spend_limit_is_not_spendable() {
        let extra_usage = CAPTURED_EXTRA_USAGE.replace(
            r#""spend_limit_reached":false"#,
            r#""spend_limit_reached":true"#,
        );
        let pool = pool_beside_windows(&overage_body(&extra_usage, Some(CAPTURED_SPEND))).unwrap();
        // Money remains, so only the provider's own flag can say this is closed.
        assert_eq!(pool.remaining, Some(usd(8723)));
        assert_eq!(pool.spendable, Some(false));
    }

    #[test]
    fn disabled_overage_is_not_spendable() {
        let spend = CAPTURED_SPEND.replace(r#""enabled":true"#, r#""enabled":false"#);
        let pool = pool_beside_windows(&overage_body(CAPTURED_EXTRA_USAGE, Some(&spend))).unwrap();
        assert_eq!(pool.spendable, Some(false));
    }

    #[test]
    fn spendable_is_unstated_when_a_switch_is_missing() {
        let extra_usage = CAPTURED_EXTRA_USAGE.replace(r#""spend_limit_reached":false,"#, "");
        let pool = pool_beside_windows(&overage_body(&extra_usage, Some(CAPTURED_SPEND))).unwrap();
        assert_eq!(pool.spendable, None);
    }

    #[test]
    fn a_used_up_overage_limit_is_not_spendable_whatever_the_switches_say() {
        let unstated = CAPTURED_EXTRA_USAGE.replace(r#""spend_limit_reached":false,"#, "");
        for (used, spendable) in [
            (9_999, Some(true)),
            (10_000, Some(false)),
            (12_500, Some(false)),
        ] {
            let spend = CAPTURED_SPEND.replace(
                r#""used":{"amount_minor":1277"#,
                &format!(r#""used":{{"amount_minor":{used}"#),
            );
            assert_ne!(spend, CAPTURED_SPEND);
            let pool =
                pool_beside_windows(&overage_body(CAPTURED_EXTRA_USAGE, Some(&spend))).unwrap();
            assert_eq!(pool.spendable, spendable, "used {used}");
            // Without the switch, only the closed case can be told.
            let pool = pool_beside_windows(&overage_body(&unstated, Some(&spend))).unwrap();
            assert_eq!(
                pool.spendable,
                spendable.filter(|open| !open),
                "used {used}"
            );
        }
    }

    #[test]
    fn unusable_spend_publishes_no_pool_and_keeps_the_windows() {
        let limit_null = CAPTURED_SPEND.replace(
            r#""limit":{"amount_minor":10000,"currency":"USD","exponent":2}"#,
            r#""limit":null"#,
        );
        let currency_mismatch = CAPTURED_SPEND.replace(
            r#""limit":{"amount_minor":10000,"currency":"USD""#,
            r#""limit":{"amount_minor":10000,"currency":"EUR""#,
        );
        let exponent_mismatch = CAPTURED_SPEND.replace(
            r#""limit":{"amount_minor":10000,"currency":"USD","exponent":2}"#,
            r#""limit":{"amount_minor":100000,"currency":"USD","exponent":3}"#,
        );
        let cases: [(&str, Option<&str>); 6] = [
            ("spend null", Some("null")),
            ("spend absent", None),
            ("limit null", Some(&limit_null)),
            ("currency mismatch", Some(&currency_mismatch)),
            ("exponent mismatch", Some(&exponent_mismatch)),
            (
                "spend unparseable",
                Some(r#"{"used":"a lot","enabled":"yes"}"#),
            ),
        ];
        for (case, spend) in cases {
            let body = overage_body(CAPTURED_EXTRA_USAGE, spend);
            let (usage, pool) = normalize_response(&body)
                .unwrap_or_else(|error| panic!("{case}: the windows must still parse: {error:?}"));
            assert_eq!(
                usage.primary.expect("five_hour").used_percent,
                42.0,
                "{case}"
            );
            assert!(pool.is_none(), "{case}: no pool may be published");
        }
    }

    #[test]
    fn overage_past_its_limit_leaves_nothing_rather_than_a_negative() {
        let spend = CAPTURED_SPEND.replace(r#""amount_minor":1277"#, r#""amount_minor":12500"#);
        let pool = pool_beside_windows(&overage_body(CAPTURED_EXTRA_USAGE, Some(&spend))).unwrap();
        assert_eq!(pool.remaining, Some(usd(0)));
        assert_eq!(pool.total, Some(usd(10000)));
    }

    /// Run `overage_pool` on a `spend` fixture (absent when `None`) beside the
    /// captured `extra_usage`.
    fn overage_verdict(spend: Option<&str>) -> Result<Option<Pool>, OverageRefusal> {
        overage_pool(
            spend.map(|spend| serde_json::from_str(spend).unwrap()),
            Some(serde_json::from_str(CAPTURED_EXTRA_USAGE).unwrap()),
        )
    }

    #[test]
    fn unstated_spend_is_no_pool_rather_than_a_refusal() {
        assert_eq!(overage_verdict(None), Ok(None), "spend absent");
        assert_eq!(overage_verdict(Some("null")), Ok(None), "spend null");
        // An explicit null limit states there is no overage limit.
        let limit_null = CAPTURED_SPEND.replace(
            r#""limit":{"amount_minor":10000,"currency":"USD","exponent":2}"#,
            r#""limit":null"#,
        );
        assert_ne!(limit_null, CAPTURED_SPEND, "the fixture edit must apply");
        assert_eq!(overage_verdict(Some(&limit_null)), Ok(None), "limit null");
    }

    #[test]
    fn each_unusable_spend_names_its_refusal_reason() {
        let used_without_currency = CAPTURED_SPEND.replace(
            r#""used":{"amount_minor":1277,"currency":"USD","exponent":2}"#,
            r#""used":{"amount_minor":1277,"exponent":2}"#,
        );
        let negative_used =
            CAPTURED_SPEND.replace(r#""amount_minor":1277"#, r#""amount_minor":-5"#);
        let currency_mismatch = CAPTURED_SPEND.replace(
            r#""limit":{"amount_minor":10000,"currency":"USD""#,
            r#""limit":{"amount_minor":10000,"currency":"EUR""#,
        );
        let exponent_mismatch = CAPTURED_SPEND.replace(
            r#""limit":{"amount_minor":10000,"currency":"USD","exponent":2}"#,
            r#""limit":{"amount_minor":100000,"currency":"USD","exponent":3}"#,
        );
        let limit_without_currency = CAPTURED_SPEND.replace(
            r#""limit":{"amount_minor":10000,"currency":"USD","exponent":2}"#,
            r#""limit":{"amount_minor":10000,"exponent":2}"#,
        );
        let limit_absent = CAPTURED_SPEND.replace(
            r#""limit":{"amount_minor":10000,"currency":"USD","exponent":2},"#,
            "",
        );
        assert_ne!(limit_absent, CAPTURED_SPEND, "the fixture edit must apply");
        let cases: [(&str, RefusalReason); 7] = [
            (
                r#"{"used":"a lot","enabled":"yes"}"#,
                RefusalReason::Unparseable,
            ),
            (&limit_without_currency, RefusalReason::LimitMissing),
            (&limit_absent, RefusalReason::LimitMissing),
            (&used_without_currency, RefusalReason::UsedMissing),
            (&negative_used, RefusalReason::NegativeAmount),
            (&currency_mismatch, RefusalReason::CurrencyMismatch),
            (&exponent_mismatch, RefusalReason::ExponentMismatch),
        ];
        for (spend, expected) in cases {
            let refusal = overage_verdict(Some(spend)).expect_err(expected.as_str());
            assert_eq!(refusal.reason, expected, "{}", expected.as_str());
        }
    }

    #[test]
    fn a_refusal_carries_only_the_sorted_spend_key_names() {
        let refusal = overage_verdict(Some(r#"{"used":"a lot","enabled":"yes"}"#)).unwrap_err();
        assert_eq!(refusal.spend_keys, vec!["enabled", "used"]);
        // A `spend` that is not an object has no key names to report.
        let refusal = overage_verdict(Some(r#""a lot""#)).unwrap_err();
        assert_eq!(refusal.reason, RefusalReason::Unparseable);
        assert!(refusal.spend_keys.is_empty());
    }

    /// When a refusal is worth a log line: the first one, a change of reason,
    /// and a clearing are logged; the same reason again, and a readable
    /// payload that stays readable, are silent.
    #[test]
    fn a_refusal_is_logged_only_when_it_starts_changes_or_clears() {
        use RefusalReason::{CurrencyMismatch, LimitMissing, Unparseable};
        for (previous, current, logged) in [
            (None, Some(LimitMissing), true),
            (Some(LimitMissing), Some(LimitMissing), false),
            (Some(LimitMissing), Some(CurrencyMismatch), true),
            (Some(Unparseable), None, true),
            (None, None, false),
        ] {
            assert_eq!(
                refusal_needs_log(previous, current),
                logged,
                "{previous:?} -> {current:?}"
            );
        }
    }

    #[test]
    fn refusal_state_is_held_per_handle_and_cleared_when_readable() {
        let (source, _) = source(Err(VaultGetError::Permanent));
        let provider = test_provider(source, "http://unused.invalid".to_string());
        let refused = overage_verdict(Some(r#"{"used":"a lot"}"#));
        assert_eq!(provider.settle_overage("oauth:anthropic", refused), None);
        assert_eq!(
            provider
                .overage_refusals
                .lock()
                .unwrap()
                .get("oauth:anthropic"),
            Some(&RefusalReason::Unparseable)
        );
        assert!(!provider
            .overage_refusals
            .lock()
            .unwrap()
            .contains_key("oauth:anthropic:other"));
        let pool =
            provider.settle_overage("oauth:anthropic", overage_verdict(Some(CAPTURED_SPEND)));
        assert!(pool.is_some(), "a readable spend still publishes its pool");
        assert!(provider.overage_refusals.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn overage_pool_reaches_the_published_spend() {
        // The session window resets an hour from now, so the wire rules below
        // judge a live window rather than one whose reset has already passed.
        let reset = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        let body = String::from_utf8(overage_body(CAPTURED_EXTRA_USAGE, Some(CAPTURED_SPEND)))
            .unwrap()
            .replace("2026-09-24T22:00:00Z", &reset)
            .into_bytes();
        let (url, _) = serve_once(200, body).await;
        let (source, _) = source(Ok(credential(b"anthropic-vault-token", 31)));
        let handle = CredentialHandle::scoped("oauth:anthropic", "oauth");
        let registry = crate::Registry::new(vec![Box::new(VaultOnlyProvider {
            provider: test_provider(source, url),
            handle,
        })]);

        registry
            .refresh_tick(&tokio_util::sync::CancellationToken::new())
            .await;
        let entries = registry.get_usage(Some(PROVIDER_NAME)).await;
        assert_eq!(entries.len(), 1);
        let spend = entries[0].spend.as_ref().expect("the pool is published");
        assert_eq!(spend.len(), 1);
        assert_eq!(spend[0].id, "extra_usage");
        assert_eq!(spend[0].remaining, Some(usd(8723)));
        assert_eq!(spend[0].spendable, Some(true));
        // The windows are published beside it, not replaced by it.
        assert_eq!(
            entries[0]
                .usage
                .as_ref()
                .unwrap()
                .primary
                .as_ref()
                .unwrap()
                .used_percent,
            42.0
        );
        // The published pool also satisfies the wire rules, remaining within
        // total among them.
        let report = crate::wire_sanity::check_entries(&entries, crate::wire_sanity::now());
        assert_eq!(report.pool_comparisons, 1);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    /// The figures of four live accounts on 2026-12-24, plus what isn't one.
    #[test]
    fn claudes_exact_percent_is_published_where_it_belongs_to_the_whole_one() {
        for (whole, exact, published) in [
            ("22", "21.5", 21.5),
            ("33", "32.2", 32.2),
            ("100", "100.0", 100.0),
            ("0", "0.0", 0.0),
            ("100", "99.1", 99.1),
            // Not this window's figure, or none at all.
            ("33", "31.9", 33.0),
            ("33", "33.4", 33.0),
            ("33", "0.322", 33.0),
            ("0", "-0.5", 0.0),
            ("33", "null", 33.0),
            ("33", "\"32.2\"", 33.0),
        ] {
            let body = format!(
                r#"{{"seven_day": {{"utilization": {whole}, "utilization_precise": {exact},
                    "resets_at": "2026-12-28T18:00:00Z"}},
                    "limits": [{{"kind": "weekly_scoped", "group": "weekly", "percent": {whole},
                    "percent_precise": {exact}, "scope": {{"model": {{"display_name": "Fable"}}}}}}]}}"#
            );
            let usage = normalize_usage(body.as_bytes()).unwrap();
            let week = usage.secondary.unwrap().used_percent;
            let model = usage.extra_rate_windows.unwrap()[0].window.clone().unwrap();
            assert_eq!(
                (week, model.used_percent),
                (published, published),
                "{whole} {exact}"
            );
        }
        // Without the whole one nobody says how the exact one is meant.
        let only_exact = br#"{"seven_day": {"utilization_precise": 32.2}}"#;
        assert!(normalize_usage(only_exact).unwrap().secondary.is_none());
    }
}
