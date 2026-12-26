//! MiniMax coding-plan usage — API key from the credential vault or the environment.
//!
//! Credential: `apikey:minimax-coding-plan`, then `apikey:minimax-code`, then
//! `apikey:minimax-code-cn` from the vault. Without one, use
//! `MINIMAX_CODING_API_KEY` then `MINIMAX_API_KEY` (`env::first_env`).
//! Request: `GET {apiHost}/v1/api/openplatform/coding_plan/remains` with
//! `Authorization: Bearer`, `accept`/`Content-Type: application/json`, and
//! `MM-API-Source: CodexBar` (ported from CodexBar's API-token path).
//! The mainland catalogue key uses a separate Bearer GET, documented at
//! <https://platform.minimax.cn/docs/token-plan/usage-rules.md>. That endpoint
//! reports the 5-hour and weekly percentages for the `general` pool and uses
//! status 3 for a window the plan does not have.
//!
//! Window mapping: the `general` Token Plan model supplies the primary interval
//! and secondary weekly percent windows; the first available non-text model is
//! tertiary. Explicit remaining percentages win over used/total percentages.
//! Legacy count windows keep their remaining-count semantics and epoch-derived durations.
//! `resets_at` comes from the reported end epoch, not a unitless countdown.
//! Unlimited percent windows intentionally omit `resets_at` and absolute counts.
//!
//! VERIFICATION: fixture-verified (CodexBar-sourced), NOT live-verified — no
//! MiniMax API key was available. Endpoint, auth headers, env key order, and
//! `model_remains` field semantics are ported from CodexBar
//! `MiniMaxUsageFetcher.swift:109-120` (request), `939-970` (remaining counts and
//! percent fields), `1018-1030` (percent conversion), `1594-1616,1648-1665`
//! (unlimited weekly quota and unavailable placeholders); lane mapping/order comes
//! from `MiniMaxUsageFetcher+ModelMapping.swift:4-12,43-50`,
//! `MiniMaxUsageSnapshot.swift:18-65,116-135`, and the fixture/assertions in
//! `MiniMaxTokenPlanChangeTests.swift:76-116,175-242`. See also
//! `MiniMaxAPIRegion.swift:9,30-37,56-58` (URLs), `MiniMaxAPISettingsReader.swift:17-24`
//! (env vars); cross-checked with OmniRoute `usage.ts:296-310`, `465-518`, `395`.
//! For a key without a fixed region, `MINIMAX_API_REGION=cn` selects the older
//! China host. The default global request retries there on 401/403 (CodexBar
//! `MiniMaxUsageFetcher.swift:86-99`).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::ffi::OsString;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

use crate::credential_source::CredentialSource;
use crate::provider::{CredentialHandle, FetchAttempt, HandlesError};
use crate::vault_handles::VaultHandleLoader;
use crate::LOG_TAG;
use crate::{
    env,
    http::{optional_within_fetch, Header, JsonRequest},
    model::{Pool, PoolBasis, PoolFunding, ProviderUsage, RateWindow, Usage},
    money::parse_amount,
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "minimax";

const API_KEY_ENV: &[&str] = &["MINIMAX_CODING_API_KEY", "MINIMAX_API_KEY"];
const REGION_ENV: &[&str] = &["MINIMAX_API_REGION"];
const INTERNATIONAL_PLAN_FAMILY: &str = "apikey:minimax-code";
const MAINLAND_PLAN_FAMILY: &str = "apikey:minimax-code-cn";
const MAINLAND_PLAN_BASE: &str = "https://api.minimax.cn";
const MAINLAND_PLAN_PATH: &str = "/backend/account/token_plan/remains_percent";

const REMAINS_PATH: &str = "/v1/api/openplatform/coding_plan/remains";
/// The account wallet, which reports prepaid balances rather than rate windows.
///
/// NOT in MiniMax's public documentation. The path and response shape come from
/// MiniMax's own CLI, so this is a reasonable source but not a promised
/// contract: it can change without a deprecation notice, and a failure here must
/// never take the rate windows down with it.
const BALANCE_PATH: &str = "/account/query_balance";
const GLOBAL_API_BASE: &str = "https://api.minimax.io";
const CHINA_API_BASE: &str = "https://api.minimaxi.com";

/// The wallet response.
///
/// Amounts arrive as decimal strings, e.g. `"98.00"`.
///
/// MiniMax separates these balances and publicly defines none of them.
/// `voucher_balance` is the plausible home for granted credit and MiniMax does
/// not say so, which is why every pool below is published under MiniMax's own
/// field name with `PoolFunding::Unknown`. Naming one of them "granted" would
/// invent exactly the label a spend policy keys on, and being wrong there spends
/// real money.
#[derive(Debug, Clone, Deserialize)]
struct WalletResponse {
    /// Present in the payload and deliberately unpublished: it reads as the
    /// spendable total across the balances below, so emitting it as a fourth
    /// pool would have a consumer counting the same money twice.
    ///
    /// Kept in the struct so the observed shape stays visible here, and so its
    /// absence from the output reads as a decision rather than an oversight.
    #[allow(dead_code)]
    available_amount: Option<String>,
    cash_balance: Option<String>,
    voucher_balance: Option<String>,
    credit_balance: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct BaseResp {
    status_code: Option<serde_json::Value>,
    status_msg: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
struct ModelRemains {
    // Boost permill/permille fields only feed upstream's synthetic counts. Ignore
    // them here: used/total percentages already account for boosted allowances.
    model_name: Option<String>,
    current_interval_total_count: Option<serde_json::Value>,
    current_interval_usage_count: Option<serde_json::Value>,
    current_interval_status: Option<serde_json::Value>,
    current_interval_remaining_percent: Option<serde_json::Value>,
    current_interval_used_percent: Option<serde_json::Value>,
    current_interval_total_percent: Option<serde_json::Value>,
    start_time: Option<serde_json::Value>,
    end_time: Option<serde_json::Value>,
    current_weekly_total_count: Option<serde_json::Value>,
    current_weekly_usage_count: Option<serde_json::Value>,
    current_weekly_status: Option<serde_json::Value>,
    current_weekly_remaining_percent: Option<serde_json::Value>,
    current_weekly_used_percent: Option<serde_json::Value>,
    current_weekly_total_percent: Option<serde_json::Value>,
    weekly_start_time: Option<serde_json::Value>,
    weekly_end_time: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct CodingPlanData {
    base_resp: Option<BaseResp>,
    #[serde(default)]
    model_remains: Vec<ModelRemains>,
}

#[derive(Debug, Deserialize)]
struct CodingPlanPayload {
    base_resp: Option<BaseResp>,
    data: Option<CodingPlanData>,
    #[serde(rename = "model_remains", default)]
    model_remains_root: Vec<ModelRemains>,
}

#[derive(Deserialize)]
struct MainlandPlanStatus {
    status_code: i64,
    status_msg: Option<String>,
}

#[derive(Deserialize)]
struct MainlandPlanRemains {
    model_name: String,
    current_interval_status: Option<i64>,
    current_interval_used_percent: Option<serde_json::Value>,
    end_time: Option<i64>,
    current_weekly_status: Option<i64>,
    current_weekly_used_percent: Option<serde_json::Value>,
    weekly_end_time: Option<i64>,
}

#[derive(Deserialize)]
struct MainlandPlanPayload {
    base_resp: MainlandPlanStatus,
    #[serde(default)]
    model_remains: Vec<MainlandPlanRemains>,
}

fn decode_int(value: &serde_json::Value) -> Option<i64> {
    match value {
        serde_json::Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn opt_int(field: &Option<serde_json::Value>) -> Option<i64> {
    field.as_ref().and_then(decode_int)
}

fn decode_float(value: &serde_json::Value) -> Option<f64> {
    let decoded = match value {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }?;
    decoded.is_finite().then_some(decoded)
}

fn opt_float(field: &Option<serde_json::Value>) -> Option<f64> {
    field.as_ref().and_then(decode_float)
}

fn percent_value(field: &Option<serde_json::Value>) -> Option<f64> {
    opt_float(field).or_else(|| {
        let text = field.as_ref()?.as_str()?.strip_suffix('%')?;
        let value: f64 = text.parse().ok()?;
        value.is_finite().then_some(value)
    })
}

fn quota_remaining_percent(
    explicit: &Option<serde_json::Value>,
    used: &Option<serde_json::Value>,
    total: &Option<serde_json::Value>,
) -> Option<f64> {
    opt_float(explicit).or_else(|| {
        let used = percent_value(used).filter(|value| *value >= 0.0)?;
        let total = percent_value(total).unwrap_or(100.0);
        if total < 0.0 {
            return None;
        }
        let limit = if total == 0.0 { 100.0 } else { total };
        Some((100.0 - used / limit * 100.0).clamp(0.0, 100.0))
    })
}

fn epoch_to_secs(raw: i64) -> Option<i64> {
    if raw > 1_000_000_000_000 {
        Some(raw / 1000)
    } else if raw > 1_000_000_000 {
        Some(raw)
    } else {
        None
    }
}

fn used_percent(total: i64, remaining: i64) -> f64 {
    let used = (total - remaining).max(0);
    ((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
}

fn remaining_percent_to_used(remaining_percent: f64) -> f64 {
    (100.0 - remaining_percent).clamp(0.0, 100.0)
}

fn window_minutes(start_raw: Option<i64>, end_raw: Option<i64>) -> Option<i64> {
    let start = start_raw.and_then(epoch_to_secs)?;
    let end = end_raw.and_then(epoch_to_secs)?;
    let minutes = (end - start) / 60;
    if minutes > 0 {
        Some(minutes)
    } else {
        None
    }
}

fn resets_at_iso(end_raw: Option<i64>, now_secs: i64) -> Option<String> {
    let end_secs = end_raw
        .and_then(epoch_to_secs)
        .filter(|end| *end > now_secs)?;
    env::epoch_to_iso8601(end_secs)
}

fn is_text_quota_model(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    lower == "general"
        || lower.starts_with("minimax-m")
        || lower.starts_with("m2.")
        || lower.starts_with("coding-plan")
}

fn is_general_model(m: &ModelRemains) -> bool {
    m.model_name
        .as_deref()
        .is_some_and(|name| name.trim().eq_ignore_ascii_case("general"))
}

fn quota_model_scope(m: &ModelRemains) -> Option<String> {
    // A general row does not say whether it also meters the media models.
    m.model_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty() && !is_general_model(m))
        .map(|_| cortexkit_provider_usage::model_scope::SUBSET.to_string())
}

fn interval_total(m: &ModelRemains) -> i64 {
    opt_int(&m.current_interval_total_count).unwrap_or(0).max(0)
}

fn weekly_total(m: &ModelRemains) -> i64 {
    opt_int(&m.current_weekly_total_count).unwrap_or(0).max(0)
}

/// The window to publish for one cadence, chosen from the models the account
/// reports.
///
/// The general bucket is preferred because it is the account-wide figure, but
/// only when it actually yields a window: it can come back as a placeholder for
/// a lane the plan does not include, and that placeholder produces no window at
/// all. Selecting it and stopping would publish nothing while another model
/// states a real figure -- and a provider with no window is indistinguishable
/// from capacity nobody measured, whereas the account is genuinely being
/// metered.
///
/// So the choice is made over models that *produce* a window rather than over
/// the raw list: every candidate is tried in preference order and the first
/// usable one wins. The ordering is otherwise unchanged -- general first, then
/// the largest quota among models that declare one, then the largest of the
/// rest.
fn representative_window(
    models: &[ModelRemains],
    total_fn: fn(&ModelRemains) -> i64,
    build: impl Fn(&ModelRemains) -> Option<RateWindow>,
) -> Option<RateWindow> {
    let mut ranked: Vec<&ModelRemains> = Vec::with_capacity(models.len());

    if let Some(general) = models.iter().find(|m| is_general_model(m)) {
        ranked.push(general);
    }

    let mut rest: Vec<&ModelRemains> = models.iter().filter(|m| !is_general_model(m)).collect();
    // Largest declared quota first, matching the previous preference; models
    // declaring none sort last rather than being dropped, so an account whose
    // models all report zero still publishes a window.
    rest.sort_by_key(|m| std::cmp::Reverse(total_fn(m)));
    ranked.extend(rest);

    ranked.into_iter().find_map(build)
}

fn make_interval_window(m: &ModelRemains, now_secs: i64) -> Option<RateWindow> {
    let has_used_percent = percent_value(&m.current_interval_used_percent).is_some();
    let is_unlimited = has_used_percent
        && opt_int(&m.current_interval_status) == Some(3)
        && is_text_quota_model(m.model_name.as_deref().unwrap_or(""));
    let minutes = if has_used_percent && opt_int(&m.start_time).is_none() {
        Some(5 * 60)
    } else {
        window_minutes(opt_int(&m.start_time), opt_int(&m.end_time))
    };
    let remaining_percent = if is_unlimited {
        // Match the existing unlimited-weekly and Warp convention: no cap or reset.
        Some(100.0)
    } else {
        quota_remaining_percent(
            &m.current_interval_remaining_percent,
            &m.current_interval_used_percent,
            &m.current_interval_total_percent,
        )
    };
    if let Some(remaining_percent) = remaining_percent {
        let unavailable_placeholder = !is_unlimited
            && opt_int(&m.current_interval_status) == Some(3)
            && interval_total(m) == 0
            && opt_int(&m.current_interval_usage_count).unwrap_or(0) == 0
            && remaining_percent >= 100.0;
        if unavailable_placeholder {
            return None;
        }

        return Some(RateWindow {
            window_kind: None,
            used_percent: remaining_percent_to_used(remaining_percent),
            raw_used_percent: None,
            resets_at: if is_unlimited {
                None
            } else {
                resets_at_iso(opt_int(&m.end_time), now_secs)
            },
            window_minutes: minutes,
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: quota_model_scope(m),
        });
    }

    let total = interval_total(m);
    let remaining = opt_int(&m.current_interval_usage_count)?;
    if total <= 0 {
        return None;
    }
    let resets_at = resets_at_iso(opt_int(&m.end_time), now_secs);
    Some(RateWindow {
        window_kind: None,
        used_percent: used_percent(total, remaining),
        raw_used_percent: None,
        resets_at,
        window_minutes: minutes,
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: quota_model_scope(m),
    })
}

fn make_weekly_window(m: &ModelRemains, now_secs: i64) -> Option<RateWindow> {
    let model_name = m.model_name.as_deref().unwrap_or("");
    if !is_text_quota_model(model_name) {
        return None;
    }

    let is_new_unlimited = percent_value(&m.current_weekly_used_percent).is_some()
        && opt_int(&m.current_weekly_status) == Some(3);
    let remaining_percent = if is_new_unlimited {
        Some(100.0)
    } else {
        quota_remaining_percent(
            &m.current_weekly_remaining_percent,
            &m.current_weekly_used_percent,
            &m.current_weekly_total_percent,
        )
    };
    if let Some(remaining_percent) = remaining_percent {
        if opt_int(&m.current_weekly_status) == Some(3) && remaining_percent >= 100.0 {
            if is_new_unlimited || is_general_model(m) {
                return Some(RateWindow {
                    window_kind: Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
                    used_percent: 0.0,
                    raw_used_percent: None,
                    resets_at: None,
                    window_minutes: Some(7 * 24 * 60),
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: quota_model_scope(m),
                });
            }
            if weekly_total(m) == 0 && opt_int(&m.current_weekly_usage_count).unwrap_or(0) == 0 {
                return None;
            }
        }

        return Some(RateWindow {
            window_kind: Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
            used_percent: remaining_percent_to_used(remaining_percent),
            raw_used_percent: None,
            resets_at: resets_at_iso(opt_int(&m.weekly_end_time), now_secs),
            window_minutes: Some(7 * 24 * 60),
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: quota_model_scope(m),
        });
    }

    let total = weekly_total(m);
    if total <= 0 {
        return None;
    }
    let remaining = opt_int(&m.current_weekly_usage_count)?;
    let resets_at = resets_at_iso(opt_int(&m.weekly_end_time), now_secs);
    Some(RateWindow {
        window_kind: Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
        used_percent: used_percent(total, remaining),
        raw_used_percent: None,
        resets_at,
        window_minutes: window_minutes(opt_int(&m.weekly_start_time), opt_int(&m.weekly_end_time)),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: quota_model_scope(m),
    })
}

fn check_base_resp(base: &Option<BaseResp>) -> Result<(), FetchError> {
    let Some(base) = base else {
        return Ok(());
    };
    let status = base.status_code.as_ref().and_then(decode_int).unwrap_or(0);
    if status == 0 {
        return Ok(());
    }
    let message = base
        .status_msg
        .clone()
        .unwrap_or_else(|| format!("status_code {status}"));
    let lower = message.to_lowercase();
    if status == 1004
        || lower.trim() == "invalid api key"
        || lower.contains("cookie")
        || lower.contains("log in")
        || lower.contains("login")
    {
        return Err(FetchError::Unauthorized(message));
    }
    Err(FetchError::Upstream(message))
}

fn model_remains_list(payload: &CodingPlanPayload) -> Vec<ModelRemains> {
    if let Some(data) = &payload.data {
        if !data.model_remains.is_empty() {
            return data.model_remains.clone();
        }
    }
    payload.model_remains_root.clone()
}

fn current_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn normalize_usage(body: &[u8]) -> Result<Usage, FetchError> {
    normalize_usage_at(body, current_epoch_secs())
}

fn normalize_usage_at(body: &[u8], now_secs: i64) -> Result<Usage, FetchError> {
    let payload: CodingPlanPayload =
        crate::unread_keys::decode_reporting_unread(PROVIDER_NAME, body)
            .map_err(|e| FetchError::Decode(format!("minimax remains not decodable: {e}")))?;

    let base = payload
        .data
        .as_ref()
        .and_then(|d| d.base_resp.as_ref())
        .or(payload.base_resp.as_ref());
    check_base_resp(&base.cloned())?;

    let models = model_remains_list(&payload);
    if models.is_empty() {
        return Err(FetchError::Decode(
            "minimax response missing model_remains".to_string(),
        ));
    }

    let text_models: Vec<_> = models
        .iter()
        .filter(|m| {
            m.model_name
                .as_deref()
                .map(is_text_quota_model)
                .unwrap_or(true)
        })
        .cloned()
        .collect();

    let primary = representative_window(&text_models, interval_total, |m| {
        make_interval_window(m, now_secs)
    });

    let secondary = representative_window(&text_models, weekly_total, |m| {
        make_weekly_window(m, now_secs)
    });

    let tertiary = models
        .iter()
        .filter(|m| {
            m.model_name
                .as_deref()
                .is_some_and(|name| !is_text_quota_model(name))
        })
        .find_map(|m| make_interval_window(m, now_secs));

    Ok(Usage {
        unmetered_pools: None,
        primary,
        secondary,
        tertiary,
        extra_rate_windows: None,
    })
}

fn mainland_plan_window(
    status: Option<i64>,
    percent: &Option<serde_json::Value>,
    end_ms: Option<i64>,
    minutes: i64,
    now: DateTime<Utc>,
) -> Option<RateWindow> {
    let used_percent = match status? {
        1 => percent_value(percent)?.clamp(0.0, 100.0),
        2 => 100.0,
        // Status 3 says this cadence does not apply to the plan, not that it is empty.
        _ => return None,
    };
    Some(RateWindow {
        window_kind: None,
        used_percent,
        raw_used_percent: None,
        resets_at: end_ms
            .and_then(DateTime::from_timestamp_millis)
            .filter(|reset| *reset > now)
            .map(crate::rfc3339_canonical),
        window_minutes: Some(minutes),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: None,
    })
}

fn normalize_mainland_plan(body: &[u8], now: DateTime<Utc>) -> Result<Usage, FetchError> {
    let payload: MainlandPlanPayload = serde_json::from_slice(body).map_err(|_| {
        FetchError::Decode("MiniMax mainland plan response is not decodable".into())
    })?;
    let MainlandPlanStatus {
        status_code,
        status_msg,
    } = payload.base_resp;
    if status_code != 0 {
        let message = status_msg.unwrap_or_else(|| format!("status_code {status_code}"));
        return Err(match status_code {
            1016 => FetchError::Unauthorized(message),
            1003 => FetchError::CredentialUnusable(format!(
                "This key has no MiniMax plan access: {message}"
            )),
            _ => FetchError::Upstream(message),
        });
    }
    let model = payload
        .model_remains
        .iter()
        .find(|model| model.model_name == "general")
        .ok_or_else(|| {
            FetchError::Decode("MiniMax mainland plan response has no general pool".into())
        })?;
    Ok(Usage {
        primary: mainland_plan_window(
            model.current_interval_status,
            &model.current_interval_used_percent,
            model.end_time,
            5 * 60,
            now,
        ),
        secondary: mainland_plan_window(
            model.current_weekly_status,
            &model.current_weekly_used_percent,
            model.weekly_end_time,
            7 * 24 * 60,
            now,
        ),
        tertiary: None,
        extra_rate_windows: None,
        unmetered_pools: None,
    })
}

/// Build the pools MiniMax's wallet reports.
///
/// Every pool is published under MiniMax's own field name and with
/// `PoolFunding::Unknown`, because MiniMax separates these balances without
/// publicly defining any of them. `voucher_balance` is where granted credit
/// plausibly lives, and "plausibly" is not a basis for a label a consumer will
/// key a spend policy on.
///
/// `available_amount` is deliberately not a pool. It reads as the spendable
/// total across the others -- the CLI's own figures add up that way -- so
/// publishing it beside them would have a consumer counting the same money
/// twice. Nothing here reads it.
fn wallet_pools(body: &[u8]) -> Result<Vec<Pool>, FetchError> {
    let wallet: WalletResponse = serde_json::from_slice(body)
        .map_err(|error| FetchError::Decode(format!("minimax wallet: {error}")))?;

    // MiniMax states no currency on this endpoint, and the account's billing
    // currency is not determinable from it. "credit" is therefore a generic
    // placeholder chosen here, not a denomination MiniMax reports -- a currency
    // code inferred from the region setting would look authoritative and be a
    // guess about somebody's money.
    const UNIT: &str = "credit";

    let mut pools = Vec::new();
    let mut push = |raw: &Option<String>, id: &str, label: &str| {
        let Some(text) = raw.as_deref() else {
            return;
        };
        let Some(amount) = parse_amount(text, UNIT) else {
            return;
        };
        pools.push(Pool {
            id: id.to_string(),
            label: label.to_string(),
            // Not a guess. MiniMax documents none of these three.
            funding: PoolFunding::Unknown,
            remaining: Some(amount),
            total: None,
            // Each balance is stated directly rather than derived from a total
            // and a consumption figure, so a policy naming one is exact.
            basis: PoolBasis::Reported,
            // No per-pool enable flag on this endpoint.
            spendable: None,
            resets_at: None,
            expires_at: None,
            unlimited: None,
        });
    };

    push(&wallet.cash_balance, "cash_balance", "Cash balance");
    push(
        &wallet.voucher_balance,
        "voucher_balance",
        "Voucher balance",
    );
    push(&wallet.credit_balance, "credit_balance", "Credit balance");

    if pools.is_empty() {
        return Err(FetchError::Decode(
            "minimax wallet: no readable balance".to_string(),
        ));
    }
    Ok(pools)
}

fn balance_url(base: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), BALANCE_PATH)
}

/// Fetch the wallet, returning None on any failure.
///
/// Deliberately swallows its error. The caller has already published rate
/// windows by this point, and this endpoint is undocumented -- an outage or a
/// shape change here must cost the money signal only, never the capacity one.
///
/// Nothing is logged and no error reaches the wire, so a wallet outage is
/// invisible as a failure: it shows only as an entry that carries no pools,
/// which is indistinguishable from a provider that reports none. That is the
/// price of never letting this endpoint cost the capacity signal, and it is
/// worth knowing before trusting an absence here.
async fn fetch_wallet(client: &reqwest::Client, api_key: &str, base: &str) -> Option<Vec<Pool>> {
    let body = JsonRequest::get(balance_url(base))
        .bearer(api_key)
        .send(client)
        .await
        .ok()?;
    wallet_pools(&body).ok()
}

/// Whether `MINIMAX_API_REGION` selects the China mainland host.
fn region_is_china(lookup: &impl Fn(&str) -> Option<OsString>) -> bool {
    let region = env::first_env_from(REGION_ENV, lookup)
        .map(|v| v.trim().to_lowercase())
        .unwrap_or_default();
    region == "cn" || region == "china" || region == "china_mainland"
}

/// Whether a refusal may only mean the key belongs to the other region's host.
///
/// The environment lane sees 401/403 as `Unauthorized`; the vault lane keeps
/// the raw status as `ProviderStatus` so a 401 can be reported to the vault.
/// Both retry the China host from the global one on either status, exactly as
/// the environment lane always has.
fn may_be_wrong_region(error: &FetchError) -> bool {
    matches!(
        error,
        FetchError::Unauthorized(_) | FetchError::ProviderStatus(401 | 403, _)
    )
}

fn remains_url(base: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), REMAINS_PATH)
}

/// Which credential lane a request serves, because the two classify refusals
/// differently.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    /// The environment key: 401/403 become `Unauthorized`, as they always have.
    Local,
    /// A vault key: the raw status is kept, so a 401 can be reported against
    /// the record that served it.
    Vault,
}

enum VaultPlanEndpoint {
    Remains { base: String, try_china: bool },
    MainlandPlan,
}

async fn fetch_remains_once(
    client: &reqwest::Client,
    api_key: &str,
    base: &str,
    lane: Lane,
) -> Result<Vec<u8>, FetchError> {
    let url = remains_url(base);
    let request = JsonRequest::get(url)
        .bearer(api_key)
        .header(Header::new("accept", "application/json"))
        .header(Header::new("Content-Type", "application/json"))
        .header(Header::new("MM-API-Source", "CodexBar"));
    match lane {
        Lane::Local => request.send(client).await,
        Lane::Vault => request
            .send_provider_status_first(client, PROVIDER_NAME)
            .await
            .map(|response| response.body),
    }
}

/// A plan refusal in an HTTP 200 response still needs the HTTP error scrubber.
fn scrub_plan_refusal(error: FetchError, key: &str) -> FetchError {
    let scrub = |message: String| crate::http::scrubbed_refusal_excerpt(message.as_bytes(), [key]);
    match error {
        FetchError::Unauthorized(message) => FetchError::Unauthorized(scrub(message)),
        FetchError::CredentialUnusable(message) => FetchError::CredentialUnusable(scrub(message)),
        FetchError::Upstream(message) => FetchError::Upstream(scrub(message)),
        other => other,
    }
}

pub struct MinimaxProvider {
    http: reqwest::Client,
    // The mainland catalogue key must stay on its documented host, even on a redirect.
    mainland_http: Result<reqwest::Client, FetchError>,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    /// The plan hosts can point to loopback servers in tests.
    global_base: String,
    china_base: String,
    mainland_plan_base: String,
}

impl MinimaxProvider {
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            http: crate::http::provider_client(),
            mainland_http: crate::http::provider_client_without_redirects(),
            credential_source,
            handle_loader,
            global_base: GLOBAL_API_BASE.to_string(),
            china_base: CHINA_API_BASE.to_string(),
            mainland_plan_base: MAINLAND_PLAN_BASE.to_string(),
        }
    }

    /// The host `MINIMAX_API_REGION` selects for a key without a specified region.
    fn configured_base(&self, lookup: &impl Fn(&str) -> Option<OsString>) -> String {
        if region_is_china(lookup) {
            self.china_base.clone()
        } else {
            self.global_base.clone()
        }
    }

    /// Fetch the rate windows, returning them with the host that answered.
    ///
    /// Which host actually answered, not which one was tried first. A key
    /// minted in one region is rejected by the other, so a later request on
    /// this account has to go to the host that accepted this one -- sending it
    /// elsewhere earns a 401 for a credential that is fine.
    async fn fetch_usage(
        &self,
        api_key: &str,
        configured: String,
        lane: Lane,
        try_china: bool,
    ) -> Result<(Usage, String), FetchError> {
        let (body, base) = match fetch_remains_once(&self.http, api_key, &configured, lane).await {
            Ok(body) => (body, configured),
            Err(error)
                if try_china && may_be_wrong_region(&error) && configured == self.global_base =>
            {
                (
                    fetch_remains_once(&self.http, api_key, &self.china_base, lane).await?,
                    self.china_base.clone(),
                )
            }
            Err(error) => return Err(error),
        };
        let usage = normalize_usage(&body).map_err(|error| {
            if lane == Lane::Vault {
                scrub_plan_refusal(error, api_key)
            } else {
                error
            }
        })?;
        Ok((usage, base))
    }

    async fn fetch_mainland_plan(&self, api_key: &str) -> Result<Usage, FetchError> {
        let client = self.mainland_http.as_ref().map_err(FetchError::clone)?;
        let response = JsonRequest::get(format!("{}{MAINLAND_PLAN_PATH}", self.mainland_plan_base))
            .bearer(api_key)
            .send_provider_status_first(client, PROVIDER_NAME)
            .await?;
        normalize_mainland_plan(&response.body, Utc::now())
            .map_err(|error| scrub_plan_refusal(error, api_key))
    }

    async fn fetch_vault(
        &self,
        handle: &CredentialHandle,
        endpoint: VaultPlanEndpoint,
    ) -> FetchAttempt {
        let started = Instant::now();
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
                eprintln!(
                    "{LOG_TAG} warning: minimax vault credential.get failed ({handle_id}): {error:?}"
                );
                return FetchAttempt::unverified_vault_failure(error);
            }
        };
        let record_version = credential.record_version;
        let api_key = match crate::credential_source::take_utf8_payload(&mut credential.payload) {
            Ok(value) => value,
            Err(error) => return FetchAttempt::failure(None, None, error),
        };

        let result = match endpoint {
            VaultPlanEndpoint::Remains { base, try_china } => self
                .fetch_usage(&api_key, base, Lane::Vault, try_china)
                .await
                .map(|(usage, base)| (usage, Some(base))),
            VaultPlanEndpoint::MainlandPlan => self
                .fetch_mainland_plan(&api_key)
                .await
                .map(|usage| (usage, None)),
        };
        let (usage, wallet_base) = match result {
            Ok(value) => value,
            Err(error) => {
                // Only a 401 is reported, and only the final answer's: a global
                // 401 that the China host then accepts was a region mismatch,
                // not a rejected key.
                crate::credential_source::report_vault_auth_failure(
                    self.credential_source.as_ref(),
                    handle,
                    record_version,
                    &error,
                );
                return FetchAttempt::failure(None, Some("vault".to_string()), error);
            }
        };

        let entry = ProviderUsage::healthy(PROVIDER_NAME, None, "vault", usage);
        let mut attempt = FetchAttempt::from_provider_usage(Ok(entry));
        // The wallet applies only to the older endpoint. Its failure says
        // nothing about the key or the windows already read.
        if let Some(base) = wallet_base {
            attempt.pools =
                optional_within_fetch(started, fetch_wallet(&self.http, &api_key, &base))
                    .await
                    .flatten();
        }
        attempt
    }

    /// Fetch one handle over an arbitrary environment, so tests never have to
    /// mutate the process environment.
    async fn fetch_handle_from(
        &self,
        handle: &CredentialHandle,
        lookup: impl Fn(&str) -> Option<OsString> + Send + Sync,
    ) -> FetchAttempt {
        if handle.is_vault() {
            let names_family = |family| {
                handle
                    .vault_credential_id()
                    .is_some_and(|id| crate::vault_handles::handle_id_names_family(id, family))
            };
            let endpoint = if names_family(MAINLAND_PLAN_FAMILY) {
                VaultPlanEndpoint::MainlandPlan
            } else if names_family(INTERNATIONAL_PLAN_FAMILY) {
                VaultPlanEndpoint::Remains {
                    base: self.global_base.clone(),
                    try_china: false,
                }
            } else {
                VaultPlanEndpoint::Remains {
                    base: self.configured_base(&lookup),
                    try_china: true,
                }
            };
            return self.fetch_vault(handle, endpoint).await;
        }
        let started = Instant::now();

        let result: Result<(ProviderUsage, String, String), FetchError> = async {
            let api_key = env::first_env_from(API_KEY_ENV, &lookup)
                .ok_or_else(|| FetchError::NoSession(format!("none of {API_KEY_ENV:?} is set")))?;

            let (usage, base) = self
                .fetch_usage(&api_key, self.configured_base(&lookup), Lane::Local, true)
                .await?;
            Ok((
                ProviderUsage::healthy(PROVIDER_NAME, None, "api", usage),
                api_key,
                base,
            ))
        }
        .await;

        let (entry, api_key, base) = match result {
            Ok(value) => value,
            Err(error) => return FetchAttempt::from_provider_usage(Err(error)),
        };

        // The wallet is fetched only after the windows are in the successful
        // usage entry, and its failure is discarded rather than propagated.
        //
        // Two reasons, and the second is the load-bearing one. The endpoint is
        // undocumented, so it can change or disappear without notice. And the
        // windows are what a router paces on: letting a wallet failure degrade
        // this entry would trade a working capacity signal for a missing money
        // one, which is strictly worse than not asking at all.
        //
        // A wallet that fails leaves `pools` as None -- nothing to report --
        // rather than an empty list, which would claim MiniMax holds no credit.
        let pools = optional_within_fetch(started, fetch_wallet(&self.http, &api_key, &base))
            .await
            .flatten();

        let mut attempt = FetchAttempt::from_provider_usage(Ok(entry));
        attempt.pools = pools;
        attempt
    }
}

#[async_trait]
impl UsageProvider for MinimaxProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() {
            let vault = self.handle_loader.minimax_handles()?;
            if !vault.is_empty() {
                // Vault-only once an apikey handle exists. A static API key
                // carries no account identity, so an environment lane beside it
                // would be a second identity-less slot, and the emission gate
                // would collapse the two into one unlabelled row with an
                // arbitrary winner. The key the operator put in the vault is the
                // explicit choice, so it wins over whatever the process inherited.
                return Ok(vault);
            }
        }
        Ok(vec![CredentialHandle::implicit()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        self.fetch_handle_from(handle, |key| std::env::var_os(key))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    const MAINLAND_PLAN: &[u8] = br#"{
      "base_resp": { "status_code": 0, "status_msg": "success" },
      "model_remains": [{
        "model_name": "general",
        "current_interval_used_percent": "8%", "current_interval_total_percent": "100%",
        "current_interval_status": 1, "end_time": 1700000001123, "remains_time": 1123,
        "current_weekly_used_percent": "19%", "current_weekly_total_percent": "100%",
        "current_weekly_status": 1, "weekly_end_time": 1700604800456,
        "weekly_remains_time": 604800456
      }]
    }"#;

    #[test]
    fn mainland_plan_reports_used_percent_and_millisecond_resets_in_fixed_slots() {
        let usage =
            normalize_mainland_plan(MAINLAND_PLAN, DateTime::from_timestamp(NOW, 0).unwrap())
                .unwrap();
        let short = usage.primary.unwrap();
        assert_eq!(short.used_percent, 8.0);
        assert_eq!(short.window_minutes, Some(300));
        assert_eq!(
            short.resets_at.as_deref(),
            Some("2023-11-14T22:13:21.123000000+00:00")
        );
        let week = usage.secondary.unwrap();
        assert_eq!(week.used_percent, 19.0);
        assert_eq!(week.window_minutes, Some(10080));
        assert_eq!(
            week.resets_at.as_deref(),
            Some("2023-11-21T22:13:20.456000000+00:00")
        );
        assert!(usage.tertiary.is_none());
    }

    #[test]
    fn mainland_plan_omits_a_missing_window_and_marks_an_exhausted_one_full() {
        let now = DateTime::from_timestamp(NOW, 0).unwrap();
        for (short_status, week_status) in [(3, 2), (2, 3)] {
            let body = serde_json::json!({
                "base_resp": {"status_code": 0},
                "model_remains": [{
                    "model_name": "general",
                    "current_interval_status": short_status,
                    "current_interval_used_percent": "8%",
                    "current_weekly_status": week_status,
                    "current_weekly_used_percent": "19%"
                }]
            });
            let usage = normalize_mainland_plan(body.to_string().as_bytes(), now).unwrap();
            if short_status == 3 {
                assert!(usage.primary.is_none());
                assert_eq!(usage.secondary.unwrap().used_percent, 100.0);
            } else {
                assert_eq!(usage.primary.unwrap().used_percent, 100.0);
                assert!(usage.secondary.is_none());
            }
        }
    }

    // Fixtures ported from CodexBar v0.83.0:
    // Tests/CodexBarTests/MiniMaxCurrentTokenPlanResponseTests.swift (8–58).
    // These verify parser compatibility, not the live API-key response schema.
    const PERCENT_SCHEMA: &[u8] = br#"{
      "base_resp":{"status_code":0},"model_remains":[{
        "model_name":"general", "current_interval_used_percent":"8%",
        "current_interval_total_percent":"100%", "remains_time":3600000,
        "current_weekly_used_percent":"45%", "current_weekly_total_percent":"150%",
        "weekly_remains_time":7200000
      }]}
    "#;
    const UNLIMITED_PERCENT_SCHEMA: &[u8] = br#"{
      "base_resp":{"status_code":0},"model_remains":[{"model_name":"general",
        "current_interval_used_percent":"0%", "current_interval_total_percent":"0%",
        "current_interval_status":3, "current_weekly_used_percent":"0%",
        "current_weekly_total_percent":"100%", "current_weekly_status":3}]}
    "#;

    #[test]
    fn percent_schema_strings_normalize_boosted_allowances_without_counts() {
        let usage = normalize_usage_at(PERCENT_SCHEMA, NOW).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 8.0);
        assert_eq!(primary.window_minutes, Some(300));
        assert_eq!(primary.resets_at, None);
        assert_eq!(primary.used_count, None);
        assert_eq!(primary.total_count, None);

        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 30.0);
        assert_eq!(secondary.window_kind.as_deref(), Some("weekly"));
        assert_eq!(secondary.window_minutes, Some(10_080));
        assert_eq!(secondary.resets_at, None);
        assert_eq!(secondary.used_count, None);
        assert_eq!(secondary.total_count, None);
        assert!(usage.tertiary.is_none());
    }

    #[test]
    fn external_audit_finding_16_countdowns_without_absolute_ends_do_not_set_resets() {
        let mut body: serde_json::Value = serde_json::from_slice(PERCENT_SCHEMA).unwrap();
        body["model_remains"][0]["remains_time"] = serde_json::json!(900_000);
        let usage = normalize_usage_at(&serde_json::to_vec(&body).unwrap(), NOW).unwrap();

        assert_eq!(usage.primary.unwrap().resets_at, None);
        assert_eq!(usage.secondary.unwrap().resets_at, None);

        let counts = br#"{"model_remains":[{"model_name":"general",
            "current_weekly_total_count":100, "current_weekly_usage_count":75,
            "weekly_end_time":1699999999, "weekly_remains_time":900000}]}"#;
        let weekly = normalize_usage_at(counts, NOW).unwrap().secondary.unwrap();
        assert_eq!(weekly.used_percent, 25.0);
        assert_eq!(weekly.resets_at, None);
    }

    #[test]
    fn percent_schema_explicit_boost_spellings_do_not_change_percent_ratios() {
        for spelling in ["permill", "permille"] {
            let mut body: serde_json::Value = serde_json::from_slice(PERCENT_SCHEMA).unwrap();
            let model = &mut body["model_remains"][0];
            model[format!("interval_boost_{spelling}")] = serde_json::json!(2000);
            model[format!("weekly_boost_{spelling}")] = serde_json::json!(3000);
            let usage = normalize_usage_at(&serde_json::to_vec(&body).unwrap(), NOW).unwrap();
            let primary = usage.primary.unwrap();
            let secondary = usage.secondary.unwrap();
            assert_eq!(primary.used_percent, 8.0, "{spelling}");
            assert_eq!(secondary.used_percent, 30.0, "{spelling}");
            assert_eq!(primary.total_count, None);
            assert_eq!(secondary.total_count, None);
        }
    }

    #[test]
    fn percent_schema_unlimited_windows_have_no_cap_or_reset() {
        for add_finite_fields in [false, true] {
            let mut body: serde_json::Value =
                serde_json::from_slice(UNLIMITED_PERCENT_SCHEMA).unwrap();
            if add_finite_fields {
                let model = &mut body["model_remains"][0];
                for prefix in ["current_interval", "current_weekly"] {
                    model[format!("{prefix}_used_percent")] = serde_json::json!(45);
                    model[format!("{prefix}_remaining_percent")] = serde_json::json!(55);
                    model[format!("{prefix}_total_count")] = serde_json::json!(100);
                    model[format!("{prefix}_usage_count")] = serde_json::json!(55);
                }
                model["end_time"] = serde_json::json!(1_700_003_600_000_i64);
                model["remains_time"] = serde_json::json!(3600000);
                model["weekly_end_time"] = serde_json::json!(1_700_007_200_000_i64);
                model["weekly_remains_time"] = serde_json::json!(7200000);
            }
            let usage = normalize_usage_at(&serde_json::to_vec(&body).unwrap(), NOW).unwrap();
            for window in [usage.primary.unwrap(), usage.secondary.unwrap()] {
                assert_eq!(window.used_percent, 0.0);
                assert_eq!(window.resets_at, None);
                assert_eq!(window.used_count, None);
                assert_eq!(window.total_count, None);
            }
        }
    }

    #[test]
    fn percent_schema_detection_is_per_cadence() {
        for new_interval in [false, true] {
            let mut model = serde_json::json!({
                "model_name": "MiniMax-M2.7",
                "current_interval_status": 3,
                "current_interval_remaining_percent": 50,
                "end_time": NOW + 3600,
                "current_weekly_status": 3,
                "current_weekly_remaining_percent": 50,
                "weekly_end_time": NOW + 7200
            });
            let field = if new_interval {
                "current_interval_used_percent"
            } else {
                "current_weekly_used_percent"
            };
            model[field] = serde_json::json!(45);
            let body = serde_json::json!({"model_remains": [model]});
            let usage = normalize_usage_at(&serde_json::to_vec(&body).unwrap(), NOW).unwrap();
            let primary = usage.primary.unwrap();
            let secondary = usage.secondary.unwrap();
            let (unlimited, metered) = if new_interval {
                (primary, secondary)
            } else {
                (secondary, primary)
            };
            assert_eq!(unlimited.used_percent, 0.0);
            assert_eq!(unlimited.resets_at, None);
            assert_eq!(metered.used_percent, 50.0);
            assert_eq!(
                metered.resets_at,
                env::epoch_to_iso8601(NOW + if new_interval { 7200 } else { 3600 })
            );
        }
    }

    #[test]
    fn percent_schema_explicit_remaining_wins_over_used_and_total() {
        for remaining in [serde_json::json!(67), serde_json::json!("67")] {
            let mut body: serde_json::Value = serde_json::from_slice(PERCENT_SCHEMA).unwrap();
            let model = &mut body["model_remains"][0];
            model["current_interval_remaining_percent"] = remaining.clone();
            model["current_weekly_remaining_percent"] = remaining;
            let usage = normalize_usage_at(&serde_json::to_vec(&body).unwrap(), NOW).unwrap();
            assert_eq!(usage.primary.unwrap().used_percent, 33.0);
            assert_eq!(usage.secondary.unwrap().used_percent, 33.0);
        }
    }

    #[test]
    fn percent_schema_numeric_values_defaults_and_validation() {
        use serde_json::json;
        let cases = [
            (json!(8), json!(100), Some(8.0)),
            (json!("8"), json!("100"), Some(8.0)),
            (json!(45), json!(150), Some(30.0)),
            (json!(8), json!(null), Some(8.0)),
            (json!(8), json!(0), Some(8.0)),
            (json!("8%"), json!("0%"), Some(8.0)),
            (json!(200), json!(100), Some(100.0)),
            (json!(0), json!(100), Some(0.0)),
            (json!(-1), json!(100), None),
            (json!(8), json!(-1), None),
            (json!("NaN%"), json!(100), None),
            (json!("inf%"), json!(100), None),
            (json!("-inf%"), json!(100), None),
            (json!("1e309%"), json!(100), None),
            (json!("NaN"), json!(100), None),
            (json!(true), json!(100), None),
            (json!("invalid%"), json!(100), None),
            (json!(null), json!(100), None),
            // An undecodable total is missing, as in the upstream decoder.
            (json!(8), json!("NaN%"), Some(8.0)),
        ];
        for (used, total, expected) in cases {
            let body = json!({"model_remains": [{
                "model_name": "general",
                "current_interval_used_percent": used,
                "current_interval_total_percent": total,
                "current_weekly_used_percent": used,
                "current_weekly_total_percent": total
            }]});
            let usage = normalize_usage_at(&serde_json::to_vec(&body).unwrap(), NOW).unwrap();
            for window in [usage.primary, usage.secondary] {
                assert_eq!(window.map(|w| w.used_percent), expected, "{used} / {total}");
            }
        }
        for invalid in ["NaN%", "inf%", "-inf%", "1e309%"] {
            assert_eq!(percent_value(&Some(json!(invalid))), None);
        }
    }

    #[test]
    fn old_percent_schema_keeps_its_windows_and_unavailable_placeholders() {
        let body = br#"{"model_remains":[{
          "model_name":"general", "current_interval_remaining_percent":92,
          "remains_time":3600000, "current_weekly_remaining_percent":70,
          "weekly_remains_time":7200000
        },{
          "model_name":"video", "current_interval_status":3,
          "current_interval_total_count":0, "current_interval_usage_count":0,
          "current_interval_remaining_percent":100
        }]}"#;
        let usage = normalize_usage_at(body, NOW).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 8.0);
        assert_eq!(primary.window_minutes, None);
        assert_eq!(primary.resets_at, None);
        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 30.0);
        assert_eq!(secondary.window_minutes, Some(10_080));
        assert_eq!(secondary.resets_at, None);
        assert!(usage.tertiary.is_none());
    }

    /// A general bucket that yields no window must not hide a model that does.
    ///
    /// The general bucket is the account-wide figure and is preferred, but the
    /// upstream returns it as a placeholder for a lane the plan does not
    /// include -- status 3, zero counts, nothing consumed. That placeholder
    /// produces no window, so selecting it and stopping publishes nothing while
    /// another model states a real figure. A provider with no window reads as
    /// capacity nobody measured, when the account is in fact being metered.
    #[test]
    fn a_general_placeholder_does_not_hide_a_model_with_a_real_window() {
        let start = 1_700_000_000_000_i64;
        let end = start + 5 * 60 * 60 * 1000;
        let json = format!(
            r#"{{
              "base_resp": {{ "status_code": 0 }},
              "model_remains": [
                {{
                  "model_name": "general",
                  "current_interval_status": 3,
                  "current_interval_total_count": 0,
                  "current_interval_usage_count": 0,
                  "current_interval_remaining_percent": 100.0
                }},
                {{
                  "model_name": "MiniMax-M2.7",
                  "current_interval_total_count": 1000,
                  "current_interval_usage_count": 250,
                  "start_time": {start},
                  "end_time": {end},
                  "remains_time": 240000
                }}
              ]
            }}"#
        );

        let usage = normalize_usage_at(json.as_bytes(), NOW).unwrap();
        let primary = usage
            .primary
            .expect("the account is metered, so a window must be published");
        assert_eq!(primary.used_percent, 75.0);
        assert_eq!(primary.window_kind, None);
        assert_eq!(primary.window_minutes, Some(300));
    }

    /// The general bucket still wins when it does yield a window.
    ///
    /// Without this, the fix above would pass equally if the preference were
    /// dropped altogether and the largest quota always chosen -- which would
    /// publish a single model's usage as the account's.
    #[test]
    fn the_general_bucket_is_preferred_when_it_yields_a_window() {
        let start = 1_700_000_000_000_i64;
        let end = start + 5 * 60 * 60 * 1000;
        let json = format!(
            r#"{{
              "base_resp": {{ "status_code": 0 }},
              "model_remains": [
                {{
                  "model_name": "general",
                  "current_interval_total_count": 100,
                  "current_interval_usage_count": 90,
                  "start_time": {start},
                  "end_time": {end},
                  "remains_time": 240000
                }},
                {{
                  "model_name": "MiniMax-M2.7",
                  "current_interval_total_count": 100000,
                  "current_interval_usage_count": 50000,
                  "start_time": {start},
                  "end_time": {end},
                  "remains_time": 240000
                }}
              ]
            }}"#
        );

        let usage = normalize_usage_at(json.as_bytes(), NOW).unwrap();
        // 10% used comes from the general bucket; the larger model would give 50%.
        assert_eq!(usage.primary.unwrap().used_percent, 10.0);
    }

    #[test]
    fn normalizes_coding_plan_remains_payload() {
        let start = 1_700_000_000_000_i64;
        let end = start + 5 * 60 * 60 * 1000;
        let json = format!(
            r#"{{
              "base_resp": {{ "status_code": 0 }},
              "current_subscribe_title": "Max",
              "model_remains": [{{
                "model_name": "M2.7-highspeed",
                "current_interval_total_count": 1000,
                "current_interval_usage_count": 250,
                "start_time": {start},
                "end_time": {end},
                "remains_time": 240000
              }}]
            }}"#
        );
        let usage = normalize_usage_at(json.as_bytes(), NOW).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 75.0);
        assert_eq!(primary.window_kind, None);
        assert_eq!(primary.window_minutes, Some(300));
        let expected_end_secs = end / 1000;
        assert_eq!(primary.resets_at, env::epoch_to_iso8601(expected_end_secs));
        assert!(usage.secondary.is_none());
    }

    #[test]
    fn remaining_count_converts_to_used_percent() {
        let body = br#"{
          "base_resp": { "status_code": 0 },
          "model_remains": [{
            "current_interval_total_count": 100,
            "current_interval_usage_count": 80,
            "end_time": 2000000000
          }]
        }"#;
        let usage = normalize_usage_at(body, 1_000_000_000).unwrap();
        assert_eq!(usage.primary.unwrap().used_percent, 20.0);
    }

    #[test]
    fn missing_reset_keeps_interval_window() {
        let body = br#"{
          "base_resp": { "status_code": 0 },
          "model_remains": [{
            "current_interval_total_count": 100,
            "current_interval_usage_count": 50
          }]
        }"#;
        let usage = normalize_usage_at(body, NOW).unwrap();
        let primary = usage.primary.expect("usage data should emit a window");
        assert_eq!(primary.used_percent, 50.0);
        assert_eq!(primary.resets_at, None);
    }

    #[test]
    fn exhausted_interval_without_reset_is_kept() {
        let body = br#"{
          "base_resp": { "status_code": 0 },
          "model_remains": [{
            "current_interval_total_count": 100,
            "current_interval_usage_count": 0
          }]
        }"#;
        let primary = normalize_usage_at(body, NOW)
            .unwrap()
            .primary
            .expect("usage data should emit a window");
        assert_eq!(primary.used_percent, 100.0);
        assert_eq!(primary.resets_at, None);
    }

    #[test]
    fn garbage_body_is_decode_error() {
        let err = normalize_usage(b"not json").unwrap_err();
        // The message names the provider, so the published error says where it
        // came from.
        assert!(
            matches!(&err, FetchError::Decode(m) if m.starts_with("minimax remains not decodable")),
            "{err}"
        );
    }

    #[test]
    fn remains_wrong_region_and_permission_messages_stay_upstream_failures() {
        for message in ["invalid api key for this region", "permission denied"] {
            let body =
                format!(r#"{{"base_resp":{{"status_code":1001,"status_msg":"{message}"}}}}"#);
            let error = normalize_usage_at(body.as_bytes(), NOW).unwrap_err();
            assert_eq!(error.error_class(), "upstream_failed", "{error}");
        }
    }

    #[test]
    fn remains_success_status_ignores_invalid_key_text() {
        let body = br#"{
          "base_resp":{"status_code":0,"status_msg":"invalid api key"},
          "model_remains":[{"current_interval_total_count":100,"current_interval_usage_count":80}]
        }"#;
        assert!(normalize_usage_at(body, NOW).unwrap().primary.is_some());
    }

    #[test]
    fn weekly_window_maps_to_secondary() {
        let start = 1_700_000_000_000_i64;
        let end = start + 5 * 60 * 60 * 1000;
        let week_start = start - 2 * 24 * 60 * 60 * 1000;
        let week_end = week_start + 7 * 24 * 60 * 60 * 1000;
        let json = format!(
            r#"{{
              "base_resp": {{ "status_code": 0 }},
              "model_remains": [{{
                "model_name": "MiniMax-M1",
                "current_interval_total_count": 1000,
                "current_interval_usage_count": 250,
                "start_time": {start},
                "end_time": {end},
                "current_weekly_total_count": 6000,
                "current_weekly_usage_count": 5376,
                "weekly_start_time": {week_start},
                "weekly_end_time": {week_end}
              }}]
            }}"#
        );
        let usage = normalize_usage_at(json.as_bytes(), NOW).unwrap();
        assert!(usage.primary.is_some());
        let secondary = usage.secondary.unwrap();
        assert!((secondary.used_percent - 10.4).abs() < 0.01);
        assert_eq!(secondary.resets_at, env::epoch_to_iso8601(week_end / 1000));
    }

    #[test]
    fn token_plan_orders_general_windows_before_video() {
        let now = 1_780_282_340;
        let body = br#"{
          "base_resp": { "status_code": "0" },
          "model_remains": [
            {
              "model_name": "video",
              "current_interval_total_count": 100,
              "current_interval_usage_count": 70,
              "current_interval_remaining_percent": 30,
              "start_time": 1780243200000,
              "end_time": 1780329600000
            },
            {
              "model_name": "general",
              "current_interval_total_count": 0,
              "current_interval_usage_count": 0,
              "current_interval_remaining_percent": 96,
              "start_time": 1780279200000,
              "end_time": 1780297200000,
              "current_weekly_total_count": 0,
              "current_weekly_usage_count": 0,
              "current_weekly_remaining_percent": 99,
              "weekly_start_time": 1780243200000,
              "weekly_end_time": 1780848000000
            }
          ]
        }"#;

        let usage = normalize_usage_at(body, now).unwrap();

        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 4.0);
        assert_eq!(primary.window_kind, None);
        assert_eq!(primary.window_minutes, Some(300));
        assert_eq!(primary.resets_at, env::epoch_to_iso8601(1_780_297_200));

        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 1.0);
        assert_eq!(secondary.window_kind.as_deref(), Some("weekly"));
        assert_eq!(secondary.window_minutes, Some(10_080));
        assert_eq!(secondary.resets_at, env::epoch_to_iso8601(1_780_848_000));

        let tertiary = usage.tertiary.unwrap();
        assert_eq!(tertiary.used_percent, 70.0);
        assert_eq!(tertiary.window_kind, None);
        assert_eq!(tertiary.window_minutes, Some(1_440));
        assert_eq!(tertiary.resets_at, env::epoch_to_iso8601(1_780_329_600));
    }

    #[test]
    fn token_plan_unlimited_weekly_window_has_no_reset() {
        let now = 1_780_347_620;
        let body = br#"{
          "base_resp": { "status_code": 0, "status_msg": "success" },
          "model_remains": [{
            "model_name": "general",
            "current_interval_total_count": 0,
            "current_interval_usage_count": 0,
            "current_interval_status": 1,
            "current_interval_remaining_percent": 99,
            "start_time": 1780347600000,
            "end_time": 1780365600000,
            "current_weekly_total_count": 0,
            "current_weekly_usage_count": 0,
            "current_weekly_status": 3,
            "current_weekly_remaining_percent": 100,
            "weekly_start_time": 1780243200000,
            "weekly_end_time": 1780848000000
          }]
        }"#;

        let usage = normalize_usage_at(body, now).unwrap();
        let secondary = usage.secondary.unwrap();

        assert_eq!(secondary.used_percent, 0.0);
        assert_eq!(secondary.window_kind.as_deref(), Some("weekly"));
        assert_eq!(secondary.window_minutes, Some(10_080));
        assert_eq!(secondary.resets_at, None);
    }

    #[test]
    fn token_plan_drops_non_general_weekly_placeholder() {
        let now = 1_780_347_620;
        let body = br#"{
          "base_resp": { "status_code": 0 },
          "model_remains": [
            {
              "model_name": "minimax-m2",
              "current_interval_total_count": 0,
              "current_interval_usage_count": 0,
              "current_interval_status": 3,
              "current_interval_remaining_percent": 100,
              "current_weekly_total_count": 0,
              "current_weekly_usage_count": 0,
              "current_weekly_status": 3,
              "current_weekly_remaining_percent": 100
            },
            {
              "model_name": "general",
              "current_interval_total_count": 0,
              "current_interval_usage_count": 0,
              "current_interval_status": 1,
              "current_interval_remaining_percent": 99,
              "start_time": 1780347600000,
              "end_time": 1780365600000,
              "current_weekly_total_count": 0,
              "current_weekly_usage_count": 0,
              "current_weekly_status": 3,
              "current_weekly_remaining_percent": 100
            }
          ]
        }"#;

        let payload: CodingPlanPayload = serde_json::from_slice(body).unwrap();
        let models = model_remains_list(&payload);
        let placeholder = models
            .iter()
            .find(|model| model.model_name.as_deref() == Some("minimax-m2"))
            .unwrap();
        assert!(make_weekly_window(placeholder, now).is_none());

        let usage = normalize_usage_at(body, now).unwrap();
        assert!(usage.primary.is_some());
        assert!(usage.secondary.is_some());
    }

    /// Every condition in the placeholder gate must be load-bearing.
    ///
    /// This upstream reports lanes that exist in its schema but are not part of
    /// the account's subscription, and marks them with status 3, a zero total, a
    /// zero count, and 100% remaining all at once. Suppressing that combination
    /// keeps a lane the account does not have from rendering as an idle one.
    ///
    /// Each condition is what stops the suppression from reaching a lane the
    /// account really does have, so dropping any one of them deletes a genuine
    /// window from the wire -- and a missing window reads as capacity that was
    /// never measured rather than as an error. A fixture that satisfies all four
    /// proves the gate fires; only a fixture that breaks exactly one proves the
    /// gate is narrow.
    #[test]
    fn each_condition_of_the_placeholder_gate_keeps_a_real_lane_visible() {
        let now = 1_780_347_620;

        // Exactly one field differs from the suppressed shape in each case, so a
        // failure names the condition that stopped being enforced.
        let cases = [
            ("status is not the unavailable marker", 1, 0, 0, 100.0),
            ("the lane has a real allowance", 3, 50, 0, 100.0),
            ("the lane has been used", 3, 0, 5, 100.0),
            ("the lane is not full", 3, 0, 0, 40.0),
        ];

        for (why, status, total, used, remaining) in cases {
            let body = format!(
                r#"{{
                  "base_resp": {{ "status_code": 0 }},
                  "model_remains": [
                    {{
                      "model_name": "general",
                      "current_interval_total_count": {total},
                      "current_interval_usage_count": {used},
                      "current_interval_status": {status},
                      "current_interval_remaining_percent": {remaining},
                      "start_time": 1780347600000,
                      "end_time": 1780365600000
                    }}
                  ]
                }}"#
            );
            let payload: CodingPlanPayload = serde_json::from_slice(body.as_bytes()).unwrap();
            let model = &model_remains_list(&payload)[0];
            assert!(
                make_interval_window(model, now).is_some(),
                "a lane was suppressed although {why}"
            );
        }

        // The control: with every condition met the window really is suppressed,
        // so the assertions above cannot pass because the gate stopped working
        // altogether.
        let suppressed = br#"{
              "base_resp": { "status_code": 0 },
              "model_remains": [
                {
                  "model_name": "general",
                  "current_interval_total_count": 0,
                  "current_interval_usage_count": 0,
                  "current_interval_status": 3,
                  "current_interval_remaining_percent": 100,
                  "start_time": 1780347600000,
                  "end_time": 1780365600000
                }
              ]
            }"#;
        let payload: CodingPlanPayload = serde_json::from_slice(suppressed).unwrap();
        let model = &model_remains_list(&payload)[0];
        assert!(
            make_interval_window(model, now).is_none(),
            "the unavailable-lane shape must still be suppressed"
        );
    }
}

#[cfg(test)]
mod wallet_tests {
    use super::*;

    /// CLI-observed shape: taken from MiniMax's own CLI, which is the only
    /// source for this endpoint. Not a documented contract.
    const WALLET: &[u8] = br#"{
        "available_amount": "98.00",
        "cash_balance": "0.00",
        "voucher_balance": "98.00",
        "credit_balance": "0.00",
        "owed_amount": "0.00",
        "base_resp": { "status_code": 0, "status_msg": "success" }
    }"#;

    /// Pools keep MiniMax's own names and claim no funding.
    ///
    /// The temptation is to publish `voucher_balance` as granted credit, since
    /// that is plausibly what it is and it is what a "spend only free credit"
    /// policy wants. MiniMax documents none of these three, so that label would
    /// be ours, and a consumer keying a spend policy on it would be spending
    /// real money on our guess.
    #[test]
    fn wallet_pools_carry_minimax_names_and_unknown_funding() {
        let pools = wallet_pools(WALLET).expect("the CLI-observed shape must parse");

        let ids: Vec<&str> = pools.iter().map(|pool| pool.id.as_str()).collect();
        assert_eq!(ids, ["cash_balance", "voucher_balance", "credit_balance"]);
        assert!(
            pools
                .iter()
                .all(|pool| pool.funding == PoolFunding::Unknown),
            "no pool may claim a funding MiniMax does not state: {pools:?}"
        );
        assert!(
            !pools
                .iter()
                .any(|pool| pool.id.contains("granted")
                    || pool.label.to_lowercase().contains("granted")),
            "a granted label would be ours, not MiniMax's: {pools:?}"
        );
    }

    /// The spendable total is not published beside its own parts.
    #[test]
    fn the_available_total_is_not_a_pool() {
        let pools = wallet_pools(WALLET).expect("parses");
        assert!(
            !pools.iter().any(|pool| pool.id.contains("available")),
            "available_amount is the sum of the parts: {pools:?}"
        );
        let summed: i64 = pools
            .iter()
            .filter_map(|pool| pool.remaining.as_ref().map(|amount| amount.minor))
            .sum();
        assert_eq!(summed, 9_800, "the pools must sum to the stated total");
    }

    /// A wallet body that states nothing readable is an error, not an empty
    /// wallet: the two are opposite facts about an account's money.
    #[test]
    fn an_unreadable_wallet_is_an_error_rather_than_no_credit() {
        assert!(matches!(
            wallet_pools(b"not json"),
            Err(FetchError::Decode(_))
        ));
        assert!(matches!(
            wallet_pools(br#"{ "base_resp": { "status_code": 0 } }"#),
            Err(FetchError::Decode(_))
        ));
    }
}

#[cfg(test)]
mod vault_lane_tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    use crate::credential_source::{VaultCredential, VaultGetError, VAULT_READ_MIN_TTL_MS};

    /// A remains body with one readable window.
    const REMAINS: &[u8] = br#"{
      "base_resp": { "status_code": 0 },
      "model_remains": [{
        "model_name": "general",
        "current_interval_total_count": 100,
        "current_interval_usage_count": 80
      }]
    }"#;

    // Controlled legacy-route fixture: CodexBar v0.85.0
    // Tests/CodexBarTests/MiniMaxTokenPlanChangeTests.swift:425–442 supplies this
    // HTTP 200 bearer body for /v1/token_plan/remains, not the legacy route.
    const INVALID_KEY: &str =
        r#"{"base_resp":{"status_code":1001,"status_msg":"invalid api key"}}"#;

    /// A port nothing listens on, for the host a test must not reach.
    const UNREACHABLE: &str = "http://127.0.0.1:1";

    type Reports = Arc<Mutex<Vec<(u16, u64)>>>;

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
            assert_eq!(min_ttl_ms, VAULT_READ_MIN_TTL_MS);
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
            account_id: None,
            email: None,
            org_name: None,
            project_id: None,
        }
    }

    fn vault_handle() -> CredentialHandle {
        CredentialHandle::scoped("apikey:minimax-coding-plan:main", "apikey")
    }

    /// A provider whose two regional hosts are the given URLs.
    fn provider_at(
        source: Option<Arc<dyn CredentialSource>>,
        global: &str,
        china: &str,
    ) -> MinimaxProvider {
        let mut provider =
            MinimaxProvider::new_with_handle_loader(source, Arc::new(VaultHandleLoader::default()));
        provider.global_base = global.to_string();
        provider.china_base = china.to_string();
        provider
    }

    /// An environment holding exactly these variables.
    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + Send + Sync + 'static {
        let values: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        move |key| values.get(key).map(OsString::from)
    }

    async fn settled(reports: &Reports) -> Vec<(u16, u64)> {
        // The report is sent from a spawned task; give it a chance to run.
        for _ in 0..20 {
            if !reports.lock().unwrap().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        reports.lock().unwrap().clone()
    }

    #[test]
    fn a_vault_handle_replaces_the_environment_lane() {
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[("apikey:minimax-coding-plan:main", "apikey")]);
        let (source, _) = source(Err(VaultGetError::Permanent));
        let provider = MinimaxProvider::new_with_handle_loader(Some(source), loader);

        let handles = provider.handles().unwrap();
        assert_eq!(
            handles,
            vec![CredentialHandle::scoped(
                "apikey:minimax-coding-plan:main",
                "apikey"
            )],
            "only the vault lane may be enumerated once a vault key exists"
        );
    }

    #[tokio::test]
    async fn the_catalogue_token_plan_key_stays_on_the_international_host() {
        let id = "apikey:minimax-code:fixture";
        let (base, request) = crate::loopback::serve_once(200, REMAINS.to_vec()).await;
        let (source, _) = source(Ok(credential(b"stored-plan-key", 7)));
        let provider = provider_at(Some(source), &base, UNREACHABLE);
        provider
            .handle_loader
            .install_rows_for_test(&[(id, "apikey")]);
        let handles = provider.handles().unwrap();
        assert_eq!(handles, [CredentialHandle::scoped(id, "apikey")]);
        let attempt = provider
            .fetch_handle_from(
                &handles[0],
                env_of(&[("MINIMAX_API_REGION", "cn"), ("MINIMAX_API_KEY", "env-key")]),
            )
            .await;
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        let request = request.await.unwrap().to_ascii_lowercase();
        assert!(request.contains("authorization: bearer stored-plan-key"));

        let existing = "apikey:minimax-coding-plan";
        provider
            .handle_loader
            .install_rows_for_test(&[(id, "apikey"), (existing, "apikey")]);
        assert_eq!(
            provider.handles().unwrap(),
            [CredentialHandle::scoped(existing, "apikey")]
        );
    }

    #[tokio::test]
    async fn a_mainland_plan_key_reads_only_its_percent_endpoint_and_yields_to_older_keys() {
        let id = "apikey:minimax-code-cn:fixture";
        let body = br#"{"base_resp":{"status_code":0},"model_remains":[{
            "model_name":"general","current_interval_status":3,
            "current_interval_used_percent":"8%","current_weekly_status":2,
            "current_weekly_used_percent":"19%"
        }]}"#;
        let (base, request) = crate::loopback::serve_once(200, body.to_vec()).await;
        let (source, _) = source(Ok(credential(b"stored-mainland-plan-key", 7)));
        let mut provider = provider_at(Some(source), UNREACHABLE, UNREACHABLE);
        provider.mainland_plan_base = base;
        provider
            .handle_loader
            .install_rows_for_test(&[(id, "apikey")]);
        let handles = provider.handles().unwrap();
        assert_eq!(handles, [CredentialHandle::scoped(id, "apikey")]);
        let attempt = provider
            .fetch_handle_from(
                &handles[0],
                env_of(&[("MINIMAX_API_REGION", "cn"), ("MINIMAX_API_KEY", "env-key")]),
            )
            .await;
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert!(attempt.pools.is_none());
        let usage = attempt.usage.unwrap();
        assert!(usage.primary.is_none());
        assert_eq!(usage.secondary.unwrap().used_percent, 100.0);
        let request = request.await.unwrap().to_ascii_lowercase();
        assert!(request.starts_with("get /backend/account/token_plan/remains_percent "));
        assert!(request.contains("authorization: bearer stored-mainland-plan-key"));

        for existing in ["apikey:minimax-coding-plan", "apikey:minimax-code:fixture"] {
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
    async fn mainland_plan_body_refusals_are_scrubbed_and_only_http_401_is_reported() {
        let (source, reports) = source(Ok(credential(b"fixture-key", 7)));
        let mut provider = provider_at(Some(source), UNREACHABLE, UNREACHABLE);
        let handle = CredentialHandle::scoped("apikey:minimax-code-cn", "apikey");
        for (code, class, expected) in [
            (1016, "credential_rejected", "refused [redacted]"),
            (
                1003,
                "credential_unusable",
                "This key has no MiniMax plan access: refused [redacted]",
            ),
        ] {
            let body = format!(
                r#"{{"base_resp":{{"status_code":{code},"status_msg":"refused fixture-key"}}}}"#
            );
            let (base, _) = crate::loopback::serve_once(200, body.into_bytes()).await;
            provider.mainland_plan_base = base;
            let error = provider
                .fetch_handle_from(&handle, env_of(&[]))
                .await
                .usage
                .unwrap_err();
            assert_eq!(error.error_class(), class);
            assert!(
                matches!(error, FetchError::Unauthorized(message) | FetchError::CredentialUnusable(message) if message == expected)
            );
            assert!(settled(&reports).await.is_empty());
        }

        let (base, _) = crate::loopback::serve_once(401, Vec::new()).await;
        provider.mainland_plan_base = base;
        let attempt = provider.fetch_handle_from(&handle, env_of(&[])).await;
        assert!(matches!(
            attempt.usage,
            Err(FetchError::ProviderStatus(401, _))
        ));
        assert_eq!(settled(&reports).await, [(401, 7)]);
    }

    #[tokio::test]
    async fn a_plan_refusal_inside_http_success_keeps_the_reason_without_the_key() {
        let body = br#"{"base_resp":{"status_code":1001,"status_msg":"plan unavailable for fixture-key"}}"#;
        let (base, _) = crate::loopback::serve_once(200, body.to_vec()).await;
        let (source, _) = source(Ok(credential(b"fixture-key", 4)));
        let provider = provider_at(Some(source), &base, UNREACHABLE);
        let attempt = provider
            .fetch_handle_from(
                &CredentialHandle::scoped("apikey:minimax-code", "apikey"),
                env_of(&[]),
            )
            .await;
        assert!(
            matches!(attempt.usage, Err(FetchError::Upstream(message)) if message == "plan unavailable for [redacted]")
        );
    }

    #[test]
    fn without_a_vault_handle_the_environment_lane_is_enumerated() {
        let (source, _) = source(Err(VaultGetError::Permanent));
        let provider = MinimaxProvider::new_with_handle_loader(
            Some(source),
            Arc::new(VaultHandleLoader::default()),
        );
        assert_eq!(
            provider.handles().unwrap(),
            vec![CredentialHandle::implicit()]
        );
    }

    /// The vault lane sends the vault key even when an environment key is set.
    ///
    /// The environment key is present on purpose: without it, a vault fetch that
    /// fell back to the environment would fail rather than send the wrong key,
    /// and this test could not tell the two apart.
    #[tokio::test]
    async fn the_vault_lane_sends_the_vault_key_not_the_environment_key() {
        let (base, request) = crate::loopback::serve_once(200, REMAINS.to_vec()).await;
        let (source, reports) = source(Ok(credential(b"minimax-vault-key", 7)));
        let provider = provider_at(Some(source), &base, UNREACHABLE);

        let attempt = provider
            .fetch_handle_from(
                &vault_handle(),
                env_of(&[("MINIMAX_API_KEY", "minimax-env-key")]),
            )
            .await;

        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        let request = request.await.unwrap().to_ascii_lowercase();
        assert!(
            request.contains("authorization: bearer minimax-vault-key"),
            "{request}"
        );
        assert!(!request.contains("minimax-env-key"), "{request}");
        assert!(reports.lock().unwrap().is_empty());
    }

    /// The wallet takes the connection and never answers. Neither lane waits so
    /// long for it that the fetch runs out and loses the usage read before.
    #[tokio::test(start_paused = true)]
    async fn a_silent_wallet_does_not_cost_the_usage() {
        use std::time::Duration;
        use tokio::io::AsyncWriteExt as _;

        for handle in [vault_handle(), CredentialHandle::implicit()] {
            let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let (asked, wallet_asked) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut usage, _) = listener.accept().await.unwrap();
                crate::loopback::read_request(&mut usage).await;
                let head = "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length:";
                let head = format!("{head} {}\r\n\r\n", REMAINS.len());
                usage.write_all(head.as_bytes()).await.unwrap();
                usage.write_all(REMAINS).await.unwrap();
                drop(usage);
                let wallet = listener.accept().await.unwrap();
                asked.send(()).unwrap();
                std::future::pending::<()>().await;
                drop(wallet);
            });
            // Real connections need the paused clock to stand still meanwhile.
            let hold_clock = tokio::spawn(async {
                loop {
                    tokio::task::yield_now().await;
                }
            });
            let (source, _) = source(Ok(credential(b"minimax-vault-key", 7)));
            let provider = provider_at(Some(source), &base, UNREACHABLE);
            let started = Instant::now();
            let mut fetch = std::pin::pin!(provider
                .fetch_handle_from(&handle, env_of(&[("MINIMAX_API_KEY", "minimax-env-key")])));
            let asked = tokio::select! {
                asked = wallet_asked => asked.is_ok(),
                _ = &mut fetch => false,
            };
            hold_clock.abort();
            assert!(asked, "the wallet must be asked for");
            let attempt = fetch.await;
            assert!(started.elapsed() < Duration::from_secs(10));
            assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
            assert!(attempt.pools.is_none());
            server.abort();
        }
    }

    /// `MINIMAX_API_REGION` picks the host for the vault lane too.
    #[tokio::test]
    async fn the_region_setting_applies_to_the_vault_lane() {
        let (china, request) = crate::loopback::serve_once(200, REMAINS.to_vec()).await;
        let (source, _) = source(Ok(credential(b"minimax-vault-key", 7)));
        let provider = provider_at(Some(source), UNREACHABLE, &china);

        let attempt = provider
            .fetch_handle_from(&vault_handle(), env_of(&[("MINIMAX_API_REGION", "cn")]))
            .await;

        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        assert!(request
            .await
            .unwrap()
            .starts_with("GET /v1/api/openplatform"));
    }

    /// A 401 from both hosts is the key being refused, and is reported with the
    /// record version that served it.
    #[tokio::test]
    async fn a_vault_key_refused_with_401_is_reported() {
        let (global, _) = crate::loopback::serve_once(401, Vec::new()).await;
        let (china, _) = crate::loopback::serve_once(401, Vec::new()).await;
        let (source, reports) = source(Ok(credential(b"minimax-vault-key", 44)));
        let provider = provider_at(Some(source), &global, &china);

        let attempt = provider
            .fetch_handle_from(&vault_handle(), env_of(&[]))
            .await;

        assert!(matches!(
            attempt.usage,
            Err(FetchError::ProviderStatus(401, _))
        ));
        assert_eq!(settled(&reports).await, vec![(401, 44)]);
    }

    #[tokio::test]
    async fn a_legacy_remains_invalid_key_is_rejected_without_reporting_to_vault() {
        // CodexBar v0.85.0 Tests/CodexBarTests/MiniMaxProviderTests.swift:255–261
        // also checks case and whitespace in the web parser. Both bodies are
        // served on our legacy route here; neither is a capture from that route.
        let padded = br#"{"base_resp":{"status_code":1001,"status_msg":" INVALID API KEY \n"}}"#;
        for body in [INVALID_KEY.as_bytes(), padded] {
            let (global, request) = crate::loopback::serve_once(200, body.to_vec()).await;
            let (china, china_paths) = serve_paths(|_| (403, "")).await;
            let (source, reports) = source(Ok(credential(b"minimax-vault-key", 44)));
            let provider = provider_at(Some(source), &global, &china);

            let attempt = provider
                .fetch_handle_from(&vault_handle(), env_of(&[]))
                .await;

            let request = request.await.unwrap();
            assert_eq!(request.split_whitespace().nth(1), Some(REMAINS_PATH));
            assert!(request
                .to_ascii_lowercase()
                .contains("authorization: bearer minimax-vault-key"));
            let error = attempt.usage.expect_err("the remains body refused the key");
            assert_eq!(error.error_class(), "credential_rejected", "{error}");
            assert!(china_paths.lock().unwrap().is_empty());
            assert!(settled(&reports).await.is_empty());
        }
    }

    /// A 403 is not reported: it can describe entitlement rather than a bad key.
    #[tokio::test]
    async fn a_vault_key_refused_with_403_is_not_reported() {
        let (global, _) = crate::loopback::serve_once(403, Vec::new()).await;
        let (china, _) = crate::loopback::serve_once(403, Vec::new()).await;
        let (source, reports) = source(Ok(credential(b"minimax-vault-key", 44)));
        let provider = provider_at(Some(source), &global, &china);

        let attempt = provider
            .fetch_handle_from(&vault_handle(), env_of(&[]))
            .await;

        assert!(matches!(
            attempt.usage,
            Err(FetchError::ProviderStatus(403, _))
        ));
        assert!(settled(&reports).await.is_empty());
    }

    /// A global 401 that the China host then accepts was a region mismatch,
    /// not a rejected key, so nothing is reported.
    #[tokio::test]
    async fn a_global_401_the_china_host_accepts_is_not_reported() {
        let (global, _) = crate::loopback::serve_once(401, Vec::new()).await;
        let (china, _) = crate::loopback::serve_once(200, REMAINS.to_vec()).await;
        let (source, reports) = source(Ok(credential(b"minimax-vault-key", 44)));
        let provider = provider_at(Some(source), &global, &china);

        let attempt = provider
            .fetch_handle_from(&vault_handle(), env_of(&[]))
            .await;

        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        assert!(settled(&reports).await.is_empty());
    }

    /// Serve every request with `respond(path)`, recording each path asked.
    async fn serve_paths(
        respond: fn(&str) -> (u16, &'static str),
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let paths = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&paths);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let request = crate::loopback::read_request(&mut stream).await;
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body) = respond(&path);
                recorded.lock().unwrap().push(path);
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                if stream.write_all(response.as_bytes()).await.is_err() {
                    return;
                }
            }
        });
        (format!("http://{address}"), paths)
    }

    #[tokio::test]
    async fn a_wallet_invalid_key_body_leaves_usage_healthy_without_pools() {
        let (global, paths) = serve_paths(|path| match path {
            REMAINS_PATH => (200, std::str::from_utf8(REMAINS).unwrap()),
            BALANCE_PATH => (200, INVALID_KEY),
            _ => (404, ""),
        })
        .await;
        let (source, reports) = source(Ok(credential(b"minimax-vault-key", 44)));
        let provider = provider_at(Some(source), &global, UNREACHABLE);

        let attempt = provider
            .fetch_handle_from(&vault_handle(), env_of(&[]))
            .await;

        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        assert!(attempt.pools.is_none());
        assert_eq!(*paths.lock().unwrap(), [REMAINS_PATH, BALANCE_PATH]);
        assert!(settled(&reports).await.is_empty());
    }

    /// The wallet is asked on the host that accepted the credential.
    ///
    /// A key minted in one region is rejected by the other, and the rate-window
    /// request already falls back from global to China on a 401. If the wallet
    /// then used the originally configured host, an account that only works in
    /// China would have its windows fetched from China and its wallet asked in
    /// the wrong place -- earning a 401 for a credential that is perfectly good.
    ///
    /// Worse, the failure would be invisible: wallet errors are deliberately
    /// discarded, so this would present as "MiniMax reports no pools" forever
    /// rather than as anything anyone could debug.
    #[tokio::test]
    async fn the_wallet_follows_the_host_that_answered() {
        let (global, global_paths) = serve_paths(|_| (401, "")).await;
        let (china, china_paths) = serve_paths(|path| {
            if path == REMAINS_PATH {
                (
                    200,
                    r#"{"base_resp":{"status_code":0},"model_remains":[{"model_name":"general",
                    "current_interval_total_count":100,"current_interval_usage_count":80}]}"#,
                )
            } else {
                (
                    200,
                    r#"{"available_amount":"98.00","cash_balance":"0.00",
                    "voucher_balance":"98.00","credit_balance":"0.00","owed_amount":"0.00",
                    "base_resp":{"status_code":0}}"#,
                )
            }
        })
        .await;
        let provider = provider_at(None, &global, &china);

        let attempt = provider
            .fetch_handle_from(
                &CredentialHandle::implicit(),
                env_of(&[("MINIMAX_API_KEY", "minimax-env-key")]),
            )
            .await;

        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        assert!(
            attempt.pools.is_some(),
            "the wallet answered on the China host"
        );
        assert_eq!(
            *global_paths.lock().unwrap(),
            vec![REMAINS_PATH.to_string()],
            "the global host refused the key and must not be asked for the wallet"
        );
        assert_eq!(
            *china_paths.lock().unwrap(),
            vec![REMAINS_PATH.to_string(), BALANCE_PATH.to_string()]
        );
    }

    /// The environment lane still reads the environment key.
    #[tokio::test]
    async fn the_environment_lane_sends_the_environment_key() {
        let (base, request) = crate::loopback::serve_once(200, REMAINS.to_vec()).await;
        let provider = provider_at(None, &base, UNREACHABLE);

        let attempt = provider
            .fetch_handle_from(
                &CredentialHandle::implicit(),
                env_of(&[("MINIMAX_API_KEY", "minimax-env-key")]),
            )
            .await;

        assert_eq!(attempt.source.as_deref(), Some("api"));
        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        assert!(request
            .await
            .unwrap()
            .to_ascii_lowercase()
            .contains("authorization: bearer minimax-env-key"));
    }

    /// No key in the environment is still an absent credential, with the same
    /// message as before the vault lane existed.
    #[tokio::test]
    async fn a_missing_environment_key_is_still_credential_absent() {
        let provider = provider_at(None, UNREACHABLE, UNREACHABLE);

        let attempt = provider
            .fetch_handle_from(&CredentialHandle::implicit(), env_of(&[]))
            .await;

        let error = attempt.usage.expect_err("no key is configured");
        assert_eq!(error.error_class(), "credential_absent");
        assert_eq!(
            error.to_string(),
            FetchError::NoSession(
                "none of [\"MINIMAX_CODING_API_KEY\", \"MINIMAX_API_KEY\"] is set".to_string()
            )
            .to_string()
        );
    }
}
