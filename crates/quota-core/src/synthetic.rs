//! Synthetic usage fetcher — credential from an environment variable, or from
//! the shared opencode auth store.
//!
//! VERIFICATION: fixture-verified (CodexBar-sourced), NOT live-verified — no
//! SYNTHETIC_API_KEY available. Endpoint, headers, and response shape ported from
//! CodexBar (SyntheticUsageStats.swift:95,102-106,189-201,242-292,306-321,624-643,672-698
//! and SyntheticSettingsReader.swift:4,7). Rides the live-proven http.rs.
//!
//! These upstream paths were verified at CodexBar v0.37.2 and NO LONGER EXIST
//! upstream: the QuickJS plugin-engine migration replaced this provider's
//! Swift fetcher with plugin JS. The citation is kept with its tag rather
//! than deleted -- it is the provenance for a fixture-verified port, and a
//! tagged path is still openable while a bare one sends a reader hunting.
//! Flagged by scripts/parity-citations.py.

use async_trait::async_trait;
use std::sync::Arc;

use crate::credential_source::CredentialSource;
use crate::provider::{CredentialHandle, FetchAttempt, HandlesError};
use crate::vault_handles::VaultHandleLoader;
use crate::LOG_TAG;
use crate::{
    env,
    http::JsonRequest,
    model::{ProviderUsage, RateWindow, Regeneration, RegenerationStep, Usage},
    opencode_auth::{self, OpencodeAuth},
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "synthetic";
const API_KEY_ENV: &[&str] = &["SYNTHETIC_API_KEY"];
/// This provider's key in opencode's auth store.
const OPENCODE_PROVIDER: &str = "synthetic";
const BASE_URL_ENV: &[&str] = &["SYNTHETIC_API_URL"];
const DEFAULT_BASE: &str = "https://api.synthetic.new/v2/quotas";

const PERCENT_USED_KEYS: &[&str] = &[
    "percentUsed",
    "usedPercent",
    "usagePercent",
    "usage_percent",
    "used_percent",
    "percent_used",
    "percent",
];
const PERCENT_REMAINING_KEYS: &[&str] = &[
    "percentRemaining",
    "remainingPercent",
    "remaining_percent",
    "percent_remaining",
];
const LIMIT_KEYS: &[&str] = &[
    "limit",
    "messageLimit",
    "message_limit",
    "messages",
    "maxRequests",
    "max_requests",
    "requestLimit",
    "request_limit",
    "quota",
    "max",
    "total",
    "capacity",
    "allowance",
];
const USED_KEYS: &[&str] = &[
    "used",
    "usage",
    "usedMessages",
    "used_messages",
    "messagesUsed",
    "messages_used",
    "requests",
    "requestCount",
    "request_count",
    "consumed",
    "spent",
];
const REMAINING_KEYS: &[&str] = &["remaining", "left", "available", "balance"];
const RESET_KEYS: &[&str] = &[
    "resetAt",
    "reset_at",
    "resetsAt",
    "resets_at",
    "renewAt",
    "renew_at",
    "renewsAt",
    "renews_at",
    // Not `nextTickAt` / `nextRegenAt`. Those date the next regeneration step,
    // when part of the pool comes back, and `resetsAt` promises the whole window
    // is restored by then. On the weekly credit pool that would overstate
    // headroom at the step instant, so a step time never becomes a reset.
    "periodEnd",
    "period_end",
    "expiresAt",
    "expires_at",
    "endAt",
    "end_at",
];
const STEP_AT_KEYS: &[&str] = &["nextRegenAt", "next_regen_at", "nextTickAt", "next_tick_at"];
const STEP_PERCENT_KEYS: &[&str] = &[
    "nextRegenPercent",
    "next_regen_percent",
    "nextTickPercent",
    "next_tick_percent",
    "tickPercent",
    "tick_percent",
];
const WINDOW_MINUTES_KEYS: &[&str] = &[
    "windowMinutes",
    "window_minutes",
    "periodMinutes",
    "period_minutes",
];
const WINDOW_HOURS_KEYS: &[&str] = &["windowHours", "window_hours", "periodHours", "period_hours"];
const WINDOW_DAYS_KEYS: &[&str] = &["windowDays", "window_days", "periodDays", "period_days"];
const WINDOW_SECONDS_KEYS: &[&str] = &[
    "windowSeconds",
    "window_seconds",
    "periodSeconds",
    "period_seconds",
];
const WINDOW_STRING_KEYS: &[&str] = &[
    "window",
    "windowLabel",
    "window_label",
    "period",
    "periodLabel",
    "period_label",
];

fn first_string(map: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = map.get(*key) {
            if let Some(s) = val.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

fn first_date(map: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = map.get(*key) {
            if let Some(date_str) = parse_date_value(val) {
                return Some(date_str);
            }
        }
    }
    None
}

fn parse_date_value(val: &serde_json::Value) -> Option<String> {
    if let Some(n) = val.as_f64() {
        return epoch_to_iso8601_f64(n);
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if let Ok(n) = trimmed.parse::<f64>() {
            return epoch_to_iso8601_f64(n);
        }
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
            return Some(
                dt.with_timezone(&chrono::Utc)
                    .format("%Y-%m-%dT%H:%M:%SZ")
                    .to_string(),
            );
        }
    }
    None
}

fn epoch_to_iso8601_f64(n: f64) -> Option<String> {
    let secs = if n > 1_000_000_000_000.0 {
        (n / 1000.0) as i64
    } else if n > 1_000_000_000.0 {
        n as i64
    } else {
        return None;
    };
    env::epoch_to_iso8601(secs)
}

/// Convert an upstream duration into a window length, refusing anything that is
/// not a plausible one.
///
/// The range is checked before the cast, because `as i64` saturates rather than
/// failing: an infinite or astronomically large value would otherwise become
/// `i64::MAX` and read as an ordinary length.
fn minutes_from(value: f64) -> Option<i64> {
    if !value.is_finite() {
        return None;
    }
    let minutes = value.round();
    if !(1.0..=crate::wire_sanity::MAX_WINDOW_MINUTES as f64).contains(&minutes) {
        return None;
    }
    Some(minutes as i64)
}

fn window_minutes(map: &serde_json::Map<String, serde_json::Value>) -> Option<i64> {
    // A length stated directly in minutes is checked too: it arrives as an
    // integer, so no cast is involved, but nothing stops the upstream sending a
    // negative or absurd one.
    if let Some(minutes) = crate::json_scan::first_i64(map, WINDOW_MINUTES_KEYS) {
        return crate::wire_sanity::plausible_window_length(minutes).then_some(minutes);
    }
    if let Some(hours) = crate::json_scan::first_finite_f64(map, WINDOW_HOURS_KEYS) {
        return minutes_from(hours * 60.0);
    }
    if let Some(days) = crate::json_scan::first_finite_f64(map, WINDOW_DAYS_KEYS) {
        return minutes_from(days * 24.0 * 60.0);
    }
    if let Some(seconds) = crate::json_scan::first_finite_f64(map, WINDOW_SECONDS_KEYS) {
        return minutes_from(seconds / 60.0);
    }
    if let Some(text) = first_string(map, WINDOW_STRING_KEYS) {
        return window_minutes_from_text(&text);
    }
    None
}

fn window_minutes_from_text(text: &str) -> Option<i64> {
    let normalized: String = text
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if normalized.is_empty() {
        return None;
    }

    let mut suffix_multipliers = vec![
        ("minutes", 1.0),
        ("minute", 1.0),
        ("mins", 1.0),
        ("min", 1.0),
        ("m", 1.0),
        ("hours", 60.0),
        ("hour", 60.0),
        ("hrs", 60.0),
        ("hr", 60.0),
        ("h", 60.0),
        ("days", 24.0 * 60.0),
        ("day", 24.0 * 60.0),
        ("d", 24.0 * 60.0),
    ];
    suffix_multipliers.sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));

    for (suffix, multiplier) in suffix_multipliers {
        if normalized.ends_with(suffix) {
            let value_text = &normalized[..normalized.len() - suffix.len()];
            if let Ok(value) = value_text.parse::<f64>() {
                if value > 0.0 {
                    // Range-checked like the numeric paths: a textual length can
                    // carry an exponent, so "1e400d" parses as infinity and the
                    // cast would saturate into an ordinary-looking length.
                    return minutes_from(value * multiplier);
                }
            }
        }
    }
    None
}

fn is_quota_payload(map: &serde_json::Map<String, serde_json::Value>) -> bool {
    let checks = &[
        LIMIT_KEYS,
        USED_KEYS,
        REMAINING_KEYS,
        PERCENT_USED_KEYS,
        PERCENT_REMAINING_KEYS,
    ];
    checks
        .iter()
        .any(|keys| crate::json_scan::first_finite_f64(map, keys).is_some())
}

fn parse_quota(map: &serde_json::Map<String, serde_json::Value>) -> Option<RateWindow> {
    // PERCENT KEYS ARE READ ON A 0-100 SCALE, AS THEIR NAMES SAY.
    //
    // This used to guess the scale from the value -- anything <= 1 was taken
    // for a fraction and multiplied by 100, a rule carried over from the
    // upstream reader (CodexBar v0.65.0 `Resources/Plugins/synthetic.js` still
    // has it). A value-based guess has a hole at the boundary because 0.5% and
    // 50% are both legal readings, and it fails in the dangerous direction: an
    // account with its last 1% of weekly credits (`percentRemaining` 0.9878)
    // published about 1% used. Observed on a reporter's host (insula#21): each
    // mis-scaled sample was a small rise from the true 0-100 reading before it,
    // which only a 0-100 provider produces.
    let percent_used = crate::json_scan::first_finite_f64(map, PERCENT_USED_KEYS);
    let percent_remaining = crate::json_scan::first_finite_f64(map, PERCENT_REMAINING_KEYS);

    let mut used_percent = percent_used;
    if used_percent.is_none() {
        if let Some(remaining) = percent_remaining {
            used_percent = Some(100.0 - remaining);
        }
    }

    if used_percent.is_none() {
        let mut limit = crate::json_scan::first_finite_f64(map, LIMIT_KEYS);
        let mut used = crate::json_scan::first_finite_f64(map, USED_KEYS);
        let remaining = crate::json_scan::first_finite_f64(map, REMAINING_KEYS);

        if limit.is_none() {
            if let (Some(u), Some(r)) = (used, remaining) {
                limit = Some(u + r);
            }
        }
        if used.is_none() {
            if let (Some(l), Some(r)) = (limit, remaining) {
                used = Some(l - r);
            }
        }

        if let (Some(l), Some(u)) = (limit, used) {
            if l > 0.0 {
                used_percent = Some((u / l) * 100.0);
            }
        }
    }

    let used_percent = used_percent?;
    let clamped = used_percent.clamp(0.0, 100.0);

    let resets_at = first_date(map, RESET_KEYS);
    let window_minutes = window_minutes(map);

    Some(RateWindow {
        window_kind: first_string(map, WINDOW_STRING_KEYS).and_then(|text| {
            match text.trim().to_ascii_lowercase().as_str() {
                "hourly" => Some(cortexkit_provider_usage::window_kind::HOURLY.to_string()),
                "daily" => Some(cortexkit_provider_usage::window_kind::DAILY.to_string()),
                "weekly" => Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
                "monthly" => Some(cortexkit_provider_usage::window_kind::MONTHLY.to_string()),
                "5h" | "5hr" | "5 hours" => {
                    Some(cortexkit_provider_usage::window_kind::FIVE_HOUR.to_string())
                }
                "5-hour" => Some(cortexkit_provider_usage::window_kind::FIVE_HOUR.to_string()),
                "five_hour" => Some(cortexkit_provider_usage::window_kind::FIVE_HOUR.to_string()),
                "1d" => Some(cortexkit_provider_usage::window_kind::DAILY.to_string()),
                "7d" | "7 days" => Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
                _ => None,
            }
        }),
        used_percent: clamped,
        raw_used_percent: None,
        resets_at,
        window_minutes,
        used_count: None,
        total_count: None,
        regeneration: regeneration_step(map),
        breakdown: None,
        model_scope: None,
    })
}

/// The next regeneration step a quota block states, published as a `step`.
///
/// Synthetic's weekly credit pool returns in steps: `nextRegenAt` dates the next
/// one and `nextRegenPercent` says how much of the pool it returns. Neither is a
/// reset (see `RESET_KEYS`). Published only when the block states a time; a size
/// that isn't a finite share of the window (0 < p <= 100) is left unstated rather
/// than passed on.
fn regeneration_step(map: &serde_json::Map<String, serde_json::Value>) -> Option<Regeneration> {
    let at = first_date(map, STEP_AT_KEYS)?;
    let percent = crate::json_scan::first_finite_f64(map, STEP_PERCENT_KEYS)
        .filter(|p| *p > 0.0 && *p <= 100.0);
    Some(Regeneration {
        mechanic: "step".to_string(),
        rate: None,
        next_step: Some(RegenerationStep { at, percent }),
    })
}

fn named_quota(
    val: &serde_json::Value,
    kind: &str,
    model_scope: Option<&str>,
) -> Option<RateWindow> {
    let map = val.as_object()?;
    if is_quota_payload(map) {
        parse_quota(map).map(|mut window| {
            window.window_kind = Some(kind.to_string());
            window.model_scope = model_scope.map(str::to_owned);
            window
        })
    } else {
        None
    }
}

fn prioritized_quota_slots(
    root: &serde_json::Map<String, serde_json::Value>,
) -> Option<Vec<Option<RateWindow>>> {
    let data_dict = root.get("data").and_then(|v| v.as_object());

    // `planWeeklyLimit` is the weekly credit pool on Synthetic's current plans
    // (measured 2026-10-26 and 2026-11-01): it carries only `percentRemaining`
    // and the next regeneration step, no reset. `weeklyTokenLimit` is the older
    // name; a response carrying both is taken by the current one.
    let plan_weekly = root
        .get("planWeeklyLimit")
        .or_else(|| data_dict.and_then(|d| d.get("planWeeklyLimit")));
    let account_wide = Some(cortexkit_provider_usage::model_scope::ALL);
    let weekly = plan_weekly
        .or_else(|| {
            root.get("weeklyTokenLimit")
                .or_else(|| data_dict.and_then(|d| d.get("weeklyTokenLimit")))
        })
        .and_then(|v| {
            named_quota(
                v,
                cortexkit_provider_usage::window_kind::WEEKLY,
                account_wide,
            )
        });

    // A readable new-plan weekly pool retires the five-hour allowance.
    // CodexBar v0.84.0's synthetic.js accepts any finite quota field as its
    // marker. Insula deliberately requires a parsed weekly window instead:
    // an incomplete block must not hide the only readable allowance.
    let rolling = if plan_weekly.is_some() && weekly.is_some() {
        None
    } else {
        root.get("rollingFiveHourLimit")
            .or_else(|| data_dict.and_then(|d| d.get("rollingFiveHourLimit")))
            .and_then(|v| {
                named_quota(
                    v,
                    cortexkit_provider_usage::window_kind::FIVE_HOUR,
                    account_wide,
                )
            })
    };

    let search_hourly = root
        .get("search")
        .and_then(|v| v.as_object())
        .and_then(|s| s.get("hourly"))
        .or_else(|| {
            data_dict.and_then(|d| {
                d.get("search")
                    .and_then(|v| v.as_object())
                    .and_then(|s| s.get("hourly"))
            })
        })
        .and_then(|v| named_quota(v, cortexkit_provider_usage::window_kind::HOURLY, None));

    if rolling.is_some() || weekly.is_some() || search_hourly.is_some() {
        Some(vec![rolling, weekly, search_hourly])
    } else {
        None
    }
}

/// Quota objects for a response that carries none of the priority slots.
///
/// `subscription` is read only here, never beside the priority slots, and that
/// is deliberate: on accounts that have the rolling five-hour and weekly limits
/// it is a legacy field. Measured on insula#33 (2026-09-26): across 6,402
/// samples over 47 days of heavy use, `subscription.requests` stayed exactly 0
/// while `rollingFiveHourLimit` moved, and `renewsAt` sat 5 to 6 hours ahead of
/// each sample, so it is not a billing period either. Publishing it beside the
/// priority slots would give every such account a window that never moves,
/// which a consumer could fold into headroom.
fn fallback_quota_objects(
    root: &serde_json::Map<String, serde_json::Value>,
) -> Vec<serde_json::Map<String, serde_json::Value>> {
    let data_dict = root.get("data").and_then(|v| v.as_object());

    let keys = &[
        "quotas",
        "quota",
        "limits",
        "usage",
        "entries",
        "subscription",
        "data",
    ];

    for key in keys {
        if let Some(candidate) = root.get(*key) {
            let extracted = extract_quota_objects(candidate);
            if !extracted.is_empty() {
                return extracted;
            }
        }
    }

    if let Some(data) = data_dict {
        for key in keys {
            if let Some(candidate) = data.get(*key) {
                let extracted = extract_quota_objects(candidate);
                if !extracted.is_empty() {
                    return extracted;
                }
            }
        }
    }

    Vec::new()
}

fn extract_quota_objects(
    val: &serde_json::Value,
) -> Vec<serde_json::Map<String, serde_json::Value>> {
    let mut results = Vec::new();
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(map) = item.as_object() {
                    if is_quota_payload(map) {
                        results.push(map.clone());
                    } else {
                        results.extend(extract_quota_objects(item));
                    }
                } else {
                    results.extend(extract_quota_objects(item));
                }
            }
        }
        serde_json::Value::Object(map) => {
            if is_quota_payload(map) {
                results.push(map.clone());
            } else {
                let mut sorted_keys: Vec<&String> = map.keys().collect();
                sorted_keys.sort();
                for key in sorted_keys {
                    if let Some(child) = map.get(key) {
                        results.extend(extract_quota_objects(child));
                    }
                }
            }
        }
        _ => {}
    }
    results
}

pub fn normalize_usage(body: &[u8]) -> Result<Usage, FetchError> {
    let json_val: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| FetchError::Decode(format!("synthetic response not decodable: {e}")))?;

    let root = match json_val {
        serde_json::Value::Object(map) => map,
        serde_json::Value::Array(arr) => {
            let mut map = serde_json::Map::new();
            map.insert("quotas".to_string(), serde_json::Value::Array(arr));
            map
        }
        _ => {
            return Err(FetchError::Decode(
                "synthetic response is neither object nor array".to_string(),
            ))
        }
    };

    if let Some(slots) = prioritized_quota_slots(&root) {
        let primary = slots.first().cloned().flatten();
        let secondary = slots.get(1).cloned().flatten();
        let tertiary = slots.get(2).cloned().flatten();
        return Ok(Usage {
            unmetered_pools: None,
            primary,
            secondary,
            tertiary,
            extra_rate_windows: None,
        });
    }

    let fallback_objects = fallback_quota_objects(&root);
    let mut quotas = Vec::new();
    for obj in fallback_objects {
        if let Some(window) = parse_quota(&obj) {
            quotas.push(window);
        }
    }

    let primary = quotas.first().cloned();
    let secondary = quotas.get(1).cloned();
    let tertiary = quotas.get(2).cloned();

    Ok(Usage {
        unmetered_pools: None,
        primary,
        secondary,
        tertiary,
        extra_rate_windows: None,
    })
}

pub struct SyntheticProvider {
    http: reqwest::Client,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    /// Overrides the `SYNTHETIC_API_URL` environment variable, for tests.
    base_url: Option<String>,
}

impl SyntheticProvider {
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            http: crate::http::provider_client(),
            credential_source,
            handle_loader,
            base_url: None,
        }
    }

    fn base(&self) -> String {
        self.base_url.clone().unwrap_or_else(|| {
            env::first_env(BASE_URL_ENV).unwrap_or_else(|| DEFAULT_BASE.to_string())
        })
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

    async fn fetch_with_key(&self, key: &str) -> Result<ProviderUsage, FetchError> {
        let body = JsonRequest::get(self.base())
            .bearer(key)
            .send(&self.http)
            .await?;
        let usage = normalize_usage(&body)?;
        Ok(ProviderUsage::healthy(PROVIDER_NAME, None, "api", usage))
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
                eprintln!(
                    "{LOG_TAG} warning: synthetic vault credential.get failed ({handle_id}): {error:?}"
                );
                return FetchAttempt::unverified_vault_failure(error);
            }
        };
        let record_version = credential.record_version;
        let key = match crate::credential_source::take_utf8_payload(&mut credential.payload) {
            Ok(value) => value,
            Err(error) => return FetchAttempt::failure(None, None, error),
        };

        let result = JsonRequest::get(self.base())
            .bearer(&key)
            .send_provider_status_first(&self.http, PROVIDER_NAME)
            .await
            .map(|response| response.body)
            .and_then(|body| normalize_usage(&body))
            .map(|usage| ProviderUsage::healthy(PROVIDER_NAME, None, "vault", usage));
        if let Err(error) = &result {
            self.report_auth_failure(handle, record_version, error);
        }
        match result {
            Ok(entry) => FetchAttempt::from_provider_usage(Ok(entry)),
            Err(error) => FetchAttempt::failure(None, Some("vault".to_string()), error),
        }
    }
}

/// The API key, from the environment or the shared opencode auth store.
///
/// The environment wins so an operator can point this at another account
/// without touching a file another tool owns. The store is the fallback because
/// this key already lives there on any machine where opencode is configured for
/// this provider, and several providers here read it for exactly that reason --
/// requiring an environment variable as well would report an account that is
/// configured on the host as one that is not.
fn resolve_api_key() -> Result<String, FetchError> {
    resolve_api_key_from(env::first_env(API_KEY_ENV), || {
        opencode_auth::read_provider(OPENCODE_PROVIDER)
    })
}

/// The precedence, over a supplied environment value and store lookup.
///
/// Split from [`resolve_api_key`] so both halves of the rule can be tested: that
/// the environment wins when set, and that the store is consulted when it is
/// not. Testing only the classification below would leave the fallback
/// unreached by any test -- the wiring is the part that was missing before, and
/// removing it is invisible to a suite that only exercises the classifier.
///
/// The lookup is taken lazily so an environment hit does not read a file.
fn resolve_api_key_from(
    from_env: Option<String>,
    lookup: impl FnOnce() -> Result<Option<OpencodeAuth>, FetchError>,
) -> Result<String, FetchError> {
    if let Some(key) = from_env {
        return Ok(key);
    }
    key_from_store(lookup()?)
}

/// Turn a store lookup into a key or a reason there is none.
///
/// Split from [`resolve_api_key`] so each outcome can be tested: the caller
/// reads the real store at a fixed path, and the three cases differ in which
/// error class they publish rather than in anything observable from a live run
/// on a host that has only one of them.
fn key_from_store(entry: Option<OpencodeAuth>) -> Result<String, FetchError> {
    match entry {
        Some(OpencodeAuth::Api { key }) => Ok(key),
        // An OAuth entry would be this provider changing its credential shape
        // rather than a key to send: the bearer belongs to a different grant, so
        // sending it would draw a 401 and be published as a credential the
        // upstream refused. Reported as unusable instead, which names what is
        // actually on the host.
        Some(OpencodeAuth::Oauth { .. }) => Err(FetchError::CredentialUnusable(
            "the opencode synthetic entry holds an OAuth token, not an API key".to_string(),
        )),
        None => Err(FetchError::NoSession(format!(
            "none of {API_KEY_ENV:?} is set and no synthetic entry in the opencode auth store"
        ))),
    }
}

#[async_trait]
impl UsageProvider for SyntheticProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() {
            let vault = self.handle_loader.synthetic_handles()?;
            if !vault.is_empty() {
                // Vault-only custody once an apikey handle exists: a static API
                // key carries no inline account identity, so keeping the local
                // lane alongside a vault lane would force the emission gate to
                // collapse both into one unlabelled row with an arbitrary
                // winner. And the migration case is precisely that the key has
                // LEFT the file and been replaced by a pointer, so there is no
                // competing local value -- only garbage that produces a 401.
                return Ok(vault);
            }
        }
        Ok(vec![CredentialHandle::implicit()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.is_vault() {
            return self.fetch_vault(handle).await;
        }
        let result: Result<ProviderUsage, FetchError> = async {
            let api_key = resolve_api_key()?;
            self.fetch_with_key(&api_key).await
        }
        .await;
        FetchAttempt::from_provider_usage(result)
    }
}

#[cfg(test)]
mod tests {

    /// The environment wins, and the store is consulted when it is silent.
    ///
    /// Both halves matter. Without the first, an operator cannot point this at
    /// another account without editing a file another tool owns. Without the
    /// second, a host where opencode holds this credential reports the provider
    /// as never configured -- which is the state that made this provider dark
    /// on machines that had a working key all along.
    #[test]
    fn the_environment_wins_and_the_store_is_the_fallback() {
        let unread = || panic!("the store must not be read when the environment answers");
        let key = resolve_api_key_from(Some("from-env".to_string()), unread)
            .expect("an environment key is used as-is");
        assert_eq!(key, "from-env");

        // Not vacuous: with no environment value the store is reached, so
        // deleting the fallback fails here rather than passing quietly.
        let key = resolve_api_key_from(None, || {
            Ok(Some(OpencodeAuth::Api {
                key: "from-store".to_string(),
            }))
        })
        .expect("the store answers when the environment does not");
        assert_eq!(key, "from-store");

        // And a store that cannot be read is not a store with nothing in it.
        let error = resolve_api_key_from(None, || {
            Err(FetchError::CredentialUnusable("unreadable".to_string()))
        })
        .expect_err("a failed store read must not read as no credential");
        assert!(
            matches!(error, FetchError::CredentialUnusable(_)),
            "expected CredentialUnusable, got {error:?}"
        );
    }

    /// The store lookup publishes a different reason for each outcome.
    ///
    /// All three reach a consumer as "no usage", and they mean different things
    /// to whoever reads the output: a missing entry is a host where this
    /// provider was never configured, while an entry of the wrong shape is a
    /// host somebody must look at. The classes are treated differently as far
    /// out as the health buckets, where absence is deliberately left out of the
    /// count an operator watches.
    #[test]
    fn each_store_outcome_publishes_its_own_reason() {
        let key = key_from_store(Some(OpencodeAuth::Api {
            key: "sk-test".to_string(),
        }))
        .expect("an api entry yields its key");
        assert_eq!(key, "sk-test");

        // The provider is configured in opencode but with a credential this
        // endpoint cannot use. Not an absence: something is there.
        let error = key_from_store(Some(OpencodeAuth::Oauth {
            access: "token".to_string(),
            refresh: None,
            expires: None,
        }))
        .expect_err("an oauth entry is not an api key");
        assert!(
            matches!(error, FetchError::CredentialUnusable(_)),
            "expected CredentialUnusable, got {error:?}"
        );

        // No entry at all is the ordinary state on a host that does not use
        // this provider.
        let error = key_from_store(None).expect_err("no entry means no credential");
        assert!(
            matches!(error, FetchError::NoSession(_)),
            "expected NoSession, got {error:?}"
        );
    }

    use super::*;

    /// A percent at or below 1 is a percent, not a fraction.
    ///
    /// The boundary the old value-based rule got wrong: an account with under 1%
    /// of its weekly credits left must read as nearly exhausted, and a small
    /// used percent must stay small. The 0.9878 value is the one from the report.
    #[test]
    fn percents_at_or_below_one_are_not_read_as_fractions() {
        let window = |key: &str, value: f64| {
            let map: serde_json::Map<String, serde_json::Value> =
                serde_json::from_value(serde_json::json!({ key: value })).unwrap();
            parse_quota(&map)
                .expect("a percent must produce a window")
                .used_percent
        };
        let close = |a: f64, b: f64| (a - b).abs() < 1e-9;

        assert!(
            close(window("percentRemaining", 0.9878), 99.0122),
            "last 1% left is ~99% used"
        );
        assert!(close(window("percentRemaining", 1.0), 99.0));
        assert!(close(window("percentRemaining", 0.5), 99.5));
        assert!(
            close(window("percentUsed", 0.5), 0.5),
            "half a percent used stays half a percent"
        );
        assert!(
            close(window("usedPercent", 0.42), 0.42),
            "a labelled percent below 1 is a percent, not a fraction"
        );
        assert!(close(window("percentUsed", 1.0), 1.0));
        // Above the old boundary nothing changes.
        assert!(close(window("percentRemaining", 42.0), 58.0));
        assert!(close(window("percentUsed", 42.0), 42.0));
    }

    #[test]
    fn test_normalize_object_form() {
        let body = br#"{
            "rollingFiveHourLimit": {
                "used": 20,
                "limit": 100,
                "resetAt": "2026-06-22T15:00:00Z",
                "window": "5hr"
            },
            "weeklyTokenLimit": {
                "usedPercent": 45.0,
                "resetAt": "2026-06-22T16:00:00Z",
                "window": "7 days"
            },
            "search": {
                "hourly": {
                    "remaining": 80,
                    "limit": 100,
                    "resetAt": "2026-06-22T17:00:00Z",
                    "window": "60 mins"
                }
            }
        }"#;

        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 20.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-06-22T15:00:00Z"));
        assert_eq!(primary.window_kind.as_deref(), Some("five_hour"));
        assert_eq!(primary.window_minutes, Some(300));

        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 45.0);
        assert_eq!(secondary.resets_at.as_deref(), Some("2026-06-22T16:00:00Z"));
        assert_eq!(secondary.window_kind.as_deref(), Some("weekly"));
        assert_eq!(secondary.window_minutes, Some(10080));

        let tertiary = usage.tertiary.unwrap();
        assert_eq!(tertiary.used_percent, 20.0); // remaining 80 -> used 20
        assert_eq!(tertiary.resets_at.as_deref(), Some("2026-06-22T17:00:00Z"));
        assert_eq!(tertiary.window_kind.as_deref(), Some("hourly"));
        assert_eq!(tertiary.window_minutes, Some(60));
    }

    /// The current plan's response: `planWeeklyLimit` is the weekly credit pool,
    /// beside the legacy `subscription` counter and the hourly search window.
    /// The weekly window is published in the weekly slot, and its next
    /// regeneration step is not published as a reset: only part of the pool
    /// returns then.
    #[test]
    fn plan_weekly_limit_is_the_weekly_window_without_a_reset() {
        let body = br#"{
            "subscription": {"limit": 1350, "requests": 0, "renewsAt": "2026-11-01T21:00:00Z"},
            "search": {"hourly": {"limit": 250, "requests": 25, "renewsAt": "2026-11-01T17:00:00Z"}},
            "planWeeklyLimit": {
                "nextRegenAt": "2026-11-01T18:00:00Z",
                "percentRemaining": 62.5,
                "nextRegenPercent": 2.0
            }
        }"#;
        let usage = normalize_usage(body).unwrap();
        assert!(usage.primary.is_none());
        let weekly = usage
            .secondary
            .expect("planWeeklyLimit is the weekly window");
        assert_eq!(weekly.used_percent, 37.5);
        assert_eq!(weekly.window_kind.as_deref(), Some("weekly"));
        assert_eq!(
            weekly.resets_at, None,
            "a regeneration step must not read as the weekly reset"
        );
        assert_eq!(
            weekly.regeneration,
            Some(Regeneration {
                mechanic: "step".to_string(),
                rate: None,
                next_step: Some(RegenerationStep {
                    at: "2026-11-01T18:00:00Z".to_string(),
                    percent: Some(2.0),
                }),
            }),
            "the next step is published as a step, with its size"
        );
        let hourly = usage.tertiary.expect("the search window stays");
        assert_eq!(hourly.used_percent, 10.0);
        assert_eq!(hourly.resets_at.as_deref(), Some("2026-11-01T17:00:00Z"));
    }

    /// A step time with an implausible size keeps the time and leaves the size
    /// unstated; a block with no step time states no regeneration at all.
    #[test]
    fn a_step_size_outside_the_window_is_left_unstated() {
        let body = br#"{"planWeeklyLimit": {"percentRemaining": 50.0,
            "nextRegenAt": "2026-11-01T18:00:00Z", "nextRegenPercent": 150.0}}"#;
        let step = normalize_usage(body)
            .unwrap()
            .secondary
            .unwrap()
            .regeneration
            .unwrap();
        assert_eq!(step.next_step.unwrap().percent, None);

        let body = br#"{"planWeeklyLimit": {"percentRemaining": 50.0, "nextRegenPercent": 2.0}}"#;
        assert_eq!(
            normalize_usage(body)
                .unwrap()
                .secondary
                .unwrap()
                .regeneration,
            None
        );
    }

    /// A response carrying both weekly blocks is read from the current one.
    #[test]
    fn plan_weekly_limit_wins_over_weekly_token_limit() {
        let body = br#"{
            "weeklyTokenLimit": {"usedPercent": 90.0},
            "planWeeklyLimit": {"percentRemaining": 70.0}
        }"#;
        let weekly = normalize_usage(body).unwrap().secondary.unwrap();
        assert_eq!(weekly.used_percent, 30.0);
    }

    /// Based on CodexBar v0.84.0 `Tests/CodexBarTests/SyntheticProviderTests.swift`
    /// ("plan weekly quota ignores retired subscription and preserves search"),
    /// with the retired rolling allowance also present.
    #[test]
    fn readable_plan_weekly_suppresses_rolling_and_preserves_other_lanes() {
        let body = serde_json::json!({
            "subscription": {"limit": 500, "requests": 0, "renewsAt": "2026-10-31T15:15:05.743Z"},
            "rollingFiveHourLimit": {"percentRemaining": 75.0},
            "weeklyTokenLimit": {"percentRemaining": 98.0},
            "search": {
                "hourly": {"limit": 250, "requests": 0, "renewsAt": "2026-10-31T11:15:05.743Z"}
            },
            "planWeeklyLimit": {
                "nextRegenAt": "2026-10-31T12:14:13.000Z",
                "percentRemaining": 99.47981765714286,
                "nextRegenPercent": 2
            }
        });
        for wrapped in [false, true] {
            let payload = if wrapped {
                serde_json::json!({"data": body})
            } else {
                body.clone()
            };
            let usage = normalize_usage(&serde_json::to_vec(&payload).unwrap()).unwrap();
            assert!(
                usage.primary.is_none(),
                "retired rolling allowance: {wrapped}"
            );
            let weekly = usage.secondary.expect("the weekly slot stays");
            assert!((weekly.used_percent - 0.52018234285714).abs() < 0.000001);
            assert_eq!(weekly.window_kind.as_deref(), Some("weekly"));
            assert!(weekly.resets_at.is_none());
            assert_eq!(
                weekly.regeneration,
                Some(Regeneration {
                    mechanic: "step".to_string(),
                    rate: None,
                    next_step: Some(RegenerationStep {
                        at: "2026-10-31T12:14:13Z".to_string(),
                        percent: Some(2.0),
                    }),
                })
            );
            let hourly = usage.tertiary.expect("the search slot stays");
            assert_eq!(hourly.used_percent, 0.0);
            assert_eq!(hourly.window_kind.as_deref(), Some("hourly"));
            assert_eq!(hourly.resets_at.as_deref(), Some("2026-10-31T11:15:05Z"));
        }
    }

    #[test]
    fn unreadable_plan_weekly_keeps_rolling() {
        for marker in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!({"limit": 100}),
            serde_json::json!({"percentRemaining": "unknown"}),
            serde_json::json!({"percentRemaining": "NaN"}),
            serde_json::json!({"nextRegenAt": "2026-10-31T12:14:13Z"}),
        ] {
            for wrapped in [false, true] {
                let body = serde_json::json!({
                    "rollingFiveHourLimit": {"percentRemaining": 75.0},
                    "planWeeklyLimit": marker,
                    "search": {"hourly": {"limit": 250, "requests": 5}}
                });
                let payload = if wrapped {
                    serde_json::json!({"data": body})
                } else {
                    body
                };
                let usage = normalize_usage(&serde_json::to_vec(&payload).unwrap()).unwrap();
                let rolling = usage.primary.expect("a readable rolling allowance stays");
                assert_eq!(rolling.used_percent, 25.0);
                assert_eq!(rolling.window_kind.as_deref(), Some("five_hour"));
                assert!(usage.secondary.is_none());
                assert_eq!(usage.tertiary.unwrap().used_percent, 2.0);
            }
        }
    }

    /// CodexBar v0.84.0 `Tests/CodexBarTests/SyntheticProviderTests.swift`,
    /// "legacy rolling and weekly quotas retain fractional percentages".
    /// Insula deliberately reads all named percent fields as percentage points.
    #[test]
    fn legacy_weekly_and_search_do_not_suppress_rolling() {
        let body = serde_json::json!({
            "rollingFiveHourLimit": {"percentRemaining": 0.75, "tickPercent": 0.02},
            "weeklyTokenLimit": {"percentRemaining": 0.98},
            "search": {"hourly": {"limit": 250, "requests": 5}}
        });
        for wrapped in [false, true] {
            let payload = if wrapped {
                serde_json::json!({"data": body})
            } else {
                body.clone()
            };
            let usage = normalize_usage(&serde_json::to_vec(&payload).unwrap()).unwrap();
            assert_eq!(usage.primary.unwrap().used_percent, 99.25);
            assert_eq!(usage.secondary.unwrap().used_percent, 99.02);
            assert_eq!(usage.tertiary.unwrap().used_percent, 2.0);
        }
    }

    #[test]
    fn test_normalize_array_form() {
        let body = br#"[
            {
                "used": 10,
                "limit": 100,
                "resetAt": "2026-06-22T15:00:00Z",
                "window": "5hr"
            },
            {
                "usedPercent": 30.0,
                "resetAt": "2026-06-22T16:00:00Z",
                "window": "7 days"
            }
        ]"#;

        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 10.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-06-22T15:00:00Z"));
        assert_eq!(primary.window_kind.as_deref(), Some("five_hour"));
        assert_eq!(primary.window_minutes, Some(300));

        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 30.0);
        assert_eq!(secondary.resets_at.as_deref(), Some("2026-06-22T16:00:00Z"));
        assert_eq!(secondary.window_kind.as_deref(), Some("weekly"));
        assert_eq!(secondary.window_minutes, Some(10080));

        assert!(usage.tertiary.is_none());
    }

    #[test]
    fn exhausted_window_without_reset_is_kept() {
        let body = br#"{
            "rollingFiveHourLimit": {
                "used": 100,
                "limit": 100,
                "window": "5hr"
            }
        }"#;
        let primary = normalize_usage(body)
            .unwrap()
            .primary
            .expect("usage data should emit a window");
        assert_eq!(primary.used_percent, 100.0);
        assert_eq!(primary.resets_at, None);
    }

    #[test]
    fn test_duration_string_parse() {
        assert_eq!(window_minutes_from_text("5hr"), Some(300));
        assert_eq!(window_minutes_from_text("30min"), Some(30));
        assert_eq!(window_minutes_from_text("2 days"), Some(2880));
        assert_eq!(window_minutes_from_text("1.5 hours"), Some(90));
        assert_eq!(window_minutes_from_text("10m"), Some(10));
        assert_eq!(window_minutes_from_text("invalid"), None);
    }

    /// A computed used/limit ratio is not rescaled.
    ///
    /// A used/limit ratio computed here is already a percentage: one request
    /// against a limit of a hundred is 1.0, and rescaling it would turn a
    /// barely-touched account into an exhausted one.
    ///
    /// A labelled percent below 1 is ALSO a percent. This test used to assert
    /// the opposite -- that `usedPercent: 0.42` is a fraction and means 42% --
    /// on the theory that some upstream sends fractions. No payload ever showed
    /// one, and a reporter's live samples (insula#21) showed this provider uses
    /// 0-100: the fraction rule published an account with its last 1% of credits
    /// as about 1% used. That half is pinned by
    /// `percents_at_or_below_one_are_not_read_as_fractions`.
    #[test]
    fn a_computed_ratio_is_not_rescaled() {
        // The five-hour key fills `usage.primary`; a weekly key would fill
        // `usage.secondary` instead, so the assertions below would read an empty
        // slot and fail for a reason unrelated to the rescaling under test.
        let counts = br#"{
            "rollingFiveHourLimit": {
                "used": 1,
                "limit": 100,
                "window": "5hr"
            }
        }"#;
        let percent = normalize_usage(counts)
            .unwrap()
            .primary
            .expect("counts must produce a window")
            .used_percent;
        assert_eq!(
            percent, 1.0,
            "one request in a hundred is 1%, not an exhausted account"
        );
    }

    /// A garbage percent alias must not cost the account its window.
    ///
    /// These upstreams publish the same figure under several names, so the
    /// percent is read by scanning a key list. Returning an unusable value
    /// rather than skipping it ends the scan at the garbage alias, and that
    /// value becomes the account's percent -- which is dropped before
    /// publication, so the account reports no window at all while the upstream
    /// did state a real figure under a later name.
    #[test]
    fn a_garbage_percent_alias_does_not_hide_a_real_one() {
        // Both aliases sit in the same object the window is read from, which is
        // where the scan runs.
        let body = br#"{
            "rollingFiveHourLimit": { "usedPercent": "NaN", "percent_used": 73.5 }
        }"#;

        let usage = normalize_usage(body).expect("the payload still parses");
        let primary = usage.primary.expect("the account must still get a window");

        assert_eq!(primary.used_percent, 73.5);
    }

    /// A window length that is not a duration is dropped rather than published.
    ///
    /// Four paths reach this: minutes, hours, days and seconds, plus a textual
    /// form. The numeric ones convert through a cast that saturates rather than
    /// failing, and the textual one can carry an exponent -- so "1e400d" parses
    /// as infinity, which saturates to an ordinary-looking length.
    ///
    /// Consumers read this field as a cadence, and the checker that would catch
    /// a bad one uses it as the ceiling for its own reset test, so a nonsense
    /// length silently disables that check for this window.
    #[test]
    fn a_window_length_that_is_not_a_duration_is_dropped() {
        // No numeric case carries an exponent: the JSON parser rejects a number
        // it cannot represent, so infinity reaches this code only as text.
        for field in [
            r#""windowMinutes": -5"#,
            r#""windowMinutes": 0"#,
            r#""windowHours": -3.0"#,
            r#""windowDays": 99999999.0"#,
            r#""windowSeconds": -60.0"#,
            r#""window": "1e400d""#,
        ] {
            // The five-hour key fills `usage.primary`; a bare percent outside a
            // recognised container fills no slot at all.
            let body =
                format!(r#"{{ "rollingFiveHourLimit": {{ "used": 42, "limit": 100, {field} }} }}"#)
                    .into_bytes();

            let usage = normalize_usage(&body).expect("the payload still parses");
            let primary = usage
                .primary
                .expect("the percent is load-bearing and must still be published");

            assert_eq!(
                primary.window_minutes, None,
                "{field} was published as a length"
            );
            // Not vacuous: the window itself survives, so this cannot pass by
            // dropping everything.
            assert_eq!(primary.used_percent, 42.0);
        }
    }

    /// Real cadences are still published on every path, so the guard cannot pass
    /// by refusing everything.
    #[test]
    fn ordinary_window_lengths_are_published() {
        for (field, expected) in [
            (r#""windowMinutes": 300"#, 300),
            (r#""windowHours": 5.0"#, 300),
            (r#""windowDays": 7.0"#, 10080),
            (r#""windowSeconds": 18000.0"#, 300),
            (r#""window": "7d""#, 10080),
        ] {
            let body =
                format!(r#"{{ "rollingFiveHourLimit": {{ "used": 42, "limit": 100, {field} }} }}"#)
                    .into_bytes();

            let usage = normalize_usage(&body).expect("the payload still parses");
            assert_eq!(
                usage.primary.expect("a window is published").window_minutes,
                Some(expected),
                "{field} was not published"
            );
        }
    }

    use std::sync::Mutex;

    use crate::credential_source::{VaultCredential, VaultGetError};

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
            account_id: None,
            email: None,
            org_name: None,
            project_id: None,
        }
    }

    #[test]
    fn vault_handles_replace_the_implicit_local_lane() {
        let loader = Arc::new(crate::vault_handles::VaultHandleLoader::default());
        loader.install_rows_for_test(&[("apikey:synthetic", "apikey")]);
        let (source, _) = source(Err(VaultGetError::Permanent));
        let provider = SyntheticProvider::new_with_handle_loader(Some(source), loader);
        let handles = provider.handles().unwrap();
        assert_eq!(handles.len(), 1);
        assert!(handles[0].is_vault());
        assert_eq!(handles[0].stable_id(), "apikey:synthetic");
    }

    #[test]
    fn implicit_local_lane_survives_when_no_vault_handles_are_mapped() {
        let (source, _) = source(Err(VaultGetError::Permanent));
        let provider = SyntheticProvider::new_with_handle_loader(
            Some(source),
            Arc::new(crate::vault_handles::VaultHandleLoader::default()),
        );
        assert_eq!(
            provider.handles().unwrap(),
            vec![CredentialHandle::implicit()]
        );
    }

    /// The vault lane serves the key and reports a 401 to the store.
    #[tokio::test]
    async fn vault_lane_serves_the_key_and_reports_a_401() {
        let body = br#"{"rollingFiveHourLimit":{"used":20,"limit":100,"resetAt":"2026-06-22T15:00:00Z","window":"5hr"}}"#
            .to_vec();
        let (base, request) = crate::loopback::serve_once(200, body).await;
        let (source, reports) = source(Ok(credential(b"synthetic-vault-key", 9)));
        let mut provider = SyntheticProvider::new_with_handle_loader(
            Some(source),
            Arc::new(crate::vault_handles::VaultHandleLoader::default()),
        );
        provider.base_url = Some(format!("{base}/v2/quotas"));
        let attempt = provider
            .fetch_handle(&CredentialHandle::scoped("apikey:synthetic", "apikey"))
            .await;
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert_eq!(attempt.usage.unwrap().primary.unwrap().used_percent, 20.0);
        assert!(request
            .await
            .unwrap()
            .to_ascii_lowercase()
            .contains("authorization: bearer synthetic-vault-key"));
        assert!(reports.lock().unwrap().is_empty());
    }

    /// A 401 on the vault lane is reported to the credential store.
    #[tokio::test]
    async fn vault_401_reports_the_served_version() {
        let (base, _) = crate::loopback::serve_once(401, Vec::new()).await;
        let (source, reports) = source(Ok(credential(b"synthetic-vault-key", 44)));
        let mut provider = SyntheticProvider::new_with_handle_loader(
            Some(source),
            Arc::new(crate::vault_handles::VaultHandleLoader::default()),
        );
        provider.base_url = Some(format!("{base}/v2/quotas"));
        let attempt = provider
            .fetch_handle(&CredentialHandle::scoped("apikey:synthetic", "apikey"))
            .await;
        assert!(matches!(
            attempt.usage,
            Err(FetchError::ProviderStatus(401, _))
        ));
        for _ in 0..20 {
            if !reports.lock().unwrap().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(*reports.lock().unwrap(), vec![(401, 44)]);
    }
}
