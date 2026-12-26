//! Alibaba Coding Plan usage fetcher — API key path only.
//!
//! POST `https://<gateway>/data/api.json` with query params for
//! `queryCodingPlanInstanceInfoV2`, reproducing CodexBar's API-mode client
//! fingerprint: `Authorization: Bearer`, `x-api-key`, and `X-DashScope-API-Key`
//! (all three carry the same key). Windows: 5-hour → primary (300 min), weekly →
//! secondary (10080 min), monthly → tertiary (43200 min); utilization is
//! `used/total*100` and resets come from the provider's next-refresh fields.
//!
//! VERIFICATION: fixture-verified (CodexBar-sourced), NOT live-verified — no
//! `ALIBABA_CODING_PLAN_API_KEY` available. Endpoint, headers, POST body, and
//! response shape (including stringified-JSON expansion) are ported from CodexBar
//! (`Providers/Alibaba/AlibabaCodingPlanUsageFetcher.swift:92-123, 172-178,
//! 245-294, 442-560, 698-715, 857-877, 948-971` and
//! `AlibabaCodingPlanSettingsReader.swift:4-11`, `AlibabaCodingPlanAPIRegion.swift:18-76,
//! 116-131`). Rides the live-proven `http.rs`.

use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use serde_json::{json, Value};

use crate::provider::{CredentialHandle, FetchAttempt};
use crate::{
    env,
    http::{Header, JsonRequest},
    model::{ProviderUsage, RateWindow, Usage},
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "alibaba";
const API_KEY_ENV: &[&str] = &[
    "ALIBABA_CODING_PLAN_API_KEY",
    "ALIBABA_QWEN_API_KEY",
    "DASHSCOPE_API_KEY",
];
const QUOTA_URL_ENV: &[&str] = &["ALIBABA_CODING_PLAN_QUOTA_URL"];
const HOST_ENV: &[&str] = &["ALIBABA_CODING_PLAN_HOST"];

const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

const INTL_GATEWAY: &str = "https://modelstudio.console.alibabacloud.com";
const CN_GATEWAY: &str = "https://bailian.console.aliyun.com";
const INTL_DASHBOARD: &str =
    "https://modelstudio.console.alibabacloud.com/ap-southeast-1/?tab=coding-plan#/efm/coding_plan";
const CN_DASHBOARD: &str =
    "https://bailian.console.aliyun.com/cn-beijing/?tab=model#/efm/coding_plan";

struct RegionConfig {
    gateway: &'static str,
    dashboard: &'static str,
    commodity_code: &'static str,
    current_region_id: &'static str,
}

const INTL_REGION: RegionConfig = RegionConfig {
    gateway: INTL_GATEWAY,
    dashboard: INTL_DASHBOARD,
    commodity_code: "sfm_codingplan_public_intl",
    current_region_id: "ap-southeast-1",
};

const CN_REGION: RegionConfig = RegionConfig {
    gateway: CN_GATEWAY,
    dashboard: CN_DASHBOARD,
    commodity_code: "sfm_codingplan_public_cn",
    current_region_id: "cn-beijing",
};

/// Recursively expand string values that contain embedded JSON objects/arrays.
fn expanded_json(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let expanded: serde_json::Map<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, expanded_json(v)))
                .collect();
            Value::Object(expanded)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(expanded_json).collect()),
        Value::String(s) => {
            if let Ok(nested) = serde_json::from_str::<Value>(&s) {
                if nested.is_object() || nested.is_array() {
                    return expanded_json(nested);
                }
            }
            Value::String(s)
        }
        other => other,
    }
}

/// Whether a failed console gateway reply asks for a signed-in web session.
///
/// Alibaba and Qwen Cloud share this gateway. To a web session the reply means that the
/// session has ended, to an API key that keys are not accepted for this question. The
/// gateway answers HTTP 200 either way: the refusal is a code or message at some level
/// of the JSON, which can itself be a string of JSON, or it is the sign-in page.
/// Keys, markers and page words are the ones CodexBar v0.88.3 checks in
/// `Sources/CodexBarCore/Providers/Shared/AliyunOneConsole/OneConsoleSession.swift`.
pub(crate) fn asks_for_sign_in(body: &[u8]) -> bool {
    const KEYS: [&str; 11] = [
        "errorCode",
        "Code",
        "code",
        "status",
        "statusCode",
        "errorMsg",
        "Message",
        "message",
        "msg",
        "statusMessage",
        "status_msg",
    ];
    const MARKERS: [&str; 7] = [
        "login",
        "log in",
        "tokenerror",
        "sessionexpired",
        "request has expired",
        "refresh page",
        "请求已经过期",
    ];
    fn in_json(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(fields) => fields.iter().any(|(key, value)| {
                let named = KEYS.contains(&key.as_str())
                    && value.as_str().is_some_and(|text| {
                        let text = text.to_lowercase();
                        MARKERS.iter().any(|marker| text.contains(marker))
                    });
                named || in_json(value)
            }),
            serde_json::Value::Array(items) => items.iter().any(in_json),
            _ => false,
        }
    }
    match serde_json::from_slice(body) {
        Ok(reply) => in_json(&expanded_json(reply)),
        Err(_) => {
            let page = String::from_utf8_lossy(body).to_lowercase();
            (page.contains("<html") || page.contains("<!doctype html"))
                && ["sign in", "signin", "login", "log in"]
                    .iter()
                    .any(|word| page.contains(word))
        }
    }
}

fn parse_int(raw: &Value) -> Option<i64> {
    match raw {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn parse_date_iso(raw: &Value) -> Option<String> {
    if let Some(int_value) = parse_int(raw) {
        let secs = if int_value > 1_000_000_000_000 {
            int_value / 1000
        } else if int_value > 1_000_000_000 {
            int_value
        } else {
            return None;
        };
        return env::epoch_to_iso8601(secs);
    }
    let s = raw.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(
            dt.with_timezone(&Utc)
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
        );
    }
    for fmt in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(s, fmt) {
            return Utc
                .from_local_datetime(&naive)
                .single()
                .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string());
        }
    }
    None
}

fn any_int(keys: &[&str], dict: &serde_json::Map<String, Value>) -> Option<i64> {
    keys.iter()
        .find_map(|key| dict.get(*key).and_then(parse_int))
}

fn any_date(keys: &[&str], dict: &serde_json::Map<String, Value>) -> Option<String> {
    keys.iter()
        .find_map(|key| dict.get(*key).and_then(parse_date_iso))
}

fn find_first_dictionary<'a>(
    keys: &[&str],
    value: &'a Value,
) -> Option<&'a serde_json::Map<String, Value>> {
    if let Some(map) = value.as_object() {
        for key in keys {
            if let Some(Value::Object(nested)) = map.get(*key) {
                return Some(nested);
            }
        }
        for nested in map.values() {
            if let Some(found) = find_first_dictionary(keys, nested) {
                return Some(found);
            }
        }
    } else if let Some(array) = value.as_array() {
        for item in array {
            if let Some(found) = find_first_dictionary(keys, item) {
                return Some(found);
            }
        }
    }
    None
}

fn find_quota_info(value: &Value) -> Option<&serde_json::Map<String, Value>> {
    if let Some(direct) =
        find_first_dictionary(&["codingPlanQuotaInfo", "coding_plan_quota_info"], value)
    {
        return Some(direct);
    }
    find_dictionary_matching_quota_keys(value)
}

fn find_dictionary_matching_quota_keys(value: &Value) -> Option<&serde_json::Map<String, Value>> {
    const QUOTA_KEYS: &[&str] = &[
        "per5HourUsedQuota",
        "per5HourTotalQuota",
        "perWeekUsedQuota",
        "perWeekTotalQuota",
        "perBillMonthUsedQuota",
        "perBillMonthTotalQuota",
    ];
    if let Some(map) = value.as_object() {
        if QUOTA_KEYS.iter().any(|k| map.contains_key(*k)) {
            return Some(map);
        }
        for nested in map.values() {
            if let Some(found) = find_dictionary_matching_quota_keys(nested) {
                return Some(found);
            }
        }
    } else if let Some(array) = value.as_array() {
        for item in array {
            if let Some(found) = find_dictionary_matching_quota_keys(item) {
                return Some(found);
            }
        }
    }
    None
}

/// The first value under any of `keys` that `read` accepts, searching each level before
/// the levels below it.
fn find_first<'a, T>(
    keys: &[&str],
    value: &'a Value,
    read: &impl Fn(&'a Value) -> Option<T>,
) -> Option<T> {
    match value {
        Value::Object(map) => keys
            .iter()
            .find_map(|key| map.get(*key).and_then(read))
            .or_else(|| {
                map.values()
                    .find_map(|nested| find_first(keys, nested, read))
            }),
        Value::Array(items) => items.iter().find_map(|item| find_first(keys, item, read)),
        _ => None,
    }
}

/// How strongly a plan instance is stated to be running: 3 when it says so, 1 when only
/// its end lies in the future, 0 when it says nothing, -1 when it says it has ended or its
/// end has passed.
fn activity(instance: &Value, now: DateTime<Utc>) -> i8 {
    let Some(fields) = instance.as_object() else {
        return 0;
    };
    let text = |key: &str| fields.get(key).and_then(Value::as_str).map(str::trim);
    if let Some(status) = text("status").or_else(|| text("instanceStatus")) {
        match status.to_ascii_uppercase().as_str() {
            "VALID" | "ACTIVE" => return 3,
            "EXPIRED" | "INVALID" | "INACTIVE" | "DISABLED" | "TERMINATED" | "STOPPED" => {
                return -1
            }
            _ => {}
        }
    }
    let flag = |value: &Value| match value {
        Value::Bool(flag) => Some(*flag),
        Value::Number(number) => number.as_f64().map(|number| number != 0.0),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "active" | "valid" => Some(true),
            "false" | "0" | "no" | "inactive" | "invalid" | "expired" => Some(false),
            _ => None,
        },
        _ => None,
    };
    if let Some(active) = ["isActive", "active"]
        .iter()
        .find_map(|key| fields.get(*key).and_then(flag))
    {
        return if active { 3 } else { -1 };
    }
    let end = any_date(
        &["endTime", "periodEndTime", "expireTime", "expirationTime"],
        fields,
    )
    .and_then(|end| DateTime::parse_from_rfc3339(&end).ok())
    // A date at or before the Unix epoch stands for no end at all.
    .filter(|end| end.timestamp() > 0);
    match end {
        Some(end) if end > now => 1,
        Some(_) => -1,
        None => 0,
    }
}

/// The quota counters to publish, and whether they are those of a running plan.
struct SelectedQuota<'a> {
    quota: Option<&'a serde_json::Map<String, Value>>,
    active: bool,
}

/// Choose the counters of the plan that is running.
///
/// The gateway lists every plan the account has had, an ended one possibly first, and
/// each instance can carry its own counters. The most clearly running instance wins and
/// the first one wins a tie. Beside other instances, a running plan without counters
/// stays without them: another plan's figures would describe a limit it doesn't have.
/// An ended plan is never read, so with only ended ones there are no counters here and
/// the other region is asked.
/// Rules and fixtures: CodexBar v0.88.3
/// `Sources/CodexBarCore/Providers/Alibaba/AlibabaCodingPlanUsageFetcher.swift`.
fn select_quota(payload: &Value, now: DateTime<Utc>) -> SelectedQuota<'_> {
    let instances: Vec<&Value> = find_first(
        &["codingPlanInstanceInfos", "coding_plan_instance_infos"],
        payload,
        &Value::as_array,
    )
    .into_iter()
    .flatten()
    .filter(|instance| instance.is_object())
    .collect();
    let mut selected = None;
    let mut best = -1;
    for instance in &instances {
        let score = activity(instance, now);
        if score > best {
            selected = Some(*instance);
            best = score;
        }
    }
    let active = best > 0;
    let own = selected.and_then(find_quota_info);
    let any_ended = instances.iter().any(|instance| activity(instance, now) < 0);
    // Searching the whole reply could find an ended plan's counters again.
    let quota = if any_ended || (active && instances.len() > 1) {
        own
    } else {
        own.or_else(|| find_quota_info(payload))
    };
    SelectedQuota { quota, active }
}

/// The refusal inside an HTTP 200 reply that carries no usable counters.
///
/// The gateway wraps a failure in a successful HTTP reply and states the real status in
/// the body. Classified like the same HTTP status, as CodexBar does; the message is read
/// for the key refusals that come with another status, and never quoted.
fn stated_refusal(payload: &Value) -> Option<FetchError> {
    let status = find_first(&["statusCode", "status_code", "code"], payload, &parse_int)
        .filter(|status| !matches!(status, 0 | 200))?;
    let message = find_first(
        &["statusMessage", "status_msg", "message", "msg", "errorMsg"],
        payload,
        &Value::as_str,
    )
    .unwrap_or_default()
    .to_lowercase();
    let detail = format!("alibaba gateway answered with status {status} inside HTTP 200");
    Some(
        if matches!(status, 401 | 403)
            || message.contains("api key")
            || message.contains("unauthorized")
        {
            FetchError::Unauthorized(detail)
        } else {
            FetchError::Upstream(detail)
        },
    )
}

fn window_from_used_total_reset(
    used_keys: &[&str],
    total_keys: &[&str],
    reset_keys: &[&str],
    window_minutes: i64,
    kind: &str,
    quota: &serde_json::Map<String, Value>,
) -> Option<RateWindow> {
    let used = any_int(used_keys, quota)?;
    let total = any_int(total_keys, quota)?;
    if total <= 0 {
        return None;
    }
    let resets_at = any_date(reset_keys, quota);
    Some(RateWindow {
        window_kind: Some(kind.to_string()),
        used_percent: (used as f64 / total as f64 * 100.0).clamp(0.0, 100.0),
        raw_used_percent: None,
        resets_at,
        window_minutes: Some(window_minutes),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    })
}

/// Normalize the Coding Plan API body to [`Usage`]. Pure — unit-testable.
pub fn normalize_usage(body: &[u8]) -> Result<Usage, FetchError> {
    normalize_usage_at(body, Utc::now())
}

fn normalize_usage_at(body: &[u8], now: DateTime<Utc>) -> Result<Usage, FetchError> {
    if body.is_empty() {
        // An empty 200 body is "the endpoint returned nothing" — a transient
        // transport/edge condition, not a malformed payload. Classify it as
        // Upstream (transient) so the refresher serves the last-healthy window
        // stale through the flap instead of replacing it with a degraded entry
        // (which a router reads as "quota signal: none"). This mirrors grok.rs's
        // empty-frame path, and the boundary is exact: only a genuinely EMPTY
        // body is transient. A parse failure on a NON-EMPTY body stays a Decode
        // failure below, because real bytes that will not parse are ambiguous —
        // they may be a permanent contract break, where degrading is correct.
        return Err(FetchError::Upstream(
            "alibaba empty response body (transient)".to_string(),
        ));
    }
    let root: Value = serde_json::from_slice(body).map_err(|e| {
        if asks_for_sign_in(body) {
            FetchError::NoQuotaReported(CONSOLE_ONLY.to_string())
        } else {
            FetchError::Decode(format!("alibaba response not decodable: {e}"))
        }
    })?;
    let expanded = expanded_json(root);
    if expanded.as_object().is_none() {
        return Err(FetchError::Decode(
            "alibaba unexpected payload (not an object)".to_string(),
        ));
    }

    let selected = select_quota(&expanded, now);
    let Some(quota) = selected.quota else {
        // Before the stated status: this answer can come with a 500.
        if asks_for_sign_in(body) {
            return Err(FetchError::NoQuotaReported(CONSOLE_ONLY.to_string()));
        }
        if let Some(refusal) = stated_refusal(&expanded) {
            return Err(refusal);
        }
        return Err(if selected.active {
            FetchError::NoQuotaReported(
                "alibaba: the running plan is listed without any quota".to_string(),
            )
        } else {
            FetchError::Decode(MISSING_QUOTA.to_string())
        });
    };

    let primary = window_from_used_total_reset(
        &["per5HourUsedQuota", "perFiveHourUsedQuota"],
        &["per5HourTotalQuota", "perFiveHourTotalQuota"],
        &[
            "per5HourQuotaNextRefreshTime",
            "perFiveHourQuotaNextRefreshTime",
        ],
        300,
        cortexkit_provider_usage::window_kind::FIVE_HOUR,
        quota,
    );
    let secondary = window_from_used_total_reset(
        &["perWeekUsedQuota"],
        &["perWeekTotalQuota"],
        &["perWeekQuotaNextRefreshTime"],
        10_080,
        cortexkit_provider_usage::window_kind::WEEKLY,
        quota,
    );
    let tertiary = window_from_used_total_reset(
        &["perBillMonthUsedQuota", "perMonthUsedQuota"],
        &["perBillMonthTotalQuota", "perMonthTotalQuota"],
        &[
            "perBillMonthQuotaNextRefreshTime",
            "perMonthQuotaNextRefreshTime",
        ],
        43_200,
        cortexkit_provider_usage::window_kind::MONTHLY,
        quota,
    );

    if primary.is_none() && secondary.is_none() && tertiary.is_none() {
        return Err(FetchError::Decode(NO_WINDOWS.to_string()));
    }

    Ok(Usage {
        unmetered_pools: None,
        primary,
        secondary,
        tertiary,
        extra_rate_windows: None,
    })
}

fn quota_url_from_host(host: &str, region: &RegionConfig) -> Option<String> {
    let base = if host.starts_with("http://") || host.starts_with("https://") {
        host.to_string()
    } else {
        format!("https://{host}")
    };
    let mut url = url::Url::parse(&base).ok()?;
    url.set_path("/data/api.json");
    url.query_pairs_mut()
        .clear()
        .append_pair(
            "action",
            "zeldaEasy.broadscope-bailian.codingPlan.queryCodingPlanInstanceInfoV2",
        )
        .append_pair("product", "broadscope-bailian")
        .append_pair("api", "queryCodingPlanInstanceInfoV2")
        .append_pair("currentRegionId", region.current_region_id);
    Some(url.to_string())
}

fn resolve_quota_url(region: &RegionConfig) -> String {
    if let Some(raw) = env::first_env(QUOTA_URL_ENV) {
        if let Ok(url) = url::Url::parse(&raw) {
            if !url.scheme().is_empty() {
                return url.to_string();
            }
        }
        if let Ok(url) = url::Url::parse(&format!("https://{raw}")) {
            return url.to_string();
        }
    }
    if let Some(host) = env::first_env(HOST_ENV).and_then(|h| quota_url_from_host(&h, region)) {
        return host;
    }
    quota_url_from_host(region.gateway, region).expect("static gateway URL")
}

/// The query body naming the commodity whose plan we are asking about.
///
/// REFUSES RATHER THAN SUBSTITUTING, and the difference is what the upstream is
/// asked. The previous fallback shipped a body with `"commodityCode": ""` on a
/// serialisation failure -- a well-formed request making a SPECIFIC claim, that
/// we are asking about the empty commodity. Alibaba answers something to that,
/// and whatever it answers gets normalised and published as this account's quota.
///
/// Unreachable today: the only field is a `&str`, and `to_vec` over a `Value`
/// with string keys and no non-finite floats does not fail. That is exactly why
/// it was worth changing rather than leaving -- the fallback is invisible while
/// it cannot fire, and the person who adds a numeric or optional field here
/// inherits a fabricated request instead of a compile error or an honest failure.
///
/// A substituted value is harmless where it dies locally and a defect where it
/// LEAVES THE PROCESS. This one leaves outbound, and no true value is obtainable
/// when serialisation fails, so absence is the honest answer and refusal is the
/// honest action.
fn request_body(region: &RegionConfig) -> Result<Vec<u8>, FetchError> {
    serde_json::to_vec(&json!({
        "queryCodingPlanInstanceInfoRequest": {
            "commodityCode": region.commodity_code,
        }
    }))
    .map_err(|error| {
        FetchError::Internal(format!(
            "alibaba: could not build the quota request body: {error}"
        ))
    })
}

/// What a readable reply without a plan says. The account can belong to the other region.
const MISSING_QUOTA: &str = "alibaba missing coding plan quota data";
const NO_WINDOWS: &str = "alibaba no quota windows found in payload";

/// The gateway wants a signed-in web session where insula sent an API key. The key can
/// still be good for model calls, and signing in again would not change this answer.
const CONSOLE_ONLY: &str = "Alibaba shows this account's Coding Plan quota only in its console, \
     not to an API key";

fn should_retry_alternate_region(err: &FetchError) -> bool {
    match err {
        FetchError::Unauthorized(_) | FetchError::ProviderStatus(403 | 404, _) => true,
        FetchError::ProviderStatus(..) => false,
        FetchError::Upstream(msg) | FetchError::Unreachable(msg) => {
            msg.contains("HTTP 404") || msg.contains("HTTP 403")
        }
        FetchError::Known(known) => match known.cause.legacy() {
            crate::causes::Legacy::Unauthorized => true,
            crate::causes::Legacy::Upstream => known.detail.contains("HTTP 404") || known.detail.contains("HTTP 403"),
            crate::causes::Legacy::Unusable | crate::causes::Legacy::LocalUnavailable => false,
        },
        FetchError::Decode(msg) => msg == MISSING_QUOTA || msg == NO_WINDOWS,
        // CodexBar asks no second region here, because its user chooses the region and
        // is told to try the other one. insula has no such choice, so it asks itself.
        FetchError::NoQuotaReported(msg) => msg == CONSOLE_ONLY,
        // A local credential problem is not something another region can fix,
        // and neither is a local program that is not running.
        FetchError::NoSession(_)
        | FetchError::CredentialUnusable(_)
        | FetchError::LocalSourceUnavailable(_)
        // Not worth another region: a defect in this module reproduces there,
        // because every region runs the same code against the same input.
        | FetchError::UpstreamAction(_)
        | FetchError::Internal(_) => false,
    }
}

async fn fetch_once(
    http: &reqwest::Client,
    api_key: &str,
    region: &RegionConfig,
) -> Result<Vec<u8>, FetchError> {
    let url = resolve_quota_url(region);
    let body = request_body(region)?;
    JsonRequest::post_json(url, body)
        .bearer(api_key)
        .header(Header::new("x-api-key", api_key))
        .header(Header::new("X-DashScope-API-Key", api_key))
        .header(Header::new("User-Agent", BROWSER_USER_AGENT))
        .header(Header::new("Origin", region.gateway))
        .header(Header::new("Referer", region.dashboard))
        .send(http)
        .await
}

async fn fetch_region(
    http: &reqwest::Client,
    api_key: &str,
    region: &RegionConfig,
) -> Result<Usage, FetchError> {
    normalize_usage(&fetch_once(http, api_key, region).await?)
}

/// Read the plan from the first region, and from the second when the first refuses the
/// key or knows no plan for it.
async fn fetch_usage(
    http: &reqwest::Client,
    api_key: &str,
    regions: [&RegionConfig; 2],
) -> Result<Usage, FetchError> {
    let first = match fetch_region(http, api_key, regions[0]).await {
        Err(error) if should_retry_alternate_region(&error) => error,
        other => return other,
    };
    let second = match fetch_region(http, api_key, regions[1]).await {
        Err(error) => error,
        reading => return reading,
    };
    Err(match (&first, &second) {
        // The first region accepted the key and only had no plan to show, or shows it
        // only in the console. The other region refusing a key that isn't its own
        // doesn't make it a dead key.
        (FetchError::Decode(_) | FetchError::NoQuotaReported(_), FetchError::Unauthorized(_)) => {
            first
        }
        // Knowing no plan there doesn't take back what the first region said about it.
        (FetchError::NoQuotaReported(_), FetchError::Decode(_)) => first,
        _ => second,
    })
}

/// The Alibaba Coding Plan usage provider (API key path).
pub struct AlibabaProvider {
    http: reqwest::Client,
}

impl AlibabaProvider {
    pub fn new() -> Self {
        Self {
            http: crate::http::provider_client(),
        }
    }
}

impl Default for AlibabaProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl UsageProvider for AlibabaProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let result: Result<ProviderUsage, FetchError> = async {
            let api_key = env::first_env(API_KEY_ENV)
                .ok_or_else(|| FetchError::NoSession(format!("none of {API_KEY_ENV:?} is set")))?;

            let usage = fetch_usage(&self.http, &api_key, [&INTL_REGION, &CN_REGION]).await?;
            Ok(ProviderUsage::healthy(PROVIDER_NAME, None, "api", usage))
        }
        .await;
        FetchAttempt::from_provider_usage(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_quota() -> serde_json::Map<String, Value> {
        serde_json::Map::from_iter([
            ("per5HourUsedQuota".to_string(), Value::Number(25.into())),
            ("per5HourTotalQuota".to_string(), Value::Number(100.into())),
            (
                "per5HourQuotaNextRefreshTime".to_string(),
                Value::Number(1_782_135_879.into()),
            ),
            ("perWeekUsedQuota".to_string(), Value::Number(10.into())),
            ("perWeekTotalQuota".to_string(), Value::Number(50.into())),
            (
                "perWeekQuotaNextRefreshTime".to_string(),
                Value::String("2026-07-01T00:00:00Z".into()),
            ),
            (
                "perBillMonthUsedQuota".to_string(),
                Value::Number(200.into()),
            ),
            (
                "perBillMonthTotalQuota".to_string(),
                Value::Number(1000.into()),
            ),
            (
                "perBillMonthQuotaNextRefreshTime".to_string(),
                Value::String("2026-08-01 00:00:00".into()),
            ),
        ])
    }

    #[test]
    fn normalizes_three_windows() {
        let payload = json!({
            "codingPlanInstanceInfos": [{
                "status": "VALID",
                "codingPlanQuotaInfo": sample_quota()
            }]
        });
        let usage = normalize_usage(payload.to_string().as_bytes()).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-06-22T13:44:39Z"));
        assert_eq!(primary.window_kind.as_deref(), Some("five_hour"));
        assert_eq!(primary.window_minutes, Some(300));
        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 20.0);
        assert_eq!(secondary.resets_at.as_deref(), Some("2026-07-01T00:00:00Z"));
        assert_eq!(secondary.window_kind.as_deref(), Some("weekly"));
        assert_eq!(secondary.window_minutes, Some(10_080));
        let tertiary = usage.tertiary.unwrap();
        assert_eq!(tertiary.used_percent, 20.0);
        assert_eq!(tertiary.window_kind.as_deref(), Some("monthly"));
        assert_eq!(tertiary.window_minutes, Some(43_200));
    }

    #[test]
    fn expands_stringified_json_quota_blob() {
        let inner = json!({ "codingPlanQuotaInfo": sample_quota() });
        let payload = json!({
            "data": serde_json::to_string(&inner).unwrap()
        });
        let usage = normalize_usage(payload.to_string().as_bytes()).unwrap();
        // The same readings as the unwrapped payload above.
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-06-22T13:44:39Z"));
        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 20.0);
        assert_eq!(secondary.resets_at.as_deref(), Some("2026-07-01T00:00:00Z"));
        assert_eq!(usage.tertiary.unwrap().used_percent, 20.0);
    }

    #[test]
    fn missing_reset_preserves_primary_window() {
        let mut quota = sample_quota();
        quota.remove("per5HourQuotaNextRefreshTime");
        let payload = json!({ "codingPlanQuotaInfo": quota });
        let usage = normalize_usage(payload.to_string().as_bytes()).unwrap();
        let primary = usage.primary.expect("usage data should emit a window");
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.resets_at, None);
        assert!(usage.secondary.is_some());
    }

    #[test]
    fn exhausted_window_without_reset_is_kept() {
        let mut quota = sample_quota();
        quota.insert("per5HourUsedQuota".to_string(), Value::Number(100.into()));
        quota.insert("per5HourTotalQuota".to_string(), Value::Number(100.into()));
        quota.remove("per5HourQuotaNextRefreshTime");
        let payload = json!({ "codingPlanQuotaInfo": quota });
        let usage = normalize_usage(payload.to_string().as_bytes()).unwrap();
        let primary = usage.primary.expect("usage data should emit a window");
        assert_eq!(primary.used_percent, 100.0);
        assert_eq!(primary.resets_at, None);
    }

    #[test]
    fn zero_total_drops_window() {
        let mut quota = sample_quota();
        quota.insert("perWeekTotalQuota".to_string(), Value::Number(0.into()));
        let payload = json!({ "codingPlanQuotaInfo": quota });
        let usage = normalize_usage(payload.to_string().as_bytes()).unwrap();
        assert!(usage.secondary.is_none());
        // Only that window: the others keep their readings.
        assert_eq!(usage.primary.unwrap().used_percent, 25.0);
        assert_eq!(usage.tertiary.unwrap().used_percent, 20.0);
    }

    /// CodexBar's fixed clock for these fixtures, 2023-11-14.
    fn fixture_now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000, 0).unwrap()
    }

    fn five_hour(used: i64, total: i64) -> Value {
        json!({"per5HourUsedQuota": used, "per5HourTotalQuota": total})
    }

    /// CodexBar v0.88.3, Tests/CodexBarTests/AlibabaCodingPlanProviderTests.swift, "multi
    /// instance quota payload uses selected active instance plan name", with the ended plan
    /// used up.
    #[test]
    fn the_running_plan_is_read_and_not_an_ended_one_listed_before_it() {
        let ended = json!({"planName": "Expired Starter", "status": "EXPIRED",
            "endTime": "2025-04-01 17:00", "codingPlanQuotaInfo": five_hour(100, 100)});
        for running in [
            json!({"planName": "Active Pro", "status": "VALID"}),
            json!({"planName": "Active Pro", "isActive": true}),
            json!({"planName": "Active Pro", "endTime": "2030-04-01 17:00"}),
        ] {
            let mut running = running;
            running["codingPlanQuotaInfo"] = five_hour(52, 1000);
            let body = json!({"data": {"codingPlanInstanceInfos": [ended.clone(), running]}, "status_code": 0});
            let usage = normalize_usage_at(body.to_string().as_bytes(), fixture_now()).unwrap();
            assert!((usage.primary.unwrap().used_percent - 5.2).abs() < 1e-9);
        }
        // Two running plans: the first one listed keeps its place.
        let body = json!({"codingPlanInstanceInfos": [
            {"planName": "First", "status": "ACTIVE", "perWeekUsedQuota": 1, "perWeekTotalQuota": 100},
            {"planName": "Second", "isActive": true, "perWeekUsedQuota": 1, "perWeekTotalQuota": 200},
        ]});
        let usage = normalize_usage_at(body.to_string().as_bytes(), fixture_now()).unwrap();
        assert_eq!(usage.secondary.unwrap().used_percent, 1.0);
    }

    /// CodexBar v0.88.3, the same file, "active instance without quota does not borrow
    /// quota from another instance".
    #[test]
    fn a_running_plan_without_quota_does_not_borrow_an_ended_plans_figures() {
        let body = json!({"data": {"codingPlanInstanceInfos": [
            {"planName": "Expired Starter", "status": "EXPIRED", "codingPlanQuotaInfo": five_hour(100, 100)},
            {"planName": "Active Pro", "status": "VALID"},
        ]}, "status_code": 0});
        assert!(matches!(
            normalize_usage_at(body.to_string().as_bytes(), fixture_now()),
            Err(FetchError::NoQuotaReported(_))
        ));
        // Without a running plan the reply stays unreadable, as before.
        let body =
            json!({"data": {"codingPlanInstanceInfos": [{"status": "EXPIRED"}]}, "status_code": 0});
        assert!(matches!(
            normalize_usage_at(body.to_string().as_bytes(), fixture_now()),
            Err(FetchError::Decode(_))
        ));
    }

    /// The counters of a plan that has ended describe no limit that still holds, whether its
    /// status or its end says so. A date that stands for "no end" ends nothing.
    #[test]
    fn an_ended_plans_own_counters_are_not_published() {
        let read = |plan: Value| {
            let body = json!({"data": {"codingPlanInstanceInfos": [plan]}, "status_code": 0});
            normalize_usage_at(body.to_string().as_bytes(), fixture_now())
        };
        for ended in [
            json!({"status": "EXPIRED", "codingPlanQuotaInfo": five_hour(100, 100)}),
            json!({"endTime": "2023-04-01 17:00", "codingPlanQuotaInfo": five_hour(100, 100)}),
        ] {
            let error = read(ended).unwrap_err();
            assert!(should_retry_alternate_region(&error), "{error}");
        }
        for unknown in [
            json!({"codingPlanQuotaInfo": five_hour(25, 100)}),
            json!({"endTime": 0, "codingPlanQuotaInfo": five_hour(25, 100)}),
            json!({"endTime": "0001-01-01T00:00:00Z", "codingPlanQuotaInfo": five_hour(25, 100)}),
        ] {
            assert_eq!(read(unknown).unwrap().primary.unwrap().used_percent, 25.0);
        }
    }

    /// Bodies: CodexBar v0.88.3, Tests/CodexBarTests/AlibabaCodingPlanProviderTests.swift,
    /// "expired console sessions distinguish browser and API key recovery" and "unreadable
    /// gateway responses are not login failures".
    #[test]
    fn a_reply_that_wants_a_console_sign_in_reports_no_quota_to_a_key() {
        for body in [
            "<!DOCTYPE html><html><title>Alibaba Cloud Sign In</title></html>",
            r#"{"code":"ConsoleNeedLogin","successResponse":false}"#,
            r#"{"code":"PostonlyOrTokenError","successResponse":false}"#,
            r#"{"errorMsg":"Your request has expired. Please refresh page."}"#,
            r#"{"statusCode":500,"data":{"success":false,"errorCode":"BailianGateway.Login.NotLogined"}}"#,
        ] {
            let error = normalize_usage(body.as_bytes()).unwrap_err();
            assert_eq!(error.error_class(), "no_quota_reported", "{body}");
            assert!(error.to_string().contains("only in its console"), "{error}");
        }
        let page = normalize_usage(b"<html>Bad gateway</html>").unwrap_err();
        assert_eq!(page.error_class(), "decode_failed");
        // Counters that can be read are published whatever words stand beside them.
        let body =
            json!({"message": "last login: today", "codingPlanQuotaInfo": five_hour(25, 100)});
        assert!(normalize_usage(body.to_string().as_bytes()).is_ok());
    }

    #[test]
    fn a_refusal_inside_http_200_has_the_class_of_its_status() {
        for (body, class) in [
            (
                json!({"statusCode": 401, "message": "denied"}),
                "credential_rejected",
            ),
            (
                json!({"data": {"status_code": "403"}}),
                "credential_rejected",
            ),
            (
                json!({"code": 400, "message": "Invalid API key: private-key"}),
                "credential_rejected",
            ),
            (
                json!({"statusCode": 500, "message": "private-detail"}),
                "upstream_failed",
            ),
            (json!({"statusCode": 200, "data": {}}), "decode_failed"),
            (json!({"code": 0}), "decode_failed"),
        ] {
            let error = normalize_usage(body.to_string().as_bytes()).unwrap_err();
            assert_eq!(error.error_class(), class, "{body}");
            assert!(!error.to_string().contains("private"), "{error}");
        }
        // Counters that can be read are published whatever status stands beside them.
        let body = json!({"code": 1, "codingPlanQuotaInfo": five_hour(25, 100)});
        assert!(normalize_usage(body.to_string().as_bytes()).is_ok());
    }

    /// A region whose gateway is one loopback server with one fixed answer.
    async fn region(status: u16, body: Value) -> (RegionConfig, tokio::task::JoinHandle<String>) {
        let (base, request) =
            crate::loopback::serve_once(status, body.to_string().into_bytes()).await;
        let region = RegionConfig {
            gateway: Box::leak(base.into_boxed_str()),
            ..CN_REGION
        };
        (region, request)
    }

    #[tokio::test]
    async fn the_second_region_is_asked_when_the_first_knows_no_plan() {
        let http = crate::http::provider_client();
        let no_plan = json!({"statusCode": 200, "data": {}});
        let plan = json!({"codingPlanQuotaInfo": five_hour(15, 100)});
        let console_only = json!({"code": "ConsoleNeedLogin", "successResponse": false});
        let ended_plan = json!({"codingPlanInstanceInfos": [
            {"status": "EXPIRED", "codingPlanQuotaInfo": five_hour(100, 100)}]});
        for (first, second, expected) in [
            ((200, ended_plan), (200, plan.clone()), Ok(15.0)),
            // CodexBar v0.88.3 asks the China gateway after either of the first two answers.
            ((200, no_plan.clone()), (200, plan.clone()), Ok(15.0)),
            ((401, json!({})), (200, plan.clone()), Ok(15.0)),
            (
                (200, json!({"statusCode": 401})),
                (200, plan.clone()),
                Ok(15.0),
            ),
            (
                (200, no_plan.clone()),
                (401, json!({})),
                Err("decode_failed"),
            ),
            (
                (200, no_plan.clone()),
                (503, json!({})),
                Err("upstream_failed"),
            ),
            (
                (401, json!({})),
                (401, json!({})),
                Err("credential_rejected"),
            ),
            ((200, console_only.clone()), (200, plan.clone()), Ok(15.0)),
            (
                (200, console_only.clone()),
                (401, json!({})),
                Err("no_quota_reported"),
            ),
            (
                (200, console_only.clone()),
                (200, no_plan.clone()),
                Err("no_quota_reported"),
            ),
            // An outage is no answer, so the last good reading stays.
            (
                (200, console_only.clone()),
                (503, json!({})),
                Err("upstream_failed"),
            ),
            (
                (200, no_plan.clone()),
                (200, console_only.clone()),
                Err("no_quota_reported"),
            ),
        ] {
            let case = format!("{first:?} then {second:?}");
            let (one, asked_first) = region(first.0, first.1).await;
            let (two, asked_second) = region(second.0, second.1).await;
            let result = fetch_usage(&http, "key-fixture", [&one, &two]).await;
            assert_eq!(
                result
                    .as_ref()
                    .map(|usage| usage.primary.as_ref().unwrap().used_percent)
                    .map_err(FetchError::error_class),
                expected,
                "{case}"
            );
            for asked in [asked_first, asked_second] {
                let request = asked.await.unwrap();
                assert!(request.starts_with("POST /data/api.json?"), "{case}");
                assert!(request.contains("authorization: Bearer key-fixture"));
            }
        }
    }

    #[tokio::test]
    async fn a_reading_or_an_outage_of_the_first_region_is_final() {
        let http = crate::http::provider_client();
        for (status, body, class) in [
            (
                200,
                json!({"codingPlanQuotaInfo": five_hour(15, 100)}),
                None,
            ),
            (503, json!({}), Some("upstream_failed")),
        ] {
            let (one, _asked) = region(status, body).await;
            let (two, asked_second) = region(200, json!({})).await;
            let result = fetch_usage(&http, "key-fixture", [&one, &two]).await;
            assert_eq!(result.err().map(|error| error.error_class()), class);
            assert!(!asked_second.is_finished());
        }
    }

    #[test]
    fn intl_quota_url_has_expected_query() {
        let url = quota_url_from_host(INTL_GATEWAY, &INTL_REGION).unwrap();
        assert_eq!(
            url,
            "https://modelstudio.console.alibabacloud.com/data/api.json\
             ?action=zeldaEasy.broadscope-bailian.codingPlan.queryCodingPlanInstanceInfoV2\
             &product=broadscope-bailian&api=queryCodingPlanInstanceInfoV2\
             &currentRegionId=ap-southeast-1"
        );
    }
}
