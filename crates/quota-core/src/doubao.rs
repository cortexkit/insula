//! Doubao usage fetcher — signed Coding Plan and Agent Plan requests with an Ark
//! API-key fallback.
//!
//! An account can hold a Coding Plan, an Agent Plan, or both. Each has its own
//! action on Volcengine's API, `GetCodingPlanUsage` and `GetAFPUsage`. Both take an
//! empty `POST` that signs `content-type;host;x-content-sha256;x-date` with
//! Volcengine's HMAC-SHA256 scheme, and both are asked at the same time. If the
//! signing credentials are absent, or no plan can be read, the existing Ark
//! chat-completions header probe remains available.
//!
//! VERIFICATION: fixture-verified (CodexBar-sourced), NOT live-verified — no Doubao
//! credentials were available. Coding Plan endpoint/request and response fields come
//! from CodexBar (`DoubaoUsageFetcher.swift:153-155,210-267,517-546`); signing comes
//! from `DoubaoVolcengineSigner.swift:30,41-102,104-152`; credential aliases and the
//! default region come from `DoubaoSettingsReader.swift:9-28,52-64`; window mapping
//! comes from `DoubaoUsageFetcher.swift:99-127`; signed-first fallback comes from
//! `DoubaoProviderDescriptor.swift:73-100`.
//!
//! The Agent Plan request, its fields, millisecond resets, and 403 or 404 meaning
//! that the account has no such plan come from CodexBar v0.88.2
//! (`DoubaoUsageFetcher.swift`, `fetchCodingPlanUsage` and `decodeAgentPlanUsage`),
//! as does a `Reclaimed` Coding Plan without quotas being an ended one. Its test
//! `agent plan usage maps AFP windows onto agent rate windows` states that its body
//! is a real account's reply. Unlike upstream, a failed plan request is not hidden
//! behind the other plan's figures.
//!
//! The Ark fallback endpoint, body, Bearer auth, header parsing, and reset formats
//! are sourced from CodexBar v0.88.0 (`DoubaoUsageFetcher.swift`, `probe` and
//! `parseResetTime`), including which headers are enough to publish a window. Ark's
//! request-rate pool maps to `primary` with no known `window_minutes`.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

use crate::provider::{CredentialHandle, FetchAttempt};
use crate::{
    env,
    http::{Header, HttpResponse, JsonRequest},
    model::{ExtraWindow, ProviderUsage, RateWindow, Usage},
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "doubao";
const API_KEY_ENV: &[&str] = &["ARK_API_KEY", "VOLCENGINE_API_KEY", "DOUBAO_API_KEY"];
const ACCESS_KEY_ID_ENV: &[&str] = &[
    "VOLCENGINE_ACCESS_KEY_ID",
    "VOLCENGINE_ACCESS_KEY",
    "VOLC_ACCESSKEY",
    "DOUBAO_ACCESS_KEY_ID",
];
const SECRET_ACCESS_KEY_ENV: &[&str] = &[
    "VOLCENGINE_SECRET_ACCESS_KEY",
    "VOLCENGINE_SECRET_KEY",
    "VOLCENGINE_ACCESS_KEY_SECRET",
    "VOLC_SECRETKEY",
    "DOUBAO_SECRET_ACCESS_KEY",
];
const REGION_ENV: &[&str] = &[
    "VOLCENGINE_REGION",
    "VOLCENGINE_REGION_ID",
    "VOLC_REGION",
    "DOUBAO_REGION",
];
const DEFAULT_REGION: &str = "cn-beijing";
const API_URL: &str = "https://ark.cn-beijing.volces.com/api/coding/v3/chat/completions";
const CODING_PLAN_API_URL: &str =
    "https://open.volcengineapi.com/?Action=GetCodingPlanUsage&Version=2024-01-01";
const AGENT_PLAN_API_URL: &str =
    "https://open.volcengineapi.com/?Action=GetAFPUsage&Version=2024-01-01";
const SIGNED_CONTENT_TYPE: &str = "application/x-www-form-urlencoded; charset=utf-8";
const SIGNING_ALGORITHM: &str = "HMAC-SHA256";
const SIGNING_SERVICE: &str = "ark";
const SIGNING_TERMINATOR: &str = "request";
const SIGNED_HEADERS: &str = "content-type;host;x-content-sha256;x-date";
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long an answer to the Ark probe is used. The probe is a model request, so
/// it can use up quota or cost money.
const PROBE_INTERVAL_SECS: i64 = 15 * 60;
/// The least that an answer is used, however soon Ark says that the quota is back.
const SHORTEST_HOLD_SECS: i64 = 60;

type HmacSha256 = Hmac<Sha256>;

/// The Coding Plan alias follows the account's configured model as model IDs retire.
/// CodexBar v0.86.0 (`DoubaoUsageFetcher.swift`) probes only the alias; keep two
/// fallbacks for accounts whose plan does not serve it.
const PROBE_MODELS: &[&str] = &["ark-code-latest", "doubao-1.5-pro-32k", "doubao-lite-32k"];

#[derive(Debug)]
struct SigningCredentials {
    access_key_id: String,
    secret_access_key: String,
    region: String,
}

#[derive(Debug, PartialEq)]
struct SignedRequestHeaders {
    content_type: String,
    host: String,
    x_date: String,
    x_content_sha256: String,
    authorization: String,
}

#[derive(Debug, Deserialize)]
struct PlanResponse<T> {
    #[serde(rename = "Result")]
    result: T,
}

#[derive(Debug, Deserialize)]
struct CodingPlanResult {
    /// Read only to tell an ended plan from a reply without its quotas, so any
    /// type is accepted.
    #[serde(rename = "Status")]
    status: Option<serde_json::Value>,
    #[serde(rename = "QuotaUsage")]
    quota_usage: Option<Vec<CodingPlanQuota>>,
}

#[derive(Debug, Deserialize)]
struct CodingPlanQuota {
    #[serde(rename = "Level")]
    level: String,
    #[serde(rename = "Percent")]
    percent: f64,
    #[serde(rename = "ResetTimestamp")]
    reset_timestamp: Option<f64>,
}

/// The Agent Plan's three windows. The reply also has `AFPDaily`, which CodexBar
/// skips as well: a day has no place among the published windows.
#[derive(Debug, Deserialize)]
struct AgentPlanResult {
    #[serde(rename = "AFPFiveHour")]
    five_hour: Option<AgentPlanQuota>,
    #[serde(rename = "AFPWeekly")]
    weekly: Option<AgentPlanQuota>,
    #[serde(rename = "AFPMonthly")]
    monthly: Option<AgentPlanQuota>,
}

#[derive(Debug, Deserialize)]
struct AgentPlanQuota {
    #[serde(rename = "Quota")]
    quota: Option<f64>,
    #[serde(rename = "Used")]
    used: Option<f64>,
    /// Epoch milliseconds, or -1 when no reset is pending.
    #[serde(rename = "ResetTime")]
    reset_time: Option<f64>,
}

/// What this host's environment configures for Doubao.
enum Credentials {
    /// A complete signing pair, with the Ark key to use when its request fails.
    SigningPair(SigningCredentials, Option<String>),
    ArkKey(String),
}

/// Header snapshot from a successful Ark probe (200 or 429), for normalization tests.
#[derive(Debug, Clone, PartialEq)]
pub struct DoubaoHeaderSnapshot {
    pub remaining_requests: Option<i64>,
    pub limit_requests: Option<i64>,
    pub reset_requests: Option<String>,
}

impl DoubaoHeaderSnapshot {
    /// A stated request limit with none of it left.
    fn states_none_left(&self) -> bool {
        self.limit_requests.is_some_and(|limit| limit > 0)
            && self
                .remaining_requests
                .is_some_and(|remaining| remaining <= 0)
    }
}

/// Normalize Ark rate-limit headers to [`Usage`]. Pure — unit-testable.
///
/// A window needs a readable positive limit and either a readable remaining count
/// or HTTP 429, which itself states that the limit is used up. Without those the
/// percentage would be invented, so the reading is a decode error. The reset is
/// optional: a missing or unreadable one leaves only `resets_at` absent.
///
/// This reads one answer at face value. Whether an HTTP 200 with nothing left can
/// be believed takes a second probe, which [`DoubaoProvider::fetch_ark_usage`] makes.
pub fn normalize_usage(headers: &DoubaoHeaderSnapshot, status: u16) -> Result<Usage, FetchError> {
    let (limit, remaining) = match (headers.limit_requests, headers.remaining_requests) {
        (Some(limit), Some(remaining)) if limit > 0 => (limit, remaining),
        (Some(limit), None) if limit > 0 && status == 429 => (limit, 0),
        (None, None) if headers.reset_requests.is_none() => {
            return Err(FetchError::Decode("no rate-limit headers".to_string()))
        }
        (limit, remaining) => {
            return Err(FetchError::Decode(format!(
                "unusable request-limit headers on HTTP {status}: \
                 limit {limit:?}, remaining {remaining:?}"
            )))
        }
    };

    let used = limit.saturating_sub(remaining).max(0);
    let used_percent = ((used as f64 / limit as f64) * 100.0).clamp(0.0, 100.0);
    let resets_at = headers
        .reset_requests
        .as_deref()
        .and_then(|reset| parse_reset_time(reset, Utc::now()));

    let primary = Some(RateWindow {
        window_kind: None,
        used_percent,
        raw_used_percent: None,
        resets_at,
        window_minutes: None,
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: None,
    });

    Ok(Usage {
        unmetered_pools: None,
        primary,
        secondary: None,
        tertiary: None,
        extra_rate_windows: None,
    })
}

/// One plan's session, weekly and monthly windows.
#[derive(Debug, Default)]
struct PlanWindows {
    session: Option<RateWindow>,
    weekly: Option<RateWindow>,
    monthly: Option<RateWindow>,
}

/// Normalize a CodexBar-shaped Coding Plan response into session, weekly, and monthly
/// windows (`DoubaoUsageFetcher.swift:99-127,250-267,517-546`).
///
/// `None` means the account has no active Coding Plan: it was reclaimed, or the
/// list of quotas is empty. A reply without quotas and without that status is a
/// decode error.
fn normalize_coding_plan(body: &[u8]) -> Result<Option<PlanWindows>, FetchError> {
    let response: PlanResponse<CodingPlanResult> =
        serde_json::from_slice(body).map_err(|error| FetchError::Decode(error.to_string()))?;
    let CodingPlanResult {
        status,
        quota_usage,
    } = response.result;
    let quotas = match quota_usage {
        Some(quotas) => quotas,
        None if status.as_ref().and_then(serde_json::Value::as_str) == Some("Reclaimed") => {
            return Ok(None)
        }
        None => {
            return Err(FetchError::Decode(
                "Coding Plan reply has no QuotaUsage".to_string(),
            ))
        }
    };
    if quotas.is_empty() {
        return Ok(None);
    }
    Ok(Some(PlanWindows {
        session: coding_plan_window(&quotas, &["session", "5-hour", "five_hour"], 300),
        weekly: coding_plan_window(&quotas, &["weekly", "week"], 10_080),
        monthly: coding_plan_window(&quotas, &["monthly", "month"], 43_200),
    }))
}

/// Normalize a `GetAFPUsage` response. `None` means it states no allowance.
fn normalize_agent_plan(body: &[u8]) -> Result<Option<PlanWindows>, FetchError> {
    use cortexkit_provider_usage::window_kind;

    let result = serde_json::from_slice::<PlanResponse<AgentPlanResult>>(body)
        .map_err(|error| FetchError::Decode(error.to_string()))?
        .result;
    let windows = PlanWindows {
        session: agent_plan_window(result.five_hour, window_kind::FIVE_HOUR, 300)?,
        weekly: agent_plan_window(result.weekly, window_kind::WEEKLY, 10_080)?,
        monthly: agent_plan_window(result.monthly, window_kind::MONTHLY, 43_200)?,
    };
    let stated = windows.session.is_some() || windows.weekly.is_some() || windows.monthly.is_some();
    Ok(stated.then_some(windows))
}

/// One Agent Plan window, or `None` without a quota above zero: there is then no
/// limit to measure against. A quota without a readable use is a decode error,
/// because leaving out that window would hide a limit the account has.
fn agent_plan_window(
    quota: Option<AgentPlanQuota>,
    window_kind: &str,
    window_minutes: i64,
) -> Result<Option<RateWindow>, FetchError> {
    let Some(quota) = quota else {
        return Ok(None);
    };
    let Some(total) = quota.quota.filter(|total| *total > 0.0) else {
        return Ok(None);
    };
    let used = quota.used.filter(|used| *used >= 0.0).ok_or_else(|| {
        FetchError::Decode(format!("Agent Plan {window_kind} quota has no usable Used"))
    })?;
    Ok(Some(RateWindow {
        window_kind: Some(window_kind.to_string()),
        used_percent: (used / total * 100.0).clamp(0.0, 100.0),
        raw_used_percent: None,
        resets_at: quota
            .reset_time
            .filter(|millis| *millis > 0.0)
            .and_then(|millis| env::epoch_to_iso8601((millis / 1000.0) as i64)),
        window_minutes: Some(window_minutes),
        used_count: crate::model::whole_count(used),
        total_count: crate::model::whole_count(total),
        regeneration: None,
        breakdown: None,
        // Neither the reply nor CodexBar says which models the plan covers.
        model_scope: None,
    }))
}

/// Publish the active plans. `None` when there is none.
///
/// The plans are separate allowances, so their figures are never added up. A
/// single plan takes the three usual slots. Beside a Coding Plan, which keeps
/// them, the Agent Plan's windows are named extras.
fn combine_plans(coding: Option<PlanWindows>, agent: Option<PlanWindows>) -> Option<Usage> {
    let (slots, extras) = match (coding, agent) {
        (Some(coding), Some(agent)) => (coding, agent),
        (Some(only), None) | (None, Some(only)) => (only, PlanWindows::default()),
        (None, None) => return None,
    };
    let extras: Vec<_> = [
        ("agent-5h", "Agent Plan, 5 hours", extras.session),
        ("agent-weekly", "Agent Plan, week", extras.weekly),
        ("agent-monthly", "Agent Plan, month", extras.monthly),
    ]
    .into_iter()
    .filter_map(|(id, title, window)| {
        Some(ExtraWindow {
            id: Some(id.to_string()),
            title: Some(title.to_string()),
            window: Some(window?),
        })
    })
    .collect();
    Some(Usage {
        unmetered_pools: None,
        primary: slots.session,
        secondary: slots.weekly,
        tertiary: slots.monthly,
        extra_rate_windows: (!extras.is_empty()).then_some(extras),
    })
}

fn coding_plan_window(
    quotas: &[CodingPlanQuota],
    levels: &[&str],
    window_minutes: i64,
) -> Option<RateWindow> {
    let quota = quotas
        .iter()
        .find(|quota| levels.contains(&quota.level.to_ascii_lowercase().as_str()))?;
    let resets_at = quota
        .reset_timestamp
        .filter(|timestamp| timestamp.is_finite() && *timestamp > 0.0)
        .and_then(|timestamp| env::epoch_to_iso8601(timestamp as i64));

    Some(RateWindow {
        window_kind: match quota.level.to_ascii_lowercase().as_str() {
            "5-hour" | "five_hour" => {
                Some(cortexkit_provider_usage::window_kind::FIVE_HOUR.to_string())
            }
            "weekly" | "week" => Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
            "monthly" | "month" => Some(cortexkit_provider_usage::window_kind::MONTHLY.to_string()),
            _ => None,
        },
        used_percent: quota.percent.clamp(0.0, 100.0),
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

/// Read the credentials from an arbitrary environment.
///
/// Half a signing pair without an Ark key is unusable rather than absent: somebody
/// configured this provider, and an absent credential lets a consumer forget the
/// account. With an Ark key the half pair is ignored and that key is used.
fn configured_credentials(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<Credentials, FetchError> {
    let first = |names| env::first_env_from(names, &lookup);
    let api_key = first(API_KEY_ENV);
    let missing_half = match (first(ACCESS_KEY_ID_ENV), first(SECRET_ACCESS_KEY_ENV)) {
        (Some(access_key_id), Some(secret_access_key)) => {
            let pair = SigningCredentials {
                access_key_id,
                secret_access_key,
                region: first(REGION_ENV).unwrap_or_else(|| DEFAULT_REGION.to_string()),
            };
            return Ok(Credentials::SigningPair(pair, api_key));
        }
        (Some(_), None) => Some(SECRET_ACCESS_KEY_ENV),
        (None, Some(_)) => Some(ACCESS_KEY_ID_ENV),
        (None, None) => None,
    };
    if let Some(api_key) = api_key {
        return Ok(Credentials::ArkKey(api_key));
    }
    // Both messages name variables rather than describing them. This
    // provider accepts two different credential schemes under many names, so
    // "no complete credentials found" leaves a reader with nothing to act on
    // and no way to learn which spelling this build reads.
    //
    // Interpolated from the constants, so a name added or removed cannot leave
    // the message describing a set that no longer exists.
    Err(match missing_half {
        // One name of several is enough to act on, and the list is too long to
        // be shown whole.
        Some(names) => FetchError::known(
            format!(
                "Set {} as well. Only half of the key pair is there.",
                names[0]
            ),
            crate::causes::KnownCause::SettingsIncomplete(Some(names[0])),
        ),
        None => FetchError::NoSession(format!(
            "no Doubao credentials: set one of {API_KEY_ENV:?}, or a \
             Volcengine signing pair from {ACCESS_KEY_ID_ENV:?} and \
             {SECRET_ACCESS_KEY_ENV:?}"
        )),
    })
}

/// Build Volcengine V4 headers using the canonical request, credential scope, and
/// four-step signing-key derivation from `DoubaoVolcengineSigner.swift:30,41-102`.
fn sign_request(
    url: &str,
    credentials: &SigningCredentials,
    date: DateTime<Utc>,
    body: &[u8],
) -> Result<SignedRequestHeaders, FetchError> {
    let url = Url::parse(url)
        .map_err(|error| FetchError::Decode(format!("invalid Volcengine URL: {error}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| FetchError::Decode("Volcengine URL has no host".to_string()))?;
    let timestamp = date.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = date.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(body);
    let canonical_request = [
        "POST".to_string(),
        percent_encode(url.path(), false),
        canonical_query_string(&url),
        format!("content-type:{SIGNED_CONTENT_TYPE}"),
        format!("host:{host}"),
        format!("x-content-sha256:{payload_hash}"),
        format!("x-date:{timestamp}"),
        String::new(),
        SIGNED_HEADERS.to_string(),
        payload_hash.clone(),
    ]
    .join("\n");
    let credential_scope = format!(
        "{date_stamp}/{}/{SIGNING_SERVICE}/{SIGNING_TERMINATOR}",
        credentials.region
    );
    let string_to_sign = [
        SIGNING_ALGORITHM.to_string(),
        timestamp.clone(),
        credential_scope.clone(),
        sha256_hex(canonical_request.as_bytes()),
    ]
    .join("\n");

    let date_key = hmac_sha256(
        credentials.secret_access_key.as_bytes(),
        date_stamp.as_bytes(),
    );
    let region_key = hmac_sha256(&date_key, credentials.region.as_bytes());
    let service_key = hmac_sha256(&region_key, SIGNING_SERVICE.as_bytes());
    let signing_key = hmac_sha256(&service_key, SIGNING_TERMINATOR.as_bytes());
    let signature = hex_lower(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));
    let authorization = format!(
        "{SIGNING_ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={SIGNED_HEADERS}, Signature={signature}",
        credentials.access_key_id
    );

    Ok(SignedRequestHeaders {
        content_type: SIGNED_CONTENT_TYPE.to_string(),
        host: host.to_string(),
        x_date: timestamp,
        x_content_sha256: payload_hash,
        authorization,
    })
}

fn canonical_query_string(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (percent_encode(&key, true), percent_encode(&value, true)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn percent_encode(value: &str, encode_slash: bool) -> String {
    let mut encoded = String::with_capacity(value.len());
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        let allowed = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && byte == b'/');
        if allowed {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[(byte >> 4) as usize]));
            encoded.push(char::from(HEX[(byte & 0x0f) as usize]));
        }
    }
    encoded
}

fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[(byte >> 4) as usize]));
        encoded.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    encoded
}

/// The empty signed `POST` both plan actions take.
fn plan_request(url: &str, credentials: &SigningCredentials) -> Result<JsonRequest, FetchError> {
    let body = Vec::new();
    let signed = sign_request(url, credentials, Utc::now(), &body)?;
    Ok(JsonRequest::post(url, body)
        .header(Header::new("Accept", "application/json"))
        .header(Header::new("Content-Type", signed.content_type))
        .header(Header::new("Host", signed.host))
        .header(Header::new("X-Date", signed.x_date))
        .header(Header::new("X-Content-Sha256", signed.x_content_sha256))
        .header(Header::new("Authorization", signed.authorization))
        .timeout(PROBE_TIMEOUT))
}

async fn fetch_coding_plan(
    client: &reqwest::Client,
    url: &str,
    credentials: &SigningCredentials,
) -> Result<Option<PlanWindows>, FetchError> {
    let body = plan_request(url, credentials)?.send(client).await?;
    normalize_coding_plan(&body)
}

/// Unlike for the Coding Plan, 403 and 404 mean that the account has no such plan.
async fn fetch_agent_plan(
    client: &reqwest::Client,
    url: &str,
    credentials: &SigningCredentials,
) -> Result<Option<PlanWindows>, FetchError> {
    let response = plan_request(url, credentials)?.send_raw(client).await?;
    match response.status {
        403 | 404 => Ok(None),
        200..=299 => normalize_agent_plan(response.body_for_parsing()?),
        status => Err(crate::http::status_error(status, &response.body)),
    }
}

/// Milliseconds per duration unit. `ms` comes before `m` because the first match
/// wins, and `500ms` read as minutes would be 60,000 times too long.
const DURATION_UNITS_MS: &[(&str, f64)] = &[
    ("ms", 1.0),
    ("d", 86_400_000.0),
    ("h", 3_600_000.0),
    ("m", 60_000.0),
    ("s", 1_000.0),
];

/// Sum `1d2h3m4.5s250ms` components in milliseconds, ignoring case.
///
/// The whole text must be understood. A total of only the readable parts would
/// publish a reset earlier than the one the server stated.
fn parse_duration_ms(value: &str) -> Option<f64> {
    let lowered = value.to_ascii_lowercase();
    let mut rest = lowered.as_str();
    let mut total = 0.0;
    while !rest.is_empty() {
        let number_len = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (number, tail) = rest.split_at(number_len);
        let number: f64 = number.parse().ok()?;
        let (unit_ms, next) = DURATION_UNITS_MS
            .iter()
            .find_map(|(unit, unit_ms)| Some((unit_ms, tail.strip_prefix(unit)?)))?;
        total += number * unit_ms;
        rest = next;
    }
    Some(total)
}

/// Parse `x-ratelimit-reset-requests`: an RFC 3339 date, `1d2h3m4s` components
/// with optional decimals, or bare seconds until the reset. Formats follow
/// `DoubaoUsageFetcher.parseResetTime`; unlike upstream, trailing text that is
/// not a component means no reset rather than a partial one.
fn parse_reset_time(value: &str, now: DateTime<Utc>) -> Option<String> {
    let trimmed = value.trim();
    if let Ok(date) = DateTime::parse_from_rfc3339(trimmed) {
        return env::epoch_to_iso8601(date.timestamp());
    }

    let wait_ms = match trimmed.parse::<f64>() {
        Ok(seconds) => seconds * 1000.0,
        Err(_) => parse_duration_ms(trimmed)?,
    };
    if !wait_ms.is_finite() || wait_ms <= 0.0 {
        return None;
    }
    // The header is outside our control, so a wait too long for a date must not panic.
    let wait = chrono::Duration::try_milliseconds(wait_ms.round() as i64)?;
    env::epoch_to_iso8601(now.checked_add_signed(wait)?.timestamp())
}

fn probe_body(model: &str) -> Vec<u8> {
    serde_json::json!({
        "model": model,
        "max_tokens": 1,
        "messages": [{ "role": "user", "content": "hi" }]
    })
    .to_string()
    .into_bytes()
}

/// Probe one Ark model and return the raw response. The rate-limit headers can be
/// present on both 200 and 429, so the caller owns status handling.
async fn probe_model(
    client: &reqwest::Client,
    api_url: &str,
    api_key: &str,
    model: &str,
) -> Result<HttpResponse, FetchError> {
    let response = JsonRequest::post_json(api_url, probe_body(model))
        .bearer(api_key)
        .timeout(PROBE_TIMEOUT)
        .send_raw(client)
        .await?;

    classify_probe_status(response.status, &response.body)?;
    Ok(response)
}

/// Decide whether a probe response is one whose headers should be read.
///
/// 429 is accepted deliberately, and it is the reason this provider uses a raw
/// send rather than the shared status handling. The quota figures live in
/// `x-ratelimit-*` response headers that are present on a refusal as well as a
/// success -- an exhausted account answers 429 and that response still states
/// the limit and its reset. Rejecting it would make a provider disappear from
/// the wire exactly when it is most constrained, which reads to a consumer as
/// capacity that was never measured.
fn classify_probe_status(status: u16, body: &[u8]) -> Result<(), FetchError> {
    if status == 401 {
        return Err(FetchError::Unauthorized(format!("HTTP {status}")));
    }
    if status != 200 && status != 429 {
        let excerpt: String = String::from_utf8_lossy(body).chars().take(200).collect();
        return Err(FetchError::Upstream(format!("HTTP {status}: {excerpt}")));
    }
    Ok(())
}

fn headers_to_snapshot(response: &HttpResponse) -> DoubaoHeaderSnapshot {
    let int_header = |name: &str| response.header(name).and_then(|v| v.trim().parse().ok());
    let string_header = |name: &str| {
        response
            .header(name)
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    DoubaoHeaderSnapshot {
        remaining_requests: int_header("x-ratelimit-remaining-requests"),
        limit_requests: int_header("x-ratelimit-limit-requests"),
        reset_requests: string_header("x-ratelimit-reset-requests"),
    }
}

/// What the last answered Ark probe said, a failure to read it included.
struct ArkAnswer {
    api_key: String,
    /// By the wall clock, so that a sleep of the computer counts.
    asked_at: DateTime<Utc>,
    usage: Result<Usage, FetchError>,
    /// How long after `asked_at` it's used, in seconds.
    held_for: i64,
}

impl ArkAnswer {
    fn new(api_key: &str, asked_at: DateTime<Utc>, usage: Result<Usage, FetchError>) -> Self {
        // Ark limits requests, and that can be over within seconds. A quota that is
        // used up mustn't show as such after the reset that Ark stated for it.
        let reset = usage
            .as_ref()
            .ok()
            .and_then(|usage| usage.primary.as_ref())
            .filter(|window| window.used_percent >= 100.0)
            .and_then(|window| DateTime::parse_from_rfc3339(window.resets_at.as_deref()?).ok());
        let held_for = reset.map_or(PROBE_INTERVAL_SECS, |reset| {
            let left = (reset.with_timezone(&Utc) - asked_at).num_seconds();
            left.clamp(SHORTEST_HOLD_SECS, PROBE_INTERVAL_SECS)
        });
        Self {
            api_key: api_key.to_string(),
            asked_at,
            usage,
            held_for,
        }
    }

    fn holds_for(&self, api_key: &str, now: DateTime<Utc>) -> bool {
        let age = (now - self.asked_at).num_seconds();
        self.api_key == api_key && (0..self.held_for).contains(&age)
    }
}

pub struct DoubaoProvider {
    http: reqwest::Client,
    ark_answer: Mutex<Option<ArkAnswer>>,
    ark_url: String,
    coding_plan_url: String,
    agent_plan_url: String,
}

impl DoubaoProvider {
    pub fn new() -> Self {
        Self {
            http: crate::http::provider_client(),
            ark_answer: Mutex::new(None),
            ark_url: API_URL.to_string(),
            coding_plan_url: CODING_PLAN_API_URL.to_string(),
            agent_plan_url: AGENT_PLAN_API_URL.to_string(),
        }
    }

    /// The usage, and when it was asked for.
    async fn fetch_usage(
        &self,
        credentials: Credentials,
    ) -> Result<(Usage, DateTime<Utc>), FetchError> {
        match credentials {
            Credentials::SigningPair(pair, api_key) => {
                self.fetch_plans(&pair, api_key.as_deref()).await
            }
            Credentials::ArkKey(api_key) => self.ark_usage(&api_key).await,
        }
    }

    /// Read both plans, and use the Ark key only when they leave nothing to read.
    ///
    /// The plans are preferred because they report usage directly. They are asked
    /// at the same time, so two requests take no longer than one may.
    async fn fetch_plans(
        &self,
        pair: &SigningCredentials,
        api_key: Option<&str>,
    ) -> Result<(Usage, DateTime<Utc>), FetchError> {
        let asked_at = Utc::now();
        let (coding, agent) = tokio::join!(
            fetch_coding_plan(&self.http, &self.coding_plan_url, pair),
            fetch_agent_plan(&self.http, &self.agent_plan_url, pair),
        );
        let without_plans = match (coding, agent) {
            (Ok(coding), Ok(agent)) => match combine_plans(coding, agent) {
                Some(usage) => return Ok((usage, asked_at)),
                None => FetchError::NoQuotaReported(
                    "this Volcengine account has no active Coding Plan or Agent Plan".to_string(),
                ),
            },
            // One plan was read and the other was not. Neither the plan that was
            // read nor the Ark key's request count shows all of the account's
            // limits, so the failure is returned: a passing one then leaves the last
            // full reading in place. A refused credential is no such case.
            (Ok(_), Err(error)) | (Err(error), Ok(Some(_)))
                if !matches!(error, FetchError::Unauthorized(_)) =>
            {
                return Err(error)
            }
            (Err(error), _) | (_, Err(error)) => error,
        };
        match api_key {
            Some(api_key) => self.ark_usage(api_key).await,
            None => Err(without_plans),
        }
    }

    /// The Ark key's quota, from the last answer while that is recent enough.
    async fn ark_usage(&self, api_key: &str) -> Result<(Usage, DateTime<Utc>), FetchError> {
        let now = Utc::now();
        let held = self
            .ark_answer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|answer| answer.holds_for(api_key, now))
            .map(|answer| answer.usage.clone().map(|usage| (usage, answer.asked_at)));
        match held {
            Some(answer) => answer,
            None => {
                let usage = self.fetch_ark_usage(&self.ark_url, api_key).await?;
                Ok((usage, now))
            }
        }
    }

    /// Hold what a probe said that Ark answered as a model request. One that
    /// failed before that is asked again after the usual pause.
    fn hold_ark_answer(
        &self,
        api_key: &str,
        asked_at: DateTime<Utc>,
        usage: Result<Usage, FetchError>,
    ) -> Result<Usage, FetchError> {
        let answer = ArkAnswer::new(api_key, asked_at, usage.clone());
        *self
            .ark_answer
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(answer);
        usage
    }

    async fn fetch_ark_usage(&self, api_url: &str, api_key: &str) -> Result<Usage, FetchError> {
        let asked_at = Utc::now();
        let mut last_error: Option<FetchError> = None;
        for model in PROBE_MODELS {
            match probe_model(&self.http, api_url, api_key, model).await {
                Ok(response) => {
                    let headers = headers_to_snapshot(&response);
                    let usage = if response.status == 200 && headers.states_none_left() {
                        // Without an answer to the second question nothing is known,
                        // so that isn't held.
                        let second = probe_model(&self.http, api_url, api_key, model).await?;
                        recheck_none_left(&headers, &second)
                    } else {
                        normalize_usage(&headers, response.status)
                    };
                    return self.hold_ark_answer(api_key, asked_at, usage);
                }
                Err(err) => {
                    if let FetchError::Upstream(ref msg) | FetchError::Unreachable(ref msg) = err {
                        if msg.starts_with("HTTP 404") || msg.starts_with("HTTP 403") {
                            last_error = Some(err);
                            continue;
                        }
                    }
                    return Err(err);
                }
            }
        }

        Err(last_error
            .unwrap_or_else(|| FetchError::Upstream("all probe models failed".to_string())))
    }
}

/// What two answers of one model say together, when the first was an HTTP 200 that
/// stated nothing left.
///
/// For some accounts Ark sends a remaining count of 0 with every answer and
/// never limits them (CodexBar v0.33.0, `a31709838`). Only a refusal shows that
/// the limit is really used up. Publishing 100% without one would make a router
/// avoid a working account.
fn recheck_none_left(
    first: &DoubaoHeaderSnapshot,
    response: &HttpResponse,
) -> Result<Usage, FetchError> {
    let second = headers_to_snapshot(response);
    if response.status == 429 {
        // The refusal confirms the first answer, so that one stands when the
        // refusal states no limit of its own.
        return normalize_usage(&second, 429).or_else(|_| normalize_usage(first, 200));
    }
    if second.states_none_left() {
        return Err(FetchError::NoQuotaReported(
            "Ark reports 0 requests left while it still answers, so its \
             request count does not show how much is used"
                .to_string(),
        ));
    }
    normalize_usage(&second, response.status)
}

impl Default for DoubaoProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl UsageProvider for DoubaoProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let result = async {
            let credentials = configured_credentials(|key| std::env::var_os(key))?;
            self.fetch_usage(credentials).await
        }
        .await;
        match result {
            Ok((usage, asked_at)) => {
                let entry = ProviderUsage::healthy(PROVIDER_NAME, None, "api", usage);
                FetchAttempt::from_provider_usage(Ok(entry)).with_value_observed_at(asked_at)
            }
            Err(error) => FetchAttempt::from_provider_usage(Err(error)),
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use chrono::TimeZone;

    /// A refusal still carries the quota figures, so it must not be rejected.
    ///
    /// This provider reads its windows from `x-ratelimit-*` response headers,
    /// which are present on a 429 as well as a 200. An exhausted account answers
    /// 429 and that response states both the limit and its reset -- so treating
    /// it as an upstream error would drop the provider from the wire at exactly
    /// the moment it is most constrained, and a missing window reads as capacity
    /// that was never measured rather than as capacity that is gone. 200 is
    /// accepted for the ordinary reason.
    #[test]
    fn a_rate_limited_probe_is_accepted_so_its_headers_can_be_read() {
        for status in [200, 429] {
            assert!(classify_probe_status(status, b"").is_ok(), "{status}");
        }
    }

    /// Every other status is refused, and the two refusals are distinguished.
    ///
    /// 401 is non-transient -- a dead key keeps failing, and serving a stale
    /// window under it would hide that. Other statuses are transient, so the
    /// last healthy window keeps being served through a flap instead of being
    /// replaced by a degraded entry.
    #[test]
    fn other_statuses_are_refused_with_the_class_that_matches_them() {
        assert!(matches!(
            classify_probe_status(401, b""),
            Err(FetchError::Unauthorized(_))
        ));
        assert!(matches!(
            classify_probe_status(500, b"upstream exploded"),
            Err(FetchError::Upstream(_))
        ));
        assert!(matches!(
            classify_probe_status(404, b""),
            Err(FetchError::Upstream(_))
        ));
    }

    /// The Coding Plan alone, as published when there is no Agent Plan.
    fn normalize_coding_plan_usage(body: &[u8]) -> Result<Usage, FetchError> {
        normalize_coding_plan(body).map(|plan| combine_plans(plan, None).unwrap())
    }

    #[test]
    fn coding_plan_payload_maps_all_three_windows() {
        let payload = br#"{
            "Result": {
                "Status": "active",
                "UpdateTimestamp": 1700000000,
                "QuotaUsage": [
                    {"Level": "session", "Percent": 37.5, "ResetTimestamp": 1700000000},
                    {"Level": "weekly", "Percent": -4.0, "ResetTimestamp": 1800000000},
                    {"Level": "monthly", "Percent": 123.0, "ResetTimestamp": 1900000000}
                ]
            }
        }"#;

        let usage = normalize_coding_plan_usage(payload).unwrap();
        assert_eq!(
            usage.primary,
            Some(RateWindow {
                window_kind: None,
                used_percent: 37.5,
                raw_used_percent: None,
                resets_at: Some("2023-11-14T22:13:20Z".to_string()),
                window_minutes: Some(300),
                used_count: None,
                total_count: None,
                regeneration: None,
                breakdown: None,
                model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
            })
        );
        assert_eq!(
            usage.secondary,
            Some(RateWindow {
                window_kind: Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
                used_percent: 0.0,
                raw_used_percent: None,
                resets_at: Some("2027-01-15T08:00:00Z".to_string()),
                window_minutes: Some(10_080),
                used_count: None,
                total_count: None,
                regeneration: None,
                breakdown: None,
                model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
            })
        );
        assert_eq!(
            usage.tertiary,
            Some(RateWindow {
                window_kind: Some(cortexkit_provider_usage::window_kind::MONTHLY.to_string()),
                used_percent: 100.0,
                raw_used_percent: None,
                resets_at: Some("2030-03-17T17:46:40Z".to_string()),
                window_minutes: Some(43_200),
                used_count: None,
                total_count: None,
                regeneration: None,
                breakdown: None,
                model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
            })
        );
        assert_eq!(usage.extra_rate_windows, None);
    }

    #[test]
    fn coding_plan_five_hour_label_names_its_period() {
        let payload = br#"{"Result":{"QuotaUsage":[{"Level":"5-hour","Percent":10.0}]}}"#;
        let usage = normalize_coding_plan_usage(payload).unwrap();
        assert_eq!(
            usage.primary.unwrap().window_kind.as_deref(),
            Some("five_hour")
        );
    }

    #[test]
    fn signer_matches_fixed_volcengine_authorization() {
        let credentials = SigningCredentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "test-secret-key".to_string(),
            region: "cn-beijing".to_string(),
        };
        let date = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let signed = sign_request(CODING_PLAN_API_URL, &credentials, date, b"").unwrap();

        assert_eq!(
            signed,
            SignedRequestHeaders {
                content_type: "application/x-www-form-urlencoded; charset=utf-8".to_string(),
                host: "open.volcengineapi.com".to_string(),
                x_date: "20260102T030405Z".to_string(),
                x_content_sha256:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                        .to_string(),
                authorization: "HMAC-SHA256 Credential=AKIDEXAMPLE/20260102/cn-beijing/ark/request, SignedHeaders=content-type;host;x-content-sha256;x-date, Signature=d15493b1dcd51a1f3a7f0c29ac8f37fe8412854a7c627b6f0aa3b62f569c2a86".to_string(),
            }
        );
    }

    fn headers(
        limit: Option<i64>,
        remaining: Option<i64>,
        reset: Option<&str>,
    ) -> DoubaoHeaderSnapshot {
        DoubaoHeaderSnapshot {
            remaining_requests: remaining,
            limit_requests: limit,
            reset_requests: reset.map(str::to_string),
        }
    }

    #[test]
    fn normal_window_from_remaining_and_limit() {
        // (remaining, limit, reset, expected used percent): an ordinary reading
        // and a fully spent one, so remaining is converted to used both ways.
        for (remaining, limit, reset, used) in [
            (80, 100, "2026-06-22T18:00:00Z", 20.0),
            (0, 50, "2026-06-22T12:00:00Z", 100.0),
            // An absurd count must not overflow the subtraction.
            (i64::MIN, 50, "2026-06-22T12:00:00Z", 100.0),
        ] {
            let usage =
                normalize_usage(&headers(Some(limit), Some(remaining), Some(reset)), 200).unwrap();
            let primary = usage.primary.unwrap();
            assert_eq!(primary.used_percent, used, "{remaining}/{limit}");
            assert_eq!(primary.resets_at.as_deref(), Some(reset));
            assert_eq!(primary.window_minutes, None);
        }
    }

    #[test]
    fn missing_reset_header_errors() {
        // Only when the other rate-limit headers are missing too: readable counts
        // are a real reading without a reset.
        for status in [200, 429] {
            let err = normalize_usage(&headers(None, None, None), status).unwrap_err();
            assert!(
                matches!(err, FetchError::Decode(ref m) if m == "no rate-limit headers"),
                "{status}: {err:?}"
            );
        }
    }

    #[test]
    fn a_missing_or_malformed_reset_keeps_the_window_without_one() {
        for reset in [None, Some("not-a-date-or-duration"), Some("1h30m soon")] {
            let primary = normalize_usage(&headers(Some(100), Some(10), reset), 200)
                .unwrap_or_else(|error| panic!("{reset:?} failed the reading: {error:?}"))
                .primary
                .unwrap();
            assert_eq!(primary.used_percent, 90.0, "{reset:?}");
            assert_eq!(primary.resets_at, None, "{reset:?}");
        }
    }

    #[test]
    fn a_429_with_a_limit_and_no_remaining_is_fully_used() {
        let primary = normalize_usage(&headers(Some(1000), None, None), 429)
            .unwrap()
            .primary
            .unwrap();
        assert_eq!(primary.used_percent, 100.0);

        // A stated remaining count is the better evidence, even on a refusal.
        let primary = normalize_usage(&headers(Some(1000), Some(750), None), 429)
            .unwrap()
            .primary
            .unwrap();
        assert_eq!(primary.used_percent, 25.0);
    }

    /// No percentage is invented from a missing count, however good the reset is.
    #[test]
    fn unreadable_counts_are_a_decode_error_whatever_the_reset_says() {
        for (limit, remaining, status) in [
            (Some(100), None, 200),
            (None, Some(10), 200),
            (None, Some(10), 429),
            (None, None, 200),
            (None, None, 429),
            (Some(0), Some(0), 200),
            (Some(0), None, 429),
        ] {
            for reset in ["2026-06-22T18:00:00Z", "not-a-date-or-duration"] {
                let result = normalize_usage(&headers(limit, remaining, Some(reset)), status);
                assert!(
                    matches!(result, Err(FetchError::Decode(_))),
                    "limit {limit:?}, remaining {remaining:?}, HTTP {status}, {reset}: {result:?}"
                );
            }
        }
    }

    /// Resets below are stated relative to this instant.
    fn reset_from_noon(value: &str) -> Option<String> {
        let noon = Utc.with_ymd_and_hms(2026, 6, 22, 12, 0, 0).unwrap();
        parse_reset_time(value, noon)
    }

    #[test]
    fn parse_reset_dates() {
        for (value, expected) in [
            ("2026-06-22T15:30:00Z", Some("2026-06-22T15:30:00Z")),
            ("2026-06-22T15:30:00.250Z", Some("2026-06-22T15:30:00Z")),
            ("1970-01-01T00:00:00Z", None),
            ("0001-01-01T00:00:00Z", None),
        ] {
            assert_eq!(reset_from_noon(value).as_deref(), expected, "{value}");
        }
    }

    #[test]
    fn parse_reset_durations_and_bare_seconds() {
        for (value, expected) in [
            ("1h30m", "2026-06-22T13:30:00Z"),
            ("1d2h3m4s", "2026-06-23T14:03:04Z"),
            ("120", "2026-06-22T12:02:00Z"),
            ("1.5", "2026-06-22T12:00:01Z"),
            ("1.5h", "2026-06-22T13:30:00Z"),
            ("1.5s", "2026-06-22T12:00:01Z"),
            ("500ms", "2026-06-22T12:00:00Z"),
            ("90000ms", "2026-06-22T12:01:30Z"),
            ("1m500ms", "2026-06-22T12:01:00Z"),
            ("1.5s500ms", "2026-06-22T12:00:02Z"),
            ("1H30M", "2026-06-22T13:30:00Z"),
            ("90000MS", "2026-06-22T12:01:30Z"),
        ] {
            assert_eq!(reset_from_noon(value).as_deref(), Some(expected), "{value}");
        }
    }

    #[test]
    fn a_reset_that_is_not_fully_understood_is_no_reset() {
        for value in [
            "",
            "0",
            "0s",
            "-5",
            "nan",
            "inf",
            "1h30",
            "1h soon",
            "1h30x",
            "1.2.3s",
            "ms",
            "1e300",
            "999999999999999999d",
        ] {
            assert_eq!(reset_from_noon(value), None, "{value:?}");
        }
    }

    #[test]
    fn probe_body_matches_codexbar() {
        // A model name unlike the default, so a body that ignored its argument
        // and hard-coded the default model would fail here.
        let body = probe_body("probe-model-under-test");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["model"], "probe-model-under-test");
        assert_eq!(json["max_tokens"], 1);
        assert_eq!(json["messages"][0]["content"], "hi");
    }

    #[tokio::test]
    async fn ark_probes_alias_first_and_stops_after_two_model_fallbacks() {
        use tokio::{io::AsyncWriteExt, net::TcpListener};

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!(
            "http://{}/api/coding/v3/chat/completions",
            listener.local_addr().unwrap()
        );
        let provider = DoubaoProvider::new();
        let mut models = Vec::new();
        let result = tokio::select! {
            result = provider.fetch_ark_usage(&url, "fixture-key") => result,
            _ = async {
                for status in ["403 Forbidden", "404 Not Found", "404 Not Found"] {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let request = crate::loopback::read_request(&mut stream).await;
                    let (_, body) = request.split_once("\r\n\r\n").unwrap();
                    let payload: serde_json::Value = serde_json::from_str(body).unwrap();
                    models.push(payload["model"].as_str().unwrap().to_owned());
                    let response = format!(
                        "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
                listener.accept().await.unwrap();
            } => panic!("Ark sent a fourth probe after three model refusals"),
        };

        assert_eq!(
            models,
            ["ark-code-latest", "doubao-1.5-pro-32k", "doubao-lite-32k"]
        );
        assert!(
            matches!(result, Err(FetchError::Upstream(message)) if message.starts_with("HTTP 404"))
        );
    }

    /// The status decides whether a missing remaining count means "used up", so it
    /// has to travel from the response to the normalizer.
    #[tokio::test]
    async fn a_429_without_a_remaining_header_reads_as_used_up_over_http() {
        use tokio::{io::AsyncWriteExt, net::TcpListener};

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            crate::loopback::read_request(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\n\
                      x-ratelimit-limit-requests: 1000\r\n\
                      x-ratelimit-reset-requests: garbled\r\n\
                      content-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        };
        let provider = DoubaoProvider::new();
        let (result, ()) = tokio::join!(provider.fetch_ark_usage(&url, "fixture-key"), server);
        let primary = result.unwrap().primary.unwrap();
        assert_eq!(primary.used_percent, 100.0);
        assert_eq!(primary.resets_at, None);
    }

    const NONE_LEFT: &str = "x-ratelimit-limit-requests: 1000\r\n\
                             x-ratelimit-remaining-requests: 0\r\n";

    /// Answer one probe after another with these statuses and headers. Returns the
    /// reading and the model of every probe sent; a probe past the last answer fails.
    async fn ark_answers(answers: &[(u16, &str)]) -> (Result<Usage, FetchError>, Vec<String>) {
        use tokio::{io::AsyncWriteExt, net::TcpListener};

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let provider = DoubaoProvider::new();
        let mut models = Vec::new();
        let result = tokio::select! {
            result = provider.fetch_ark_usage(&url, "fixture-key") => result,
            _ = async {
                for (status, headers) in answers {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let request = crate::loopback::read_request(&mut stream).await;
                    let (_, body) = request.split_once("\r\n\r\n").unwrap();
                    let payload: serde_json::Value = serde_json::from_str(body).unwrap();
                    models.push(payload["model"].as_str().unwrap().to_owned());
                    let response = format!(
                        "HTTP/1.1 {status} Status\r\n{headers}\
                         content-length: 0\r\nconnection: close\r\n\r\n"
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
                listener.accept().await.unwrap();
            } => panic!("Ark got a probe after {} answers", answers.len()),
        };
        (result, models)
    }

    /// The states are those of CodexBar v0.88.2
    /// `Tests/CodexBarTests/DoubaoUsageFetcherTests.swift`, plus a second answer
    /// with requests left.
    #[tokio::test]
    async fn nothing_left_on_http_200_is_believed_only_after_a_refusal() {
        // Two answers with nothing left contradict themselves: Ark still answers.
        let (result, models) = ark_answers(&[(200, NONE_LEFT), (200, NONE_LEFT)]).await;
        let error = result.unwrap_err();
        assert_eq!(error.error_class(), "no_quota_reported");
        assert!(error.to_string().contains("0 requests left"), "{error}");
        assert_eq!(models, ["ark-code-latest", "ark-code-latest"]);

        // A refusal confirms it, with or without headers of its own.
        for refusal in [
            NONE_LEFT,
            "x-ratelimit-limit-requests: 1000\r\n",
            "",
            "x-ratelimit-limit-requests: 0\r\n",
        ] {
            let (result, models) = ark_answers(&[(200, NONE_LEFT), (429, refusal)]).await;
            let used = result.unwrap().primary.unwrap().used_percent;
            assert_eq!(used, 100.0, "{refusal:?}");
            assert_eq!(models.len(), 2, "{refusal:?}");
        }

        let some_left = NONE_LEFT.replace("requests: 0", "requests: 750");
        let (result, _) = ark_answers(&[(200, NONE_LEFT), (200, &some_left)]).await;
        assert_eq!(result.unwrap().primary.unwrap().used_percent, 25.0);
    }

    #[tokio::test]
    async fn a_failed_recheck_publishes_its_own_error_and_tries_no_other_model() {
        for (status, class) in [
            (401, "credential_rejected"),
            (403, "upstream_failed"),
            (404, "upstream_failed"),
            (500, "upstream_failed"),
            // An answer without any request count.
            (200, "decode_failed"),
        ] {
            let (result, models) = ark_answers(&[(200, NONE_LEFT), (status, "")]).await;
            let error = result.unwrap_err();
            assert_eq!(error.error_class(), class, "HTTP {status}: {error}");
            assert_eq!(models.len(), 2, "HTTP {status}");
        }
    }

    /// The probe is a model request, so its answer is used for 15 minutes, with
    /// the time it was asked at. That also holds for an answer without a quota.
    #[tokio::test]
    async fn an_answered_probe_is_not_repeated_for_fifteen_minutes() {
        use tokio::{io::AsyncWriteExt, net::TcpListener};

        let some_left = NONE_LEFT.replace("requests: 0", "requests: 750");
        for headers in [some_left, String::new()] {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let mut provider = DoubaoProvider::new();
            provider.ark_url = format!("http://{}/", listener.local_addr().unwrap());
            let probes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = std::sync::Arc::clone(&probes);
            let server = tokio::spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    crate::loopback::read_request(&mut stream).await;
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let response = format!(
                        "HTTP/1.1 200 OK\r\n{headers}content-length: 0\r\nconnection: close\r\n\r\n"
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
            });
            let sent = || probes.load(std::sync::atomic::Ordering::SeqCst);
            let ask = |key: &str| provider.fetch_usage(Credentials::ArkKey(key.to_string()));
            let age = |minutes: i64| {
                let mut held = provider.ark_answer.lock().unwrap();
                held.as_mut().unwrap().asked_at -= chrono::Duration::minutes(minutes);
            };

            let first = ask("fixture-key").await;
            assert_eq!(sent(), 1);
            age(14);
            let second = ask("fixture-key").await;
            assert_eq!(sent(), 1, "the answer is 14 minutes old");
            match (first, second) {
                (Ok((first, asked)), Ok((second, again))) => {
                    assert_eq!(first, second);
                    // It keeps the time of its request, here set back by 14 minutes.
                    assert!(asked - again > chrono::Duration::minutes(13));
                }
                (Err(first), Err(second)) => {
                    assert_eq!(first.error_class(), "decode_failed");
                    assert_eq!(second.error_class(), "decode_failed");
                }
                other => panic!("{other:?}"),
            }
            age(1);
            let _ = ask("fixture-key").await;
            assert_eq!(sent(), 2, "the answer is 15 minutes old");
            let _ = ask("another-key").await;
            assert_eq!(sent(), 3, "another key has its own quota");
            server.abort();
        }
    }

    /// An Ark key provider whose nth probe gets the nth of these answers, or the last
    /// one. `None` closes the connection. With it comes the count of probes.
    async fn answered_by(
        answers: Vec<Option<(u16, String)>>,
    ) -> (
        DoubaoProvider,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mut provider = DoubaoProvider::new();
        provider.ark_url = format!("http://{}/", listener.local_addr().unwrap());
        let probes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&probes);
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                crate::loopback::read_request(&mut stream).await;
                let probe = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let answer = answers.get(probe).or(answers.last()).unwrap();
                let Some((status, headers)) = answer else {
                    continue;
                };
                let response = format!(
                    "HTTP/1.1 {status} Status\r\n{headers}\
                     content-length: 0\r\nconnection: close\r\n\r\n"
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        (provider, probes, server)
    }

    #[tokio::test]
    async fn a_used_up_quota_is_not_held_beyond_its_stated_reset() {
        // The minutes after which it still holds, and one more ends that. The
        // shortest hold is a minute, however soon the reset is.
        for (reset, holds_at) in [("300s", 4), ("5s", 0), ("86400s", 14)] {
            let refusal = format!("{NONE_LEFT}x-ratelimit-reset-requests: {reset}\r\n");
            let (provider, probes, server) = answered_by(vec![Some((429, refusal))]).await;
            let sent = || probes.load(std::sync::atomic::Ordering::SeqCst);
            let ask = || provider.fetch_usage(Credentials::ArkKey("fixture-key".to_string()));
            let age = |minutes: i64| {
                let mut held = provider.ark_answer.lock().unwrap();
                held.as_mut().unwrap().asked_at -= chrono::Duration::minutes(minutes);
            };
            let (usage, _) = ask().await.unwrap();
            assert_eq!(usage.primary.unwrap().used_percent, 100.0, "{reset}");
            age(holds_at);
            ask().await.unwrap();
            assert_eq!(sent(), 1, "{reset}");
            age(1);
            ask().await.unwrap();
            assert_eq!(sent(), 2, "{reset}");
            server.abort();
        }
    }

    /// Nothing is known then, so the next poll asks again.
    #[tokio::test]
    async fn a_second_question_without_an_answer_is_not_held() {
        let none_left = Some((200, NONE_LEFT.to_string()));
        let (provider, probes, server) =
            answered_by(vec![none_left.clone(), None, none_left]).await;
        let ask = || provider.fetch_usage(Credentials::ArkKey("fixture-key".to_string()));
        let lost = ask().await.unwrap_err();
        assert_eq!(lost.error_class(), "upstream_failed");
        assert_eq!(probes.load(std::sync::atomic::Ordering::SeqCst), 2);
        let answered = ask().await.unwrap_err();
        assert_eq!(answered.error_class(), "no_quota_reported");
        assert_eq!(probes.load(std::sync::atomic::Ordering::SeqCst), 4);
        server.abort();
    }

    #[tokio::test]
    async fn the_recheck_asks_the_model_that_answered() {
        let (_, models) = ark_answers(&[(404, ""), (200, NONE_LEFT), (429, "")]).await;
        assert_eq!(
            models,
            [
                "ark-code-latest",
                "doubao-1.5-pro-32k",
                "doubao-1.5-pro-32k"
            ]
        );
    }

    #[tokio::test]
    async fn a_refusal_or_a_count_above_zero_takes_one_probe() {
        let one_left = NONE_LEFT.replace("requests: 0", "requests: 1");
        for (status, headers, used) in [(429, NONE_LEFT, 100.0), (200, &one_left, 99.9)] {
            let (result, models) = ark_answers(&[(status, headers)]).await;
            assert_eq!(result.unwrap().primary.unwrap().used_percent, used);
            assert_eq!(models.len(), 1);
        }
    }

    #[test]
    fn half_a_signing_pair_is_unusable_and_names_the_missing_half() {
        const VALUE: &str = "fixture-value";
        let read = |set: &[&str]| {
            configured_credentials(|name| {
                set.contains(&name)
                    .then(|| VALUE.into())
                    // An empty variable counts as one that is not set.
                    .or_else(|| (!set.is_empty()).then(|| " ".into()))
            })
        };
        for (present, missing) in [
            (ACCESS_KEY_ID_ENV, SECRET_ACCESS_KEY_ENV),
            (SECRET_ACCESS_KEY_ENV, ACCESS_KEY_ID_ENV),
        ] {
            for name in present {
                let error = read(&[name]).err().unwrap();
                assert_eq!(error.error_class(), "credential_unusable", "{name}");
                let message = error.to_string();
                assert!(message.contains(missing[0]), "{message}");
                assert!(!message.contains(VALUE), "{message}");
                assert!(message.chars().count() <= 100, "{message}");

                // An Ark key works alone, whatever stands beside it.
                assert!(matches!(
                    read(&[name, "ARK_API_KEY"]),
                    Ok(Credentials::ArkKey(key)) if key == VALUE
                ));
            }
        }
        assert!(matches!(
            read(&["VOLCENGINE_ACCESS_KEY", "VOLC_SECRETKEY", "ARK_API_KEY"]),
            Ok(Credentials::SigningPair(_, Some(_)))
        ));
        // A region is a setting, not half of a credential.
        for set in [&[][..], &["VOLCENGINE_REGION"][..]] {
            assert_eq!(read(set).err().unwrap().error_class(), "credential_absent");
        }
    }

    #[test]
    fn a_changed_type_in_an_unread_coding_plan_field_costs_nothing() {
        let payload = br#"{"Result":{"Status":1,"UpdateTimestamp":"2026-06-22T12:00:00Z",
            "QuotaUsage":[{"Level":"weekly","Percent":10.0}]}}"#;
        let usage = normalize_coding_plan_usage(payload).unwrap();
        assert_eq!(usage.secondary.unwrap().used_percent, 10.0);
    }

    // CodexBar v0.88.2 `Tests/CodexBarTests/DoubaoUsageFetcherTests.swift`,
    // `DoubaoAgentPlanUsageTests`: `codingPlanBody`, the reclaimed reply, and the
    // body its first test calls a real reply for a "medium" account.
    const CODING: &str = r#"{"Result":{"Status":"Running","UpdateTimestamp":1782226444,
        "QuotaUsage":[
          {"Level":"session","Percent":12.5,"ResetTimestamp":1782226478},
          {"Level":"weekly","Percent":25,"ResetTimestamp":1782662400},
          {"Level":"monthly","Percent":50,"ResetTimestamp":1782403199}]}}"#;
    const RECLAIMED: &str = r#"{"Result":{"Status":"Reclaimed","UpdateTimestamp":1785322689}}"#;
    const AGENT: &str = r#"{"Result":{"PlanType":"medium",
        "AFPFiveHour":{"Quota":10000,"Used":0,"ResetTime":-1},
        "AFPWeekly":{"Quota":35000,"Used":8750,"ResetTime":1785686400000},
        "AFPMonthly":{"Quota":100000,"Used":25000,"ResetTime":1787846399000},
        "AFPDaily":{"Quota":50000,"Used":0,"ResetTime":1785340800000}}}"#;
    const ACCESS_DENIED: &str =
        r#"{"ResponseMetadata":{"Error":{"Code":"AccessDenied","Message":"not authorized"}}}"#;

    fn agent_window(
        kind: &str,
        minutes: i64,
        used: f64,
        total: f64,
        percent: f64,
        reset: Option<&str>,
    ) -> RateWindow {
        RateWindow {
            window_kind: Some(kind.to_string()),
            used_percent: percent,
            raw_used_percent: None,
            resets_at: reset.map(str::to_string),
            window_minutes: Some(minutes),
            used_count: Some(used),
            total_count: Some(total),
            regeneration: None,
            breakdown: None,
            model_scope: None,
        }
    }

    /// The windows of [`AGENT`]: a -1 is no reset, and the others are milliseconds.
    fn agent_windows() -> [RateWindow; 3] {
        [
            agent_window("five_hour", 300, 0.0, 10_000.0, 0.0, None),
            agent_window(
                "weekly",
                10_080,
                8_750.0,
                35_000.0,
                25.0,
                Some("2026-08-02T16:00:00Z"),
            ),
            agent_window(
                "monthly",
                43_200,
                25_000.0,
                100_000.0,
                25.0,
                Some("2026-08-27T15:59:59Z"),
            ),
        ]
    }

    /// One poll with a signing pair. Neither plan is answered before both were
    /// asked, so a poll that asks one after the other times out here. Returns the
    /// result and whether the Ark key was used.
    async fn plan_poll(
        coding: (u16, &str),
        agent: (u16, &str),
        api_key: Option<&str>,
    ) -> (Result<Usage, FetchError>, bool) {
        use tokio::{io::AsyncWriteExt, net::TcpListener};

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut provider = DoubaoProvider::new();
        provider.ark_url = format!("{base}/ark");
        provider.coding_plan_url = format!("{base}/?Action=GetCodingPlanUsage&Version=2024-01-01");
        provider.agent_plan_url = format!("{base}/?Action=GetAFPUsage&Version=2024-01-01");
        let pair = SigningCredentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "test-secret-key".to_string(),
            region: "cn-beijing".to_string(),
        };
        let credentials = Credentials::SigningPair(pair, api_key.map(str::to_string));

        let mut ark_asked = false;
        let server = async {
            let mut asked = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = crate::loopback::read_request(&mut stream).await;
                assert!(request.starts_with("POST /?Action="), "{request}");
                assert!(
                    request.contains("SignedHeaders=content-type;host;x-content-sha256;x-date"),
                    "{request}"
                );
                let answer = if request.contains("Action=GetAFPUsage&Version=2024-01-01") {
                    agent
                } else {
                    coding
                };
                asked.push((stream, answer));
            }
            for (mut stream, (status, body)) in asked {
                let response = format!(
                    "HTTP/1.1 {status} Status\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = crate::loopback::read_request(&mut stream).await;
            assert!(request.starts_with("POST /ark "), "{request}");
            ark_asked = true;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nx-ratelimit-limit-requests: 100\r\n\
                      x-ratelimit-remaining-requests: 60\r\n\
                      content-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            std::future::pending::<()>().await;
        };
        let result = tokio::select! {
            result = tokio::time::timeout(
                Duration::from_secs(5),
                provider.fetch_usage(credentials),
            ) => result.expect("both plans must be asked at the same time"),
            () = server => unreachable!("the server never finishes"),
        };
        (result.map(|(usage, _)| usage), ark_asked)
    }

    #[tokio::test]
    async fn an_agent_plan_alone_takes_the_usual_slots() {
        for coding in [RECLAIMED, r#"{"Result":{"Status":"x","QuotaUsage":[]}}"#] {
            let (result, _) = plan_poll((200, coding), (200, AGENT), None).await;
            let [session, weekly, monthly] = agent_windows();
            assert_eq!(
                result.unwrap(),
                Usage {
                    unmetered_pools: None,
                    primary: Some(session),
                    secondary: Some(weekly),
                    tertiary: Some(monthly),
                    extra_rate_windows: None,
                },
                "{coding}"
            );
        }
    }

    #[tokio::test]
    async fn an_agent_plan_beside_a_coding_plan_becomes_named_extras() {
        let (result, _) = plan_poll((200, CODING), (200, AGENT), None).await;
        let mut usage = result.unwrap();
        let extras = usage.extra_rate_windows.take().unwrap();
        assert_eq!(
            usage,
            normalize_coding_plan_usage(CODING.as_bytes()).unwrap(),
            "the Coding Plan's figures stay its own"
        );
        let named: Vec<_> = extras
            .into_iter()
            .map(|extra| {
                (
                    extra.id.unwrap(),
                    extra.title.unwrap(),
                    extra.window.unwrap(),
                )
            })
            .collect();
        let [session, weekly, monthly] = agent_windows();
        assert_eq!(
            named,
            [
                ("agent-5h", "Agent Plan, 5 hours", session),
                ("agent-weekly", "Agent Plan, week", weekly),
                ("agent-monthly", "Agent Plan, month", monthly),
            ]
            .map(|(id, title, window)| (id.to_string(), title.to_string(), window))
        );
    }

    #[tokio::test]
    async fn an_account_without_an_agent_plan_keeps_its_coding_plan() {
        for agent in [(403, ACCESS_DENIED), (404, "{}"), (200, r#"{"Result":{}}"#)] {
            let (result, ark) = plan_poll((200, CODING), agent, Some("fixture-key")).await;
            assert_eq!(
                result.unwrap(),
                normalize_coding_plan_usage(CODING.as_bytes()).unwrap(),
                "{agent:?}"
            );
            assert!(!ark, "{agent:?}");
        }
    }

    #[tokio::test]
    async fn without_an_active_plan_the_ark_key_is_used_or_no_quota_reported() {
        let (result, ark) = plan_poll((200, RECLAIMED), (403, ACCESS_DENIED), None).await;
        assert_eq!(result.unwrap_err().error_class(), "no_quota_reported");
        assert!(!ark);

        let (result, ark) = plan_poll((200, RECLAIMED), (404, "{}"), Some("fixture-key")).await;
        assert_eq!(result.unwrap().primary.unwrap().used_percent, 40.0);
        assert!(ark);
    }

    /// Half of the account's limits must not look like all of them, with an Ark key
    /// or without.
    #[tokio::test]
    async fn one_failing_plan_beside_a_readable_one_is_a_failure() {
        for (coding, agent, class) in [
            ((200, CODING), (500, "{}"), "upstream_failed"),
            ((200, CODING), (429, "{}"), "upstream_failed"),
            ((200, RECLAIMED), (503, "{}"), "upstream_failed"),
            ((500, "{}"), (200, AGENT), "upstream_failed"),
            ((200, CODING), (200, r#"{"Result":null}"#), "decode_failed"),
            ((200, r#"{"Result":{}}"#), (200, AGENT), "decode_failed"),
        ] {
            for api_key in [None, Some("fixture-key")] {
                let (result, ark) = plan_poll(coding, agent, api_key).await;
                let error = result.unwrap_err();
                assert_eq!(error.error_class(), class, "{coding:?} {agent:?}");
                assert!(!ark, "{coding:?} {agent:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_refused_pair_or_an_unread_lone_plan_still_uses_the_ark_key() {
        for (coding, agent, class) in [
            ((401, "{}"), (401, "{}"), "credential_rejected"),
            ((200, CODING), (401, "{}"), "credential_rejected"),
            ((500, "{}"), (403, ACCESS_DENIED), "upstream_failed"),
            ((500, "{}"), (500, "{}"), "upstream_failed"),
        ] {
            let (result, ark) = plan_poll(coding, agent, None).await;
            assert_eq!(result.unwrap_err().error_class(), class);
            assert!(!ark);
            let (result, ark) = plan_poll(coding, agent, Some("fixture-key")).await;
            assert_eq!(result.unwrap().primary.unwrap().used_percent, 40.0);
            assert!(ark);
        }
    }

    /// A plan that starts or ends changes which plan the slots hold. That is not
    /// quota coming back. A decrease of the same plan still is.
    #[test]
    fn a_plan_that_starts_or_ends_is_not_a_quota_drop() {
        use crate::quota_drop::{detect, DropObservation};
        use crate::refresh::{Incarnation, ProviderSlot};

        let plans = |coding: bool, agent_weekly_used: &str| {
            let coding = normalize_coding_plan(CODING.as_bytes())
                .unwrap()
                .filter(|_| coding);
            let agent = AGENT.replace("8750", agent_weekly_used);
            combine_plans(coding, normalize_agent_plan(agent.as_bytes()).unwrap()).unwrap()
        };
        let drops = |before: Usage, after: Usage| {
            let now = std::time::Instant::now();
            let mut slot = ProviderSlot::due_now(now, Incarnation::from_counter(1));
            slot.entry = Some(ProviderUsage::healthy(PROVIDER_NAME, None, "api", before));
            slot.last_success_at = Some(now);
            let base = Duration::from_secs(60);
            matches!(
                detect(&slot, &after, Some(Utc::now()), false, now, base),
                DropObservation::Drop(_)
            )
        };

        // The Agent Plan's week is at 80% throughout, the Coding Plan's at 25%.
        assert!(!drops(plans(false, "28000"), plans(true, "28000")));
        assert!(!drops(plans(true, "28000"), plans(false, "28000")));
        for coding in [false, true] {
            assert!(drops(plans(coding, "28000"), plans(coding, "8750")));
        }
    }

    #[test]
    fn an_agent_quota_that_is_absent_or_not_positive_is_no_window() {
        for quota in [r#""Quota":0,"#, r#""Quota":-1,"#, r#""Quota":null,"#, ""] {
            let body = AGENT.replace(r#""Quota":10000,"#, quota);
            let plan = normalize_agent_plan(body.as_bytes()).unwrap().unwrap();
            assert_eq!(plan.session, None, "{quota}");
            assert!(plan.weekly.is_some() && plan.monthly.is_some());

            let body = format!(r#"{{"Result":{{"AFPWeekly":{{{quota}"Used":0}}}}}}"#);
            assert!(
                normalize_agent_plan(body.as_bytes()).unwrap().is_none(),
                "no allowance at all is no plan: {quota}"
            );
        }
    }

    #[test]
    fn unknown_agent_use_is_never_a_figure() {
        for used in [r#""Used":-1,"#, r#""Used":null,"#, ""] {
            let body = AGENT.replace(r#""Used":8750,"#, used);
            let error = normalize_agent_plan(body.as_bytes()).err().unwrap();
            assert_eq!(error.error_class(), "decode_failed", "{used}");
        }
    }

    #[test]
    fn agent_counts_are_whole_and_overuse_stays_at_a_hundred_percent() {
        let weekly = |used: &str| {
            let body = AGENT.replace("8750", used);
            normalize_agent_plan(body.as_bytes())
                .unwrap()
                .unwrap()
                .weekly
                .unwrap()
        };
        let window = weekly("17.5");
        assert_eq!(window.used_percent, 0.05);
        assert_eq!(
            (window.used_count, window.total_count),
            (None, Some(35_000.0))
        );
        let window = weekly("70000");
        assert_eq!(window.used_percent, 100.0);
        assert_eq!(window.used_count, Some(70_000.0));
    }

    /// The expected value was computed apart from this code, with Python's `hmac`.
    #[test]
    fn the_signature_covers_the_agent_plan_action() {
        let credentials = SigningCredentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "test-secret-key".to_string(),
            region: "cn-beijing".to_string(),
        };
        let date = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let signed = sign_request(AGENT_PLAN_API_URL, &credentials, date, b"").unwrap();
        assert_eq!(signed.host, "open.volcengineapi.com");
        assert_eq!(
            signed.authorization.rsplit_once("Signature=").unwrap().1,
            "b4336b6cb0349893f565b25d40c2a16569ae98e5741c72d6b7fce3371048b9c9"
        );
    }
}
