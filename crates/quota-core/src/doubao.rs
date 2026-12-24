//! Doubao usage fetcher — signed Coding Plan credentials with an Ark API-key fallback.
//!
//! Coding Plan sends an empty `POST` to Volcengine's `GetCodingPlanUsage` action and
//! signs `content-type;host;x-content-sha256;x-date` with Volcengine's HMAC-SHA256
//! scheme. If those credentials are absent or the request fails, the existing Ark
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
//! The Ark fallback endpoint, body, Bearer auth, header parsing, and reset formats
//! are sourced from CodexBar v0.88.0 (`DoubaoUsageFetcher.swift`, `probe` and
//! `parseResetTime`), including which headers are enough to publish a window. Ark's
//! request-rate pool maps to `primary` with no known `window_minutes`.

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
    model::{ProviderUsage, RateWindow, Usage},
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
const CODING_PLAN_CONTENT_TYPE: &str = "application/x-www-form-urlencoded; charset=utf-8";
const SIGNING_ALGORITHM: &str = "HMAC-SHA256";
const SIGNING_SERVICE: &str = "ark";
const SIGNING_TERMINATOR: &str = "request";
const SIGNED_HEADERS: &str = "content-type;host;x-content-sha256;x-date";
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

type HmacSha256 = Hmac<Sha256>;

/// The Coding Plan alias follows the account's configured model as model IDs retire.
/// CodexBar v0.86.0 (`DoubaoUsageFetcher.swift`) probes only the alias; keep two
/// fallbacks for accounts whose plan does not serve it.
const PROBE_MODELS: &[&str] = &["ark-code-latest", "doubao-1.5-pro-32k", "doubao-lite-32k"];

#[derive(Debug)]
struct CodingPlanCredentials {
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
struct CodingPlanUsageResponse {
    #[serde(rename = "Result")]
    result: CodingPlanResult,
}

#[derive(Debug, Deserialize)]
struct CodingPlanResult {
    #[serde(rename = "QuotaUsage")]
    quota_usage: Vec<CodingPlanQuota>,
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

/// What this host's environment configures for Doubao.
enum Credentials {
    /// A complete signing pair, with the Ark key to use when its request fails.
    CodingPlan(CodingPlanCredentials, Option<String>),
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

/// Normalize a CodexBar-shaped Coding Plan response into session, weekly, and monthly
/// windows (`DoubaoUsageFetcher.swift:99-127,250-267,517-546`).
fn normalize_coding_plan_usage(body: &[u8]) -> Result<Usage, FetchError> {
    let response: CodingPlanUsageResponse =
        serde_json::from_slice(body).map_err(|error| FetchError::Decode(error.to_string()))?;
    let quotas = &response.result.quota_usage;

    Ok(Usage {
        unmetered_pools: None,
        primary: coding_plan_window(quotas, &["session", "5-hour", "five_hour"], 300),
        secondary: coding_plan_window(quotas, &["weekly", "week"], 10_080),
        tertiary: coding_plan_window(quotas, &["monthly", "month"], 43_200),
        extra_rate_windows: None,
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
            let pair = CodingPlanCredentials {
                access_key_id,
                secret_access_key,
                region: first(REGION_ENV).unwrap_or_else(|| DEFAULT_REGION.to_string()),
            };
            return Ok(Credentials::CodingPlan(pair, api_key));
        }
        (Some(_), None) => Some(("secret access key", SECRET_ACCESS_KEY_ENV)),
        (None, Some(_)) => Some(("access key id", ACCESS_KEY_ID_ENV)),
        (None, None) => None,
    };
    if let Some(api_key) = api_key {
        return Ok(Credentials::ArkKey(api_key));
    }
    // Both messages name the variables rather than describing them. This
    // provider accepts two different credential schemes under many names, so
    // "no complete credentials found" leaves a reader with nothing to act on
    // and no way to learn which spelling this build reads.
    //
    // Interpolated from the constants, so a name added or removed cannot leave
    // the message describing a set that no longer exists.
    Err(match missing_half {
        Some((half, names)) => FetchError::CredentialUnusable(format!(
            "the Volcengine signing pair has no {half}: set one of {names:?}"
        )),
        None => FetchError::NoSession(format!(
            "no Doubao credentials: set one of {API_KEY_ENV:?}, or a \
             Volcengine signing pair from {ACCESS_KEY_ID_ENV:?} and \
             {SECRET_ACCESS_KEY_ENV:?}"
        )),
    })
}

/// Build Volcengine V4 headers using the canonical request, credential scope, and
/// four-step signing-key derivation from `DoubaoVolcengineSigner.swift:30,41-102`.
fn sign_coding_plan_request(
    credentials: &CodingPlanCredentials,
    date: DateTime<Utc>,
    body: &[u8],
) -> Result<SignedRequestHeaders, FetchError> {
    let url = Url::parse(CODING_PLAN_API_URL)
        .map_err(|error| FetchError::Decode(format!("invalid Coding Plan URL: {error}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| FetchError::Decode("Coding Plan URL has no host".to_string()))?;
    let timestamp = date.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = date.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(body);
    let canonical_request = [
        "POST".to_string(),
        percent_encode(url.path(), false),
        canonical_query_string(&url),
        format!("content-type:{CODING_PLAN_CONTENT_TYPE}"),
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
        content_type: CODING_PLAN_CONTENT_TYPE.to_string(),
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

async fn fetch_coding_plan_usage(
    client: &reqwest::Client,
    credentials: &CodingPlanCredentials,
) -> Result<Usage, FetchError> {
    let body = Vec::new();
    let signed = sign_coding_plan_request(credentials, Utc::now(), &body)?;
    let response_body = JsonRequest::post(CODING_PLAN_API_URL, body)
        .header(Header::new("Accept", "application/json"))
        .header(Header::new("Content-Type", signed.content_type))
        .header(Header::new("Host", signed.host))
        .header(Header::new("X-Date", signed.x_date))
        .header(Header::new("X-Content-Sha256", signed.x_content_sha256))
        .header(Header::new("Authorization", signed.authorization))
        .timeout(PROBE_TIMEOUT)
        .send(client)
        .await?;
    normalize_coding_plan_usage(&response_body)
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

pub struct DoubaoProvider {
    http: reqwest::Client,
}

impl DoubaoProvider {
    pub fn new() -> Self {
        Self {
            http: crate::http::provider_client(),
        }
    }

    async fn fetch_ark_usage(&self, api_url: &str, api_key: &str) -> Result<Usage, FetchError> {
        let mut last_error: Option<FetchError> = None;
        for model in PROBE_MODELS {
            match probe_model(&self.http, api_url, api_key, model).await {
                Ok(response) => {
                    let headers = headers_to_snapshot(&response);
                    if response.status == 200 && headers.states_none_left() {
                        return self
                            .recheck_none_left(api_url, api_key, model, &headers)
                            .await;
                    }
                    return normalize_usage(&headers, response.status);
                }
                Err(err) => {
                    if let FetchError::Upstream(ref msg) = err {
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

    /// Ask the same model once more after an HTTP 200 that stated nothing left.
    ///
    /// For some accounts Ark sends a remaining count of 0 with every answer and
    /// never limits them (CodexBar v0.33.0, `a31709838`). Only a refusal shows that
    /// the limit is really used up. Publishing 100% without one would make a router
    /// avoid a working account.
    async fn recheck_none_left(
        &self,
        api_url: &str,
        api_key: &str,
        model: &str,
        first: &DoubaoHeaderSnapshot,
    ) -> Result<Usage, FetchError> {
        let response = probe_model(&self.http, api_url, api_key, model).await?;
        let second = headers_to_snapshot(&response);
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
        let result: Result<ProviderUsage, FetchError> = async {
            let usage = match configured_credentials(|key| std::env::var_os(key))? {
                // Prefer Coding Plan because it reports usage directly. If its signed
                // request fails, an available Ark API key can still recover usage.
                Credentials::CodingPlan(pair, api_key) => {
                    match (fetch_coding_plan_usage(&self.http, &pair).await, api_key) {
                        (Err(_), Some(api_key)) => self.fetch_ark_usage(API_URL, &api_key).await?,
                        (result, _) => result?,
                    }
                }
                Credentials::ArkKey(api_key) => self.fetch_ark_usage(API_URL, &api_key).await?,
            };
            Ok(ProviderUsage::healthy(PROVIDER_NAME, None, "api", usage))
        }
        .await;
        FetchAttempt::from_provider_usage(result)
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
        let credentials = CodingPlanCredentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "test-secret-key".to_string(),
            region: "cn-beijing".to_string(),
        };
        let date = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let signed = sign_coding_plan_request(&credentials, date, b"").unwrap();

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
                assert!(message.contains(&format!("{missing:?}")), "{message}");
                assert!(!message.contains(VALUE), "{message}");

                // An Ark key works alone, whatever stands beside it.
                assert!(matches!(
                    read(&[name, "ARK_API_KEY"]),
                    Ok(Credentials::ArkKey(key)) if key == VALUE
                ));
            }
        }
        assert!(matches!(
            read(&["VOLCENGINE_ACCESS_KEY", "VOLC_SECRETKEY", "ARK_API_KEY"]),
            Ok(Credentials::CodingPlan(_, Some(_)))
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
}
