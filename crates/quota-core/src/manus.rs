//! Manus usage fetcher — headless session from environment variables.
//!
//! Connect/JSON-RPC style POST to `GetAvailableCredits` with a Bearer session token.
//! Maps the refilling refresh allotment (not pro-monthly — that window has no reset in
//! source) to a single `primary` [`RateWindow`].
//!
//! Credential (first non-empty wins, faithful to CodexBar `ManusSettingsReader.swift:5-14`):
//! `MANUS_SESSION_TOKEN`, `MANUS_SESSION_ID`, `MANUS_COOKIE` (extracts `session_id` from
//! a cookie header when present). No browser cookie import.
//!
//! VERIFICATION: fixture-verified (CodexBar-sourced), NOT live-verified — no Manus session
//! was available. Endpoint, headers, `{}` body, envelope parsing, and refresh-window math
//! are ported from CodexBar `Sources/CodexBarCore/Providers/Manus/ManusUsageFetcher.swift`
//! (request `73-104`, response `7-17`, `129-160`, refresh window guard `177-190` in
//! `toUsageSnapshot`). `proMonthlyCredits` is intentionally omitted (`resetsAt: nil` at
//! `165-175`). Rides the shared `http.rs` transport.
//!
//! `ManusUsageFetcher.swift` exists up to CodexBar v0.65.0 and NO LONGER EXISTS
//! under `Sources/` from v0.66.0: upstream made its bundled plugin,
//! `Sources/CodexBarCore/Resources/Plugins/manus.js`, the fetch path, and kept the
//! old fetcher only as a test reference (`Tests/CodexBarTests/ManusReference.swift`).
//! Read the fetcher citations in this module at v0.65.0 or earlier; the plugin is
//! where to look for later changes. `ManusSettingsReader.swift` is still present.
//! (Recorded for `scripts/parity-citations.py`, which reports a cited file that is
//! gone at the current anchor until its module says what replaced it.)

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;

use crate::provider::{CredentialHandle, FetchAttempt};
use crate::{
    env,
    http::{Header, HttpResponse, JsonRequest},
    model::{ProviderUsage, RateWindow, Usage},
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "manus";
const SESSION_TOKEN_ENV: &[&str] = &["MANUS_SESSION_TOKEN", "MANUS_SESSION_ID", "MANUS_COOKIE"];
const CREDITS_URL: &str = "https://api.manus.im/user.v1.UserService/GetAvailableCredits";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36";

const EXPECTED_CREDITS_KEYS: &[&str] = &[
    "totalCredits",
    "freeCredits",
    "periodicCredits",
    "addonCredits",
    "refreshCredits",
    "maxRefreshCredits",
    "proMonthlyCredits",
    "eventCredits",
];

/// Parsed credits payload (fields we normalize).
#[derive(Debug, Default)]
struct ManusCreditsResponse {
    refresh_credits: f64,
    max_refresh_credits: f64,
    next_refresh_time: Option<String>,
    refresh_interval: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ManusCreditsEnvelope {
    data: Option<Value>,
    result: Option<Value>,
    response: Option<Value>,
    #[serde(rename = "availableCredits")]
    available_credits: Option<Value>,
}

/// Resolve the bearer token from the env list. The first variable that holds one wins;
/// an unset or unusable variable leaves the choice to the next. `MANUS_COOKIE` values
/// extract `session_id` when the value looks like a cookie header (CodexBar
/// `ManusCookieHeader`).
fn resolve_session_token(lookup: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<String> {
    SESSION_TOKEN_ENV.iter().find_map(|name| {
        env::first_env_from(&[name], &lookup).and_then(|raw| token_from_env_value(&raw))
    })
}

/// Whether an HTTP 200 answer is a web page instead of the JSON that was asked for.
///
/// Manus answers an ended session with its sign-in page and HTTP 200 (CodexBar v0.88.3
/// `Sources/CodexBarCore/Resources/Plugins/manus.js`).
fn is_sign_in_page(response: &HttpResponse) -> bool {
    let starts_with = |text: &str, prefix: &str| {
        text.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    if response
        .header("content-type")
        .is_some_and(|kind| starts_with(kind.trim_start(), "text/html"))
    {
        return true;
    }
    let body = String::from_utf8_lossy(&response.body);
    let body = body.trim_start();
    starts_with(body, "<!doctype html") || starts_with(body, "<html")
}

fn cleaned_env(raw: &str) -> Option<String> {
    crate::text::strip_wrapping_quotes(raw)
}

fn token_from_env_value(raw: &str) -> Option<String> {
    let raw = cleaned_env(raw)?;
    if !raw.contains('=') && !raw.contains(';') {
        return Some(raw);
    }
    for part in raw.split(';') {
        let part = part.trim();
        if let Some((name, value)) = part.split_once('=') {
            if name.trim().eq_ignore_ascii_case("session_id") {
                let token = value.trim();
                if !token.is_empty() {
                    return Some(token.to_string());
                }
            }
        }
    }
    None
}

fn lossy_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn flexible_date_iso(value: &Value) -> Option<String> {
    if let Some(n) = value.as_f64() {
        let secs = if n > 1_000_000_000_000.0 {
            (n / 1000.0) as i64
        } else if n > 1_000_000_000.0 {
            n as i64
        } else {
            return None;
        };
        return env::epoch_to_iso8601(secs);
    }
    let s = value.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(
            dt.with_timezone(&chrono::Utc)
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
        );
    }
    None
}

fn object_has_credits_field(obj: &serde_json::Map<String, Value>) -> bool {
    EXPECTED_CREDITS_KEYS
        .iter()
        .any(|key| obj.contains_key(*key))
}

fn parse_credits_object(obj: &serde_json::Map<String, Value>) -> ManusCreditsResponse {
    let get = |key: &str| obj.get(key).and_then(lossy_f64).unwrap_or(0.0);
    ManusCreditsResponse {
        refresh_credits: get("refreshCredits"),
        max_refresh_credits: get("maxRefreshCredits"),
        next_refresh_time: obj.get("nextRefreshTime").and_then(flexible_date_iso),
        refresh_interval: obj
            .get("refreshInterval")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    }
}

fn parse_credits_value(value: &Value) -> Option<ManusCreditsResponse> {
    let obj = value.as_object()?;
    if !object_has_credits_field(obj) {
        return None;
    }
    Some(parse_credits_object(obj))
}

/// Decode credits from raw JSON (envelope-first, then direct), faithful to CodexBar
/// `parseResponse`.
fn decode_credits(body: &[u8]) -> Result<ManusCreditsResponse, FetchError> {
    let root: Value = serde_json::from_slice(body)
        .map_err(|e| FetchError::Decode(format!("manus response not JSON: {e}")))?;

    if let Ok(envelope) = serde_json::from_value::<ManusCreditsEnvelope>(root.clone()) {
        for nested in [
            envelope.data,
            envelope.result,
            envelope.response,
            envelope.available_credits,
        ]
        .into_iter()
        .flatten()
        {
            if let Some(parsed) = parse_credits_value(&nested) {
                return Ok(parsed);
            }
        }
    }

    parse_credits_value(&root)
        .ok_or_else(|| FetchError::Decode("manus: response missing expected credits fields".into()))
}

/// Map refresh allotment to [`Usage`]. Pure — unit-testable.
///
/// Guard from CodexBar `ManusUsageFetcher.swift:177-190`: emit `primary` only when
/// `maxRefreshCredits > 0` and `nextRefreshTime` is present; `used_percent` is
/// `(maxRefreshCredits - refreshCredits) / maxRefreshCredits * 100` clamped 0..100.
/// Skips `proMonthlyCredits` (no reset in source at `165-175`).
pub fn normalize_usage(body: &[u8]) -> Result<Usage, FetchError> {
    let response = decode_credits(body)?;

    // ManusUsageFetcher.swift:177-190 — refilling refresh window only when cap and reset exist.
    let primary = if response.max_refresh_credits > 0.0 {
        let resets_at = match response.next_refresh_time.as_deref() {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => {
                return Err(FetchError::Decode("manus: no refilling window".into()));
            }
        };
        let used_percent = ((response.max_refresh_credits - response.refresh_credits)
            / response.max_refresh_credits
            * 100.0)
            .clamp(0.0, 100.0);
        Some(RateWindow {
            window_kind: match response
                .refresh_interval
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "hourly" => Some(cortexkit_provider_usage::window_kind::HOURLY.to_string()),
                "daily" => Some(cortexkit_provider_usage::window_kind::DAILY.to_string()),
                "weekly" => Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
                "monthly" => Some(cortexkit_provider_usage::window_kind::MONTHLY.to_string()),
                _ => None,
            },
            used_percent,
            raw_used_percent: None,
            resets_at: Some(resets_at),
            window_minutes: window_minutes_from_refresh_interval(
                response.refresh_interval.as_deref(),
            ),
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
        })
    } else {
        return Err(FetchError::Decode("manus: no refilling window".into()));
    };

    Ok(Usage {
        unmetered_pools: None,
        primary,
        secondary: None,
        tertiary: None,
        extra_rate_windows: None,
    })
}

/// `refreshInterval` is a free-form label in source (`ManusUsageFetcher.swift:223-234`);
/// only map when it matches a known duration token (e.g. `daily` → 1440 minutes).
fn window_minutes_from_refresh_interval(interval: Option<&str>) -> Option<i64> {
    let text = interval?.trim();
    if text.is_empty() {
        return None;
    }
    let normalized: String = text
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let suffix_multipliers: &[(&str, f64)] = &[
        ("minutes", 1.0),
        ("minute", 1.0),
        ("mins", 1.0),
        ("min", 1.0),
        ("hours", 60.0),
        ("hour", 60.0),
        ("hrs", 60.0),
        ("hr", 60.0),
        ("days", 24.0 * 60.0),
        ("day", 24.0 * 60.0),
        ("daily", 24.0 * 60.0),
        ("weekly", 7.0 * 24.0 * 60.0),
    ];
    for (suffix, multiplier) in suffix_multipliers {
        if normalized == *suffix {
            return Some((1.0 * multiplier).round() as i64);
        }
        if normalized.ends_with(suffix) {
            let prefix = &normalized[..normalized.len() - suffix.len()];
            if let Ok(value) = prefix.parse::<f64>() {
                if value > 0.0 {
                    return Some((value * multiplier).round() as i64);
                }
            }
        }
    }
    None
}

/// The Manus usage provider.
pub struct ManusProvider {
    url: String,
    http: reqwest::Client,
}

impl ManusProvider {
    pub fn new() -> Self {
        Self {
            url: CREDITS_URL.to_string(),
            http: crate::http::provider_client(),
        }
    }

    async fn read(&self, token: &str) -> Result<Usage, FetchError> {
        let response = JsonRequest::post_json(&self.url, b"{}".to_vec())
            .bearer(token)
            .header(Header::new("Origin", "https://manus.im"))
            .header(Header::new("Referer", "https://manus.im/"))
            .header(Header::new("Connect-Protocol-Version", "1"))
            .header(Header::new("User-Agent", USER_AGENT))
            .timeout(REQUEST_TIMEOUT)
            .send_full(&self.http)
            .await?;
        if is_sign_in_page(&response) {
            return Err(FetchError::Unauthorized(
                "manus answered with its sign-in page; the session has ended".to_string(),
            ));
        }
        normalize_usage(&response.body)
    }
}

impl Default for ManusProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl UsageProvider for ManusProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let result: Result<ProviderUsage, FetchError> = async {
            let token = resolve_session_token(|name| std::env::var_os(name)).ok_or_else(|| {
                FetchError::NoSession(format!("none of {SESSION_TOKEN_ENV:?} is set"))
            })?;
            let usage = self.read(&token).await?;
            Ok(ProviderUsage::healthy(PROVIDER_NAME, None, "api", usage))
        }
        .await;
        FetchAttempt::from_provider_usage(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_refresh_allotment_to_primary() {
        let body = br#"{
            "totalCredits": 120,
            "freeCredits": 20,
            "periodicCredits": 80,
            "addonCredits": 10,
            "refreshCredits": 30,
            "maxRefreshCredits": 300,
            "proMonthlyCredits": 100,
            "eventCredits": 10,
            "nextRefreshTime": "2026-04-13T00:00:00Z",
            "refreshInterval": "daily"
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert!((primary.used_percent - 90.0).abs() < 0.01);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-04-13T00:00:00Z"));
        assert_eq!(primary.window_kind.as_deref(), Some("daily"));
        assert_eq!(primary.window_minutes, Some(1440));
        assert!(usage.secondary.is_none());
    }

    #[test]
    fn remaining_refresh_credits_drive_used_percent() {
        let body = br#"{
            "refreshCredits": 5,
            "maxRefreshCredits": 10,
            "nextRefreshTime": "2026-06-01T12:00:00Z"
        }"#;
        let primary = normalize_usage(body).unwrap().primary.unwrap();
        assert!((primary.used_percent - 50.0).abs() < 0.01);
    }

    #[test]
    fn missing_reset_yields_no_refilling_window_error() {
        let body = br#"{
            "refreshCredits": 1,
            "maxRefreshCredits": 10
        }"#;
        let err = normalize_usage(body).unwrap_err();
        assert!(matches!(err, FetchError::Decode(ref m) if m.contains("no refilling window")));
    }

    #[test]
    fn zero_max_refresh_yields_no_refilling_window_error() {
        let body = br#"{
            "refreshCredits": 0,
            "maxRefreshCredits": 0,
            "nextRefreshTime": "2026-04-13T00:00:00Z"
        }"#;
        let err = normalize_usage(body).unwrap_err();
        assert!(matches!(err, FetchError::Decode(ref m) if m.contains("no refilling window")));
    }

    #[test]
    fn garbage_payload_is_decode_error() {
        let body = br#"{"error":"unauthorized","message":"session expired"}"#;
        let err = normalize_usage(body).unwrap_err();
        assert!(
            matches!(&err, FetchError::Decode(m) if m.starts_with("manus")),
            "the message names the provider: {err}"
        );
    }

    #[test]
    fn accepts_wrapped_envelope() {
        let body = br#"{
            "data": {
                "totalCredits": 100,
                "refreshCredits": 5,
                "maxRefreshCredits": 10,
                "nextRefreshTime": "2026-04-13T00:00:00Z"
            }
        }"#;
        let primary = normalize_usage(body).unwrap().primary.unwrap();
        assert!((primary.used_percent - 50.0).abs() < 0.01);
    }

    #[test]
    fn token_from_cookie_header_extracts_session_id() {
        assert_eq!(
            token_from_env_value("foo=bar; session_id=env-cookie-token; baz=qux").as_deref(),
            Some("env-cookie-token")
        );
    }

    #[test]
    fn each_variable_supplies_the_session_when_the_ones_before_it_are_unset() {
        let resolve = |set: &[(&str, &str)]| {
            resolve_session_token(|name| {
                set.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).into())
            })
        };
        assert_eq!(resolve(&[]), None);
        assert_eq!(
            resolve(&[("MANUS_SESSION_ID", "id-token")]).as_deref(),
            Some("id-token")
        );
        assert_eq!(
            resolve(&[("MANUS_COOKIE", "a=b; session_id=cookie-token")]).as_deref(),
            Some("cookie-token")
        );
        // The list order decides between two sessions, and a cookie without a session
        // names none.
        assert_eq!(
            resolve(&[
                ("MANUS_COOKIE", "session_id=cookie-token"),
                ("MANUS_SESSION_TOKEN", "first-token"),
            ])
            .as_deref(),
            Some("first-token")
        );
        assert_eq!(
            resolve(&[
                ("MANUS_SESSION_TOKEN", "theme=dark"),
                ("MANUS_COOKIE", "session_id=cookie-token"),
            ])
            .as_deref(),
            Some("cookie-token")
        );
    }

    /// Page bodies and content types: CodexBar v0.88.3,
    /// Tests/CodexBarTests/ManusPluginTests.swift.
    #[tokio::test]
    async fn only_a_web_page_answer_means_the_session_has_ended() {
        const CREDITS: &str = r#"{"refreshCredits":5,"maxRefreshCredits":10,"nextRefreshTime":"2026-04-13T00:00:00Z"}"#;
        for (status, content_type, body, class) in [
            (
                200,
                "application/json",
                "  <!DOCTYPE html><html>Sign in</html>",
                Some("credential_rejected"),
            ),
            (
                200,
                "text/html; charset=utf-8",
                "Sign in",
                Some("credential_rejected"),
            ),
            (200, "application/json", "not-json", Some("decode_failed")),
            (
                503,
                "text/html",
                "<html>Busy</html>",
                Some("upstream_failed"),
            ),
            (429, "application/json", "{}", Some("upstream_failed")),
            (200, "application/json", CREDITS, None),
        ] {
            use tokio::io::AsyncWriteExt;
            let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let mut provider = ManusProvider::new();
            provider.url = format!("http://{}/credits", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = crate::loopback::read_request(&mut stream).await;
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
                request
            });
            let result = provider.read("session-fixture").await;
            assert_eq!(
                result.as_ref().err().map(FetchError::error_class),
                class,
                "HTTP {status} {content_type}: {result:?}"
            );
            let request = server.await.unwrap();
            assert!(request.starts_with("POST /credits "));
            assert!(request.contains("authorization: Bearer session-fixture"));
        }
    }

    #[test]
    fn sparse_live_shaped_payload_matches_codexbar_fixture() {
        let body = br#"{
          "totalCredits": 2869,
          "freeCredits": 1500,
          "periodicCredits": 1369,
          "proMonthlyCredits": 4000,
          "maxRefreshCredits": 300,
          "nextRefreshTime": "2026-04-13T00:00:00Z",
          "refreshInterval": "daily",
          "userFlag": { "drc16": true }
        }"#;
        let primary = normalize_usage(body).unwrap().primary.unwrap();
        assert!((primary.used_percent - 100.0).abs() < 0.01);
    }
}
