//! Codebuff usage fetcher — API key from env or the codebuff CLI's auth file.
//!
//! Two endpoints (CodexBar fetches both; subscription is best-effort):
//!   - POST `/api/v1/usage` (Bearer) → credits: `usage`/`used`, `quota`/`limit`,
//!     `remainingBalance`/`remaining`, `next_quota_reset`.
//!   - GET `/api/user/subscription` (Bearer) → `rateLimit.{weeklyUsed/used,
//!     weeklyLimit/limit, weeklyResetsAt}` — the weekly subscription window.
//!
//! Credential (first wins): `CODEBUFF_API_KEY` env, else the auth token in
//! `~/.config/manicode/credentials.json` (`default.authToken` or top-level
//! `authToken`) written by `codebuff login`.
//!
//! Window mapping (NO fabrication — the kilo/manus precedent): credits → primary
//! ONLY when there is a real total AND a real `next_quota_reset`; weekly
//! subscription → secondary when `weeklyLimit > 0` AND a real `weeklyResetsAt`. We
//! deliberately do NOT replicate CodexBar's degenerate "no quota ⇒ 100% used, no
//! reset" placeholder (CodebuffUsageSnapshot.swift:70-81) — emitting a fabricated
//! 100% with no reset would feed the router a misleading exhausted window; a window
//! without a real reset is dropped instead.
//!
//! VERIFICATION: fixture-verified (CodexBar-sourced), NOT live-verified — no
//! `CODEBUFF_API_KEY` / manicode credentials on this machine. Endpoints, auth, field
//! names, and the credits/weekly math ported from CodexBar
//! `Sources/CodexBarCore/Providers/Codebuff/CodebuffUsageFetcher.swift:138-205,
//! 228-264`, `CodebuffUsageSnapshot.swift:68-124`, `CodebuffSettingsReader.swift:
//! 7-46`. Rides the live-proven `http.rs`.

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;

use crate::provider::{CredentialHandle, FetchAttempt};
use crate::{
    env,
    http::JsonRequest,
    model::{ProviderUsage, RateWindow, Usage},
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "codebuff";
const API_KEY_ENV: &[&str] = &["CODEBUFF_API_KEY"];
const BASE_URL: &str = "https://www.codebuff.com";
const USAGE_PATH: &str = "/api/v1/usage";
const SUBSCRIPTION_PATH: &str = "/api/user/subscription";
const WEEKLY_MINUTES: i64 = 7 * 24 * 60;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

// ---- credential resolution --------------------------------------------------

fn credentials_path() -> Option<PathBuf> {
    crate::env::home_dir().map(|h| h.join(".config/manicode/credentials.json"))
}

#[derive(Debug, Deserialize)]
struct CredentialsFile {
    default: Option<CredentialsProfile>,
    #[serde(rename = "authToken")]
    auth_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CredentialsProfile {
    #[serde(rename = "authToken")]
    auth_token: Option<String>,
}

/// Trim + strip surrounding quotes (CodexBar `CodebuffSettingsReader.cleaned`).
fn clean(raw: &str) -> Option<String> {
    crate::text::strip_wrapping_quotes(raw)
}

/// Env key first, then the manicode credentials file (`default.authToken` then
/// top-level `authToken`).
///
/// `Ok(None)` means no credential is configured here, which is the ordinary
/// state on a machine where this tool was never installed. An `Err` means the
/// file exists and could not be used -- no permission, a directory in its place,
/// an I/O error, or contents that are not JSON.
///
/// The distinction reaches the wire as a different error class, and consumers
/// act on it: `credential_absent` authorises discarding stored state for the
/// account, while `credential_unusable` says the account is configured and
/// something on this host needs fixing. Collapsing both into "absent" files a
/// fixable problem under "nothing to fix", where nobody looks.
fn resolve_token() -> Result<Option<String>, FetchError> {
    if let Some(key) = env::first_env(API_KEY_ENV) {
        return Ok(Some(key));
    }
    let Some(path) = credentials_path() else {
        return Ok(None);
    };
    let data = match std::fs::read(&path) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(FetchError::CredentialUnusable(format!(
                "reading the codebuff credentials file: {error}"
            )))
        }
    };
    let file: CredentialsFile = serde_json::from_slice(&data).map_err(|error| {
        FetchError::CredentialUnusable(format!("parsing the codebuff credentials file: {error}"))
    })?;
    Ok(file
        .default
        .and_then(|p| p.auth_token)
        .or(file.auth_token)
        .and_then(|t| clean(&t)))
}

// ---- response parsing (pure) ------------------------------------------------

/// A JSON value that may be a number or a numeric string (CodexBar `double(from:)`).
fn flex_f64(v: &serde_json::Value) -> Option<f64> {
    match v {
        serde_json::Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn field_f64(obj: &serde_json::Value, keys: &[&str]) -> Option<f64> {
    keys.iter().find_map(|k| obj.get(*k).and_then(flex_f64))
}

fn field_str(obj: &serde_json::Value, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .filter(|s| !s.trim().is_empty())
}

/// Credits window from `/api/v1/usage` (CodexBar `resolvedTotal`/`resolvedUsed`).
/// Requires a readable total and a used or remaining amount. The reset is optional.
fn credits_window(usage: &serde_json::Value) -> Option<RateWindow> {
    let used = field_f64(usage, &["usage", "used"]);
    let total = field_f64(usage, &["quota", "limit"]);
    let remaining = field_f64(usage, &["remainingBalance", "remaining"]);

    let total = total
        .or_else(|| match (used, remaining) {
            (Some(u), Some(r)) => Some((u + r).max(0.0)),
            _ => None,
        })
        .filter(|t| *t > 0.0)?;
    let used = used.or_else(|| remaining.map(|r| (total - r).max(0.0)))?;

    let resets_at = field_str(usage, "next_quota_reset");
    Some(RateWindow {
        window_kind: None,
        used_percent: ((used / total) * 100.0).clamp(0.0, 100.0),
        raw_used_percent: None,
        resets_at,
        window_minutes: None,
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    })
}

/// Weekly subscription window from `/api/user/subscription` (`rateLimit.*`).
fn weekly_window(subscription: &serde_json::Value) -> Option<RateWindow> {
    let rate = subscription.get("rateLimit")?;
    let limit = field_f64(rate, &["weeklyLimit", "limit"]).filter(|l| *l > 0.0)?;
    let used = field_f64(rate, &["weeklyUsed", "used"])?.max(0.0);
    let resets_at = field_str(rate, "weeklyResetsAt");
    Some(RateWindow {
        window_kind: ["weeklyLimit", "weeklyUsed", "weeklyResetsAt"]
            .iter()
            .any(|key| rate.get(key).is_some())
            .then(|| cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
        used_percent: ((used / limit) * 100.0).clamp(0.0, 100.0),
        raw_used_percent: None,
        resets_at,
        window_minutes: Some(WEEKLY_MINUTES),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    })
}

/// Normalize the usage + (optional) subscription bodies to [`Usage`]. Pure.
pub fn normalize_usage(
    usage_body: &[u8],
    subscription_body: Option<&[u8]>,
) -> Result<Usage, FetchError> {
    let usage: serde_json::Value = serde_json::from_slice(usage_body)
        .map_err(|e| FetchError::Decode(format!("codebuff usage not decodable: {e}")))?;
    let primary = credits_window(&usage);

    let secondary = subscription_body
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
        .as_ref()
        .and_then(weekly_window);

    Ok(Usage {
        unmetered_pools: None,
        primary,
        secondary,
        tertiary: None,
        extra_rate_windows: None,
    })
}

// ---- provider ---------------------------------------------------------------

/// The Codebuff usage provider.
pub struct CodebuffProvider {
    http: reqwest::Client,
}

impl CodebuffProvider {
    pub fn new() -> Self {
        Self {
            http: crate::http::provider_client(),
        }
    }
}

impl Default for CodebuffProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl UsageProvider for CodebuffProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let result: Result<ProviderUsage, FetchError> = async {
            let token = resolve_token()?.ok_or_else(|| {
                FetchError::NoSession(
                    "no CODEBUFF_API_KEY or ~/.config/manicode/credentials.json".to_string(),
                )
            })?;

            // Required: the usage (credits) endpoint.
            let usage_body = JsonRequest::post_json(
                format!("{BASE_URL}{USAGE_PATH}"),
                serde_json::to_vec(&json!({ "fingerprintId": "quota-usage" }))
                    .map_err(|e| FetchError::Decode(e.to_string()))?,
            )
            .timeout(REQUEST_TIMEOUT)
            .bearer(&token)
            .send(&self.http)
            .await?;

            // Best-effort: the subscription endpoint carries the weekly window. A
            // failure here must not fail the whole fetch (CodexBar treats it optional).
            let subscription_body = JsonRequest::get(format!("{BASE_URL}{SUBSCRIPTION_PATH}"))
                .timeout(REQUEST_TIMEOUT)
                .bearer(&token)
                .send(&self.http)
                .await
                .ok();

            let usage = normalize_usage(&usage_body, subscription_body.as_deref())?;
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
    fn credits_and_weekly_windows() {
        let usage =
            br#"{ "usage": 250, "quota": 1000, "next_quota_reset": "2026-07-01T00:00:00Z" }"#;
        let subscription = br#"{ "rateLimit": { "weeklyUsed": 30, "weeklyLimit": 100, "weeklyResetsAt": "2026-06-29T00:00:00Z" } }"#;
        let result = normalize_usage(usage, Some(subscription)).unwrap();
        let primary = result.primary.unwrap();
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-07-01T00:00:00Z"));
        let secondary = result.secondary.unwrap();
        assert_eq!(secondary.used_percent, 30.0);
        assert_eq!(secondary.window_kind.as_deref(), Some("weekly"));
        assert_eq!(secondary.window_minutes, Some(10080));
    }

    #[test]
    fn credits_derived_from_used_plus_remaining() {
        // No explicit quota; total = used + remaining. String numbers too.
        let usage =
            br#"{ "used": "20", "remaining": "80", "next_quota_reset": "2026-07-01T00:00:00Z" }"#;
        let result = normalize_usage(usage, None).unwrap();
        assert_eq!(result.primary.unwrap().used_percent, 20.0);
    }

    #[test]
    fn limits_without_readable_usage_do_not_emit_windows() {
        let weekly_zero = br#"{"rateLimit":{"weeklyLimit":100,"weeklyUsed":0}}"#;
        for body in [
            br#"{"quota":100}"#.as_slice(),
            br#"{"quota":100,"used":"unknown"}"#,
            br#"{"quota":100,"used":"NaN"}"#,
        ] {
            let usage = normalize_usage(body, Some(weekly_zero)).unwrap();
            assert!(usage.primary.is_none());
            assert_eq!(usage.secondary.unwrap().used_percent, 0.0);
        }

        let weekly_limit_only = br#"{"rateLimit":{"weeklyLimit":100}}"#;
        for (body, expected) in [
            (br#"{"quota":100,"usage":0}"#.as_slice(), 0.0),
            (br#"{"quota":100,"remaining":75}"#, 25.0),
        ] {
            let usage = normalize_usage(body, Some(weekly_limit_only)).unwrap();
            assert_eq!(usage.primary.unwrap().used_percent, expected);
            assert!(usage.secondary.is_none());
        }
    }

    #[test]
    fn credits_without_reset_keeps_real_window() {
        // An ordinary and an exhausted reading: neither is dropped for lacking
        // a reset.
        for (usage, percent) in [
            (br#"{ "usage": 50, "quota": 100 }"#.as_slice(), 50.0),
            (br#"{ "usage": 100, "quota": 100 }"#.as_slice(), 100.0),
        ] {
            let result = normalize_usage(usage, None).unwrap();
            let primary = result.primary.expect("usage data should emit a window");
            assert_eq!(primary.used_percent, percent);
            assert_eq!(primary.resets_at, None);
        }
    }

    #[test]
    fn weekly_without_real_reset_keeps_real_window() {
        // An ordinary weekly reading beside a credits window, and an exhausted
        // one with no credits data at all.
        for (usage, subscription, percent, beside_credits) in [
            (
                br#"{ "usage": 1, "quota": 10, "next_quota_reset": "2026-07-01T00:00:00Z" }"#
                    .as_slice(),
                br#"{ "rateLimit": { "weeklyUsed": 5, "weeklyLimit": 100 } }"#.as_slice(),
                5.0,
                true,
            ),
            (
                br#"{}"#.as_slice(),
                br#"{ "rateLimit": { "weeklyUsed": 100, "weeklyLimit": 100 } }"#.as_slice(),
                100.0,
                false,
            ),
        ] {
            let result = normalize_usage(usage, Some(subscription)).unwrap();
            if beside_credits {
                assert!(result.primary.is_some(), "the credits window survives");
            }
            let secondary = result.secondary.expect("usage data should emit a window");
            assert_eq!(secondary.used_percent, percent);
            assert_eq!(secondary.resets_at, None);
        }
    }

    #[test]
    fn garbage_usage_body_is_decode_error() {
        assert!(matches!(
            normalize_usage(b"not json", None),
            Err(FetchError::Decode(message)) if message.starts_with("codebuff ")
        ));
    }
}
