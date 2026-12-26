//! ElevenLabs usage fetcher — credential from the vault or an environment variable.
//!
//! The key goes in the `xi-api-key` header (NOT an `Authorization: Bearer`
//! header). Credential lanes:
//!
//! - Vault: `apikey:elevenlabs` or `apikey:elevenlabs:<label>` from the vault's
//!   `media-provider` group. A deposit replaces `ELEVENLABS_API_KEY` /
//!   `XI_API_KEY` and is sent only to `https://api.elevenlabs.io`, never to an
//!   address from `ELEVENLABS_API_URL`. A key needs ElevenLabs' `user_read`
//!   permission to read the subscription; a 401 or 403 naming
//!   `missing_permissions` or `insufficient_permissions` leaves the key live
//!   and is NOT reported to the vault as a dead credential.
//! - Environment: `ELEVENLABS_API_KEY` (then `XI_API_KEY`), used when the vault
//!   lists no ElevenLabs key. `ELEVENLABS_API_URL` sets the base address of this
//!   lane only. When an environment key and `ELEVENLABS_API_URL` are both set,
//!   that pair goes first, as in `zai`: the address was chosen for that key.
//!
//! Endpoint: `GET {base}/v1/user/subscription`. Window: `character_count /
//! character_limit` → a single account-wide usage window resetting at
//! `next_character_count_reset_unix` (epoch seconds). ElevenLabs does not report
//! a fixed window length, so `windowMinutes` is omitted and the consumer paces
//! on utilization alone.
//!
//! VERIFICATION: fixture-verified (CodexBar-sourced), NOT live-verified — no
//! `ELEVENLABS_API_KEY` was available to fetch a real window. The endpoint, the
//! `xi-api-key` header, and the `character_count/character_limit/
//! next_character_count_reset_unix` response shape are ported from CodexBar's
//! working parser (`Providers/ElevenLabs/ElevenLabsUsageFetcher.swift:24-33,
//! 192-238`); the test payload mirrors that shape. The shared HTTP transport it
//! rides (`http.rs`) is itself live-proven via codex + anthropic.
//!
//! That Swift file exists up to CodexBar v0.63.0 and NO LONGER EXISTS from
//! v0.64.0: upstream moved this provider into a bundled plugin,
//! `Sources/CodexBarCore/Resources/Plugins/elevenlabs.ts`. Read the citation
//! above at v0.63.0 or earlier; the plugin is where to look for later changes.
//! (Recorded for `scripts/parity-citations.py`, which reports a cited file that
//! is gone at the current anchor until its module says what replaced it.)

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

use crate::credential_source::{self, CredentialSource};
use crate::provider::{CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider};
use crate::vault_handles::VaultHandleLoader;
use crate::{
    env,
    http::{Header, JsonRequest},
    model::{ProviderUsage, RateWindow, Usage},
};

pub const PROVIDER_NAME: &str = "elevenlabs";
const API_KEY_ENV: &[&str] = &["ELEVENLABS_API_KEY", "XI_API_KEY"];
const BASE_URL_ENV: &[&str] = &["ELEVENLABS_API_URL"];
const DEFAULT_BASE: &str = "https://api.elevenlabs.io";
/// Every ElevenLabs request is bounded to 15 seconds.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// The `/v1/user/subscription` response (the fields we normalize).
#[derive(Debug, Deserialize)]
struct SubscriptionResponse {
    character_count: Option<f64>,
    character_limit: Option<f64>,
    next_character_count_reset_unix: Option<i64>,
}

/// Build the subscription URL, honoring a `/v1`-suffixed base (don't double it).
fn subscription_url(base: &str) -> String {
    let trimmed = base.trim().trim_end_matches('/');
    let base = if trimmed.is_empty() {
        DEFAULT_BASE
    } else {
        trimmed
    };
    if base.ends_with("/v1") {
        format!("{base}/user/subscription")
    } else {
        format!("{base}/v1/user/subscription")
    }
}

/// Normalize the subscription body to [`Usage`]. Pure — unit-testable.
///
/// `character_count / character_limit * 100` → the primary window's
/// utilization; `next_character_count_reset_unix` → `resetsAt` when present.
/// Emits nothing when the limit is missing or zero (no meaningful utilization);
/// a missing reset is carried as absent rather than discarding the window.
pub fn normalize_usage(body: &[u8]) -> Result<Usage, FetchError> {
    let response: SubscriptionResponse = serde_json::from_slice(body)
        .map_err(|e| FetchError::Decode(format!("elevenlabs subscription not decodable: {e}")))?;

    let primary = match (response.character_count, response.character_limit) {
        (Some(count), Some(limit)) if limit > 0.0 => {
            let used_percent = (count / limit * 100.0).clamp(0.0, 100.0);
            // The percent is load-bearing and the reset is optional: a real
            // character limit is a real window even when the upstream omits the
            // next reset. Dropping it would make an exhausted allowance report as
            // no signal at all, which reads downstream as unused capacity.
            let resets_at = response
                .next_character_count_reset_unix
                .and_then(env::epoch_to_iso8601);
            Some(RateWindow {
                window_kind: None,
                used_percent,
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
        _ => None,
    };

    Ok(Usage {
        unmetered_pools: None,
        primary,
        secondary: None,
        tertiary: None,
        extra_rate_windows: None,
    })
}

/// What an ElevenLabs 401/403 says about the key, read by CodexBar v0.88.3's
/// rule (`Sources/CodexBarCore/Resources/Plugins/elevenlabs.ts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefusalKind {
    InvalidKey,
    MissingPermission,
    Other,
}

/// `detail.code` and `detail.status` are believed only when both are strings or
/// null, and `code` is tried before `status`. A key can be given access only to
/// some ElevenLabs endpoints; ElevenLabs answers a call outside that scope with
/// `missing_permissions` or `insufficient_permissions` on a key that is still
/// valid.
fn refusal_kind(body: &str) -> RefusalKind {
    let Ok(root) = serde_json::from_str::<Value>(body) else {
        return RefusalKind::Other;
    };
    if let Some(detail) = root.get("detail").filter(|detail| detail.is_object()) {
        let code = detail.get("code");
        let status = detail.get("status");
        let string_or_null = |value: Option<&Value>| {
            value.is_none_or(Value::is_null) || value.is_some_and(Value::is_string)
        };
        if string_or_null(code) && string_or_null(status) {
            for value in [code, status].into_iter().flatten() {
                let Some(text) = value.as_str() else { continue };
                match text.trim().to_ascii_lowercase().as_str() {
                    "invalid_api_key" => return RefusalKind::InvalidKey,
                    "missing_permissions" | "insufficient_permissions" => {
                        return RefusalKind::MissingPermission;
                    }
                    _ => {}
                }
            }
        }
    }
    RefusalKind::Other
}

fn map_refusal(error: FetchError) -> FetchError {
    match error {
        FetchError::ProviderStatus(401, body) => {
            if refusal_kind(&body) == RefusalKind::MissingPermission {
                // Keep `credential_rejected` without the numeric 401 that
                // `report_vault_auth_failure` latches on, so the vault never
                // marks a live key `needs_reauth` for a missing scope.
                FetchError::Unauthorized(
                    "ElevenLabs API key is missing the user_read permission to read subscription usage"
                        .to_string(),
                )
            } else {
                // Fixed wording: refusal bodies are not published, and 401
                // keeps reporting a rejected key to the vault on the vault lane.
                FetchError::ProviderStatus(401, "ElevenLabs rejected the API key".to_string())
            }
        }
        FetchError::ProviderStatus(403, body) => {
            let message = if refusal_kind(&body) == RefusalKind::MissingPermission {
                "ElevenLabs API key is missing the user_read permission to read subscription usage"
            } else {
                "ElevenLabs denied access for the API key"
            };
            FetchError::ProviderStatus(403, message.to_string())
        }
        other => other,
    }
}

/// The ElevenLabs usage provider.
pub struct ElevenLabsProvider {
    http: reqwest::Client,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    /// Origin used for vault keys; tests point it at a loopback server.
    base: String,
    env: EnvLookup,
}

impl ElevenLabsProvider {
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
            base: DEFAULT_BASE.to_string(),
            env: Arc::new(|key| env::first_env(&[key])),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_overrides(mut self, vault_base: &str, env: EnvLookup) -> Self {
        self.base = vault_base.to_string();
        self.env = env;
        self
    }

    /// Read an environment variable with `env::first_env` normalization.
    fn env_value(&self, names: &[&str]) -> Option<String> {
        env::first_env_from(names, |key| (self.env)(key).map(std::ffi::OsString::from))
    }

    /// Whether the variables hold a key together with an address of the
    /// person's own. A stored key can't be sent to that address, so the pair
    /// goes first instead of the stored key.
    fn own_key_is_meant(&self) -> bool {
        self.env_value(API_KEY_ENV).is_some() && self.env_value(BASE_URL_ENV).is_some()
    }

    async fn read(&self, key: &str, base: &str) -> Result<Usage, FetchError> {
        match JsonRequest::get(subscription_url(base))
            .header(Header::new("xi-api-key", key))
            .timeout(REQUEST_TIMEOUT)
            .send_provider_status_first(&self.http, PROVIDER_NAME)
            .await
        {
            Ok(response) => normalize_usage(&response.body),
            Err(error) => Err(map_refusal(error)),
        }
    }

    async fn fetch_vault(&self, handle: &CredentialHandle) -> FetchAttempt {
        let Some(source) = self.credential_source.as_ref() else {
            return FetchAttempt::unverified_vault_failure(
                credential_source::VaultGetError::Permanent,
            );
        };
        let mut credential = match credential_source::get_vault_credential(
            source,
            handle,
            credential_source::VAULT_READ_MIN_TTL_MS,
        )
        .await
        {
            Ok(credential) => credential,
            Err(error) => return FetchAttempt::unverified_vault_failure(error),
        };
        let record_version = credential.record_version;
        let key = match credential_source::take_utf8_payload(&mut credential.payload) {
            Ok(key) => key.trim().to_string(),
            Err(error) => return FetchAttempt::failure(None, Some("vault".to_string()), error),
        };
        if key.is_empty() {
            return FetchAttempt::failure(
                None,
                Some("vault".to_string()),
                FetchError::CredentialUnusable(
                    "the apikey:elevenlabs deposit holds no API key".to_string(),
                ),
            );
        }
        let result = self.read(&key, &self.base).await;
        if let Err(error) = &result {
            credential_source::report_vault_auth_failure(
                Some(source),
                handle,
                record_version,
                error,
            );
        }
        attempt_from(result, "vault")
    }

    async fn fetch_env(&self) -> FetchAttempt {
        let Some(key) = self.env_value(API_KEY_ENV) else {
            return FetchAttempt::failure(
                None,
                None,
                FetchError::NoSession(format!(
                    "none of {API_KEY_ENV:?} is set and no apikey:elevenlabs vault deposit"
                )),
            );
        };
        let base = self
            .env_value(BASE_URL_ENV)
            .unwrap_or_else(|| DEFAULT_BASE.to_string());
        let result = self.read(&key, &base).await;
        attempt_from(result, "api")
    }
}

fn attempt_from(result: Result<Usage, FetchError>, source: &str) -> FetchAttempt {
    match result {
        Ok(usage) => FetchAttempt::from_provider_usage(Ok(ProviderUsage::healthy(
            PROVIDER_NAME,
            None,
            source,
            usage,
        ))),
        Err(error) => FetchAttempt::failure(None, Some(source.to_string()), error),
    }
}

impl Default for ElevenLabsProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl UsageProvider for ElevenLabsProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() && !self.own_key_is_meant() {
            let vault = self.handle_loader.elevenlabs_handles()?;
            if !vault.is_empty() {
                // A stored key replaces the ordinary environment fallback.
                return Ok(vault);
            }
        }
        Ok(vec![CredentialHandle::implicit()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.is_vault() {
            return self.fetch_vault(handle).await;
        }
        self.fetch_env().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_subscription_payload() {
        // Shaped like the real /v1/user/subscription response.
        let body = br#"{
            "tier": "creator",
            "character_count": 25000,
            "character_limit": 100000,
            "next_character_count_reset_unix": 1782135879
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-06-22T13:44:39Z"));
        assert_eq!(primary.window_minutes, None);
        assert_eq!(primary.window_kind, None);
        assert_eq!(primary.raw_used_percent, None);
        assert_eq!((primary.used_count, primary.total_count), (None, None));
        assert!(primary.regeneration.is_none() && primary.breakdown.is_none());
        assert!(usage.secondary.is_none() && usage.tertiary.is_none());
        assert!(usage.extra_rate_windows.is_none());
    }

    #[test]
    fn missing_counts_and_nonpositive_limits_yield_no_window() {
        for body in [
            r#"{"character_count":0,"character_limit":0}"#,
            r#"{"character_count":3,"character_limit":-1}"#,
            r#"{"character_count":3}"#,
            r#"{"character_limit":10}"#,
        ] {
            assert!(
                normalize_usage(body.as_bytes()).unwrap().primary.is_none(),
                "{body}"
            );
        }
    }

    #[test]
    fn clamps_usage_and_drops_unrepresentable_reset_dates() {
        for (count, percent) in [(-1, 0.0), (0, 0.0), (11, 100.0)] {
            let body = format!(
                r#"{{"character_count":{count},"character_limit":10,"next_character_count_reset_unix":9223372036854775807}}"#
            );
            let primary = normalize_usage(body.as_bytes()).unwrap().primary.unwrap();
            assert_eq!(primary.used_percent, percent, "count {count}");
            assert_eq!(primary.resets_at, None);
        }
    }

    #[test]
    fn a_reset_at_or_below_zero_leaves_the_window_without_one() {
        for reset in [0, -1] {
            let body = format!(
                r#"{{"character_count":5,"character_limit":10,"next_character_count_reset_unix":{reset}}}"#
            );
            let primary = normalize_usage(body.as_bytes()).unwrap().primary.unwrap();
            assert_eq!(primary.used_percent, 50.0, "{reset}");
            assert_eq!(primary.resets_at, None, "{reset}");
        }
    }

    #[test]
    fn invalid_subscription_fields_are_decode_errors() {
        assert_eq!(
            normalize_usage(br#"{"character_count":"10","character_limit":20}"#)
                .unwrap_err()
                .error_class(),
            "decode_failed"
        );
    }

    #[test]
    fn exhausted_allowance_without_reset_still_reports_its_percent() {
        // The percent is load-bearing and the reset is optional. Pinned at 100%
        // because a vanishing exhausted window is the dangerous direction: a
        // consumer cannot distinguish "no window" from "plenty of room".
        let body = br#"{ "character_count": 100, "character_limit": 100 }"#;
        let primary = normalize_usage(body)
            .unwrap()
            .primary
            .expect("a real limit is a real window even with no reset reported");
        assert_eq!(primary.used_percent, 100.0);
        assert_eq!(
            primary.resets_at, None,
            "an absent reset is carried as absent, never fabricated"
        );
    }

    #[test]
    fn url_does_not_double_v1() {
        assert_eq!(
            subscription_url("  ///  "),
            "https://api.elevenlabs.io/v1/user/subscription"
        );
        assert_eq!(
            subscription_url("  https://proxy.local/v1///  "),
            "https://proxy.local/v1/user/subscription"
        );
    }

    #[tokio::test]
    async fn subscription_fetch_uses_env_precedence_and_the_xi_header() {
        const CASE: &str = "INSULA_TEST_ELEVENLABS_CASE";
        if let Ok(case) = std::env::var(CASE) {
            let provider = ElevenLabsProvider::default();
            assert_eq!(provider.name(), "elevenlabs");
            let attempt = provider
                .fetch_handle(&CredentialHandle::ImplicitLocal)
                .await;
            if case == "missing" {
                assert_eq!(
                    attempt.usage.unwrap_err().error_class(),
                    "credential_absent"
                );
            } else if case == "default-base" {
                assert_eq!(attempt.usage.unwrap_err().error_class(), "upstream_failed");
            } else {
                assert_eq!(attempt.source.as_deref(), Some("api"));
                assert_eq!(
                    attempt.observed,
                    Some(crate::provider::AccountObservation::new(None, None))
                );
                assert_eq!(attempt.usage.unwrap().primary.unwrap().used_percent, 25.0);
            }
            return;
        }

        // An isolated test process selects credentials without racing other tests' env reads.
        for (case, main, alias, expected) in [
            ("missing", "", "  ", None),
            ("primary", " main-key ", "alias-key", Some("main-key")),
            ("alias", "   ", "alias-key", Some("alias-key")),
            ("default-base", "main-key", "", None),
        ] {
            let (base, request) = crate::loopback::serve_once(
                200,
                br#"{"character_count":1,"character_limit":4}"#.to_vec(),
            )
            .await;
            let (url, proxy) = if case == "default-base" {
                // End the HTTPS tunnel locally, so the default host is observed without dialing it.
                ("", base.as_str())
            } else {
                (base.as_str(), "http://127.0.0.1:0")
            };
            let output = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "elevenlabs::tests::subscription_fetch_uses_env_precedence_and_the_xi_header",
                ])
                .env(CASE, case)
                .env("ELEVENLABS_API_KEY", main)
                .env("XI_API_KEY", alias)
                .env("ELEVENLABS_API_URL", url)
                .env("NO_PROXY", "127.0.0.1")
                .env("HTTPS_PROXY", proxy)
                .env("HTTP_PROXY", proxy)
                .output()
                .await
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed;"),
                "{case}: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            if let Some(key) = expected {
                let request = request.await.unwrap().to_ascii_lowercase();
                assert!(
                    request.starts_with("get /v1/user/subscription http/1.1\r\n"),
                    "{request}"
                );
                assert!(
                    request.contains(&format!("\r\nxi-api-key: {key}\r\n")),
                    "{request}"
                );
                assert!(!request.contains("\r\nauthorization:"), "{request}");
            } else if case == "default-base" {
                let request = tokio::time::timeout(std::time::Duration::from_secs(5), request)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(
                    request.starts_with("CONNECT api.elevenlabs.io:443 HTTP/1.1\r\n"),
                    "{request}"
                );
            } else {
                request.abort();
            }
        }
    }

    use crate::vercel::testkit::{credential, MockSource};
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;

    const SUBSCRIPTION: &str = r#"{"character_count":25000,"character_limit":100000,"next_character_count_reset_unix":1782135879}"#;
    const SUBSCRIPTION_PATH: &str = "/v1/user/subscription";

    #[derive(Clone, Debug)]
    struct Seen {
        path: String,
        xi_api_key: Option<String>,
        authorization: Option<String>,
    }

    type SeenLog = Arc<Mutex<Vec<Seen>>>;

    /// A loopback ElevenLabs endpoint answering every request with `status` and
    /// `body`, recording the headers each request carried.
    async fn stub(status: u16, body: &str) -> (String, SeenLog) {
        let body = body.as_bytes().to_vec();
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let log: SeenLog = Arc::default();
        let served = Arc::clone(&log);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let request = crate::loopback::read_request(&mut stream).await;
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split(' ').nth(1))
                    .unwrap_or_default()
                    .to_string();
                let header = |name: &str| {
                    request.lines().find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case(name)
                            .then(|| value.trim().to_string())
                    })
                };
                let entry = Seen {
                    path,
                    xi_api_key: header("xi-api-key"),
                    authorization: header("authorization"),
                };
                served.lock().unwrap().push(entry);
                let head = format!(
                    "HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                if stream.write_all(head.as_bytes()).await.is_err() {
                    break;
                }
                let _ = stream.write_all(&body).await;
            }
        });
        (format!("http://{address}"), log)
    }

    fn provider(
        source: Option<Arc<dyn CredentialSource>>,
        loader: Arc<VaultHandleLoader>,
        vault_base: &str,
        env: &[(&str, &str)],
    ) -> ElevenLabsProvider {
        let vars: Vec<(String, String)> = env
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        ElevenLabsProvider::new_with_handle_loader(source, loader).with_test_overrides(
            vault_base,
            Arc::new(move |key| {
                vars.iter()
                    .find(|(name, _)| name == key)
                    .and_then(|(_, value)| crate::text::strip_wrapping_quotes(value))
            }),
        )
    }

    fn vault_handle() -> CredentialHandle {
        CredentialHandle::scoped("apikey:elevenlabs", "apikey")
    }

    /// The spawned auth-failure reports all run before `reports` is read. Each
    /// mock report finishes without awaiting, so two yields are enough; extra
    /// yields make sure a second, duplicate report would also have landed.
    async fn settle_reports() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_vault_key_wins_over_the_environment_key() {
        let (base, log) = stub(200, SUBSCRIPTION).await;
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[("apikey:elevenlabs", "apikey")]);
        let (source, reports) =
            MockSource::serving(&[("apikey:elevenlabs", credential("vault-key", 7))]);
        let p = provider(
            Some(source),
            loader,
            &base,
            &[
                ("ELEVENLABS_API_KEY", "env-key"),
                ("XI_API_KEY", "xi-alias"),
            ],
        );

        let handles = p.handles().unwrap();
        assert_eq!(
            handles,
            vec![vault_handle()],
            "the vault key replaces env lanes"
        );
        let attempt = p.fetch_handle(&handles[0]).await;
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert_eq!(
            attempt.observed,
            Some(crate::provider::AccountObservation::new(None, None))
        );
        let usage = attempt.usage.unwrap();
        assert_eq!(usage.primary.unwrap().used_percent, 25.0);

        {
            let seen = log.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].path, SUBSCRIPTION_PATH);
            assert_eq!(seen[0].xi_api_key.as_deref(), Some("vault-key"));
            assert_eq!(seen[0].authorization, None, "keys go in xi-api-key only");
        }
        settle_reports().await;
        assert!(reports.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_labelled_vault_key_is_read_by_its_full_id() {
        let (base, log) = stub(200, SUBSCRIPTION).await;
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[("apikey:elevenlabs:work", "apikey")]);
        let (source, _) = MockSource::serving(&[(
            "apikey:elevenlabs:work",
            credential("labelled-vault-key", 2),
        )]);
        let p = provider(
            Some(source),
            loader,
            &base,
            &[("ELEVENLABS_API_KEY", "env-key")],
        );

        let handles = p.handles().unwrap();
        let label_handle = CredentialHandle::scoped("apikey:elevenlabs:work", "apikey");
        assert_eq!(handles, vec![label_handle]);
        let attempt = p.fetch_handle(&handles[0]).await;
        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert_eq!(
            log.lock().unwrap()[0].xi_api_key.as_deref(),
            Some("labelled-vault-key")
        );
    }

    #[tokio::test]
    async fn two_elevenlabs_keys_each_reach_the_endpoint_and_keep_their_own_line() {
        let (base, log) = stub(200, SUBSCRIPTION).await;
        let loader = Arc::new(VaultHandleLoader::default());
        let ids = ["apikey:elevenlabs", "apikey:elevenlabs:second"];
        loader.install_rows_for_test(&ids.map(|id| (id, "apikey")));
        let (source, _) = MockSource::serving(&[
            (ids[0], credential("first-vault-key", 1)),
            (ids[1], credential("second-vault-key", 1)),
        ]);
        let provider = provider(
            Some(source),
            loader.clone(),
            &base,
            &[("ELEVENLABS_API_KEY", "env-key")],
        );
        let mut registry = crate::Registry::new(vec![Box::new(provider)]);
        registry.attach_vault_handle_loader(loader);
        registry
            .refresh_tick(&tokio_util::sync::CancellationToken::new())
            .await;
        let entries = registry.get_usage(None).await;
        assert_eq!(entries.len(), 2);
        for id in ids {
            let entry = entries
                .iter()
                .find(|row| row.credential_ref.as_deref() == Some(id))
                .unwrap();
            assert_eq!(
                entry
                    .usage
                    .as_ref()
                    .unwrap()
                    .primary
                    .as_ref()
                    .unwrap()
                    .used_percent,
                25.0
            );
        }
        let log = log.lock().unwrap();
        let mut sent: Vec<_> = log
            .iter()
            .map(|request| request.xi_api_key.as_deref().unwrap())
            .collect();
        sent.sort_unstable();
        assert_eq!(sent, ["first-vault-key", "second-vault-key"]);
    }

    #[tokio::test]
    async fn the_environment_key_works_when_the_vault_has_none() {
        let (base, log) = stub(200, SUBSCRIPTION).await;
        // Both a process with no vault source and one whose vault answered with
        // no ElevenLabs deposit fall back to the environment key.
        let answered_empty = Arc::new(VaultHandleLoader::default());
        answered_empty.install_rows_for_test(&[]);
        type Case<'a> = (
            Option<Arc<dyn CredentialSource>>,
            Arc<VaultHandleLoader>,
            &'a [(&'a str, &'a str)],
        );
        let cases: [Case<'_>; 3] = [
            (
                None,
                Arc::new(VaultHandleLoader::default()),
                &[("XI_API_KEY", "alias-env-key")],
            ),
            (
                Some(MockSource::serving(&[]).0),
                Arc::clone(&answered_empty),
                &[("XI_API_KEY", "alias-env-key")],
            ),
            (
                Some(MockSource::serving(&[]).0),
                Arc::clone(&answered_empty),
                &[("ELEVENLABS_API_KEY", "primary-env-key")],
            ),
        ];
        for (source, loader, vars) in cases {
            let mut env = vars.to_vec();
            env.push(("ELEVENLABS_API_URL", &base));
            let p = provider(source, loader, &base, &env);
            assert_eq!(p.handles().unwrap(), vec![CredentialHandle::implicit()]);
            let attempt = p.fetch_handle(&CredentialHandle::implicit()).await;
            assert_eq!(attempt.source.as_deref(), Some("api"));
            assert_eq!(attempt.usage.unwrap().primary.unwrap().used_percent, 25.0);
        }
        {
            let seen = log.lock().unwrap();
            assert_eq!(seen.len(), 3);
            let expected_keys = ["alias-env-key", "alias-env-key", "primary-env-key"];
            for (request, expected_key) in seen.iter().zip(expected_keys) {
                assert_eq!(request.path, SUBSCRIPTION_PATH);
                assert_eq!(request.xi_api_key.as_deref(), Some(expected_key));
                assert_eq!(request.authorization, None);
            }
        }

        // No key anywhere: credential_absent and nothing sent.
        let p = provider(None, Arc::new(VaultHandleLoader::default()), &base, &[]);
        let error = p
            .fetch_handle(&CredentialHandle::implicit())
            .await
            .usage
            .unwrap_err();
        assert_eq!(error.error_class(), "credential_absent");
        assert_eq!(log.lock().unwrap().len(), 3, "no extra request was sent");
    }

    #[tokio::test]
    async fn an_own_environment_address_and_key_belong_together_and_never_touch_vault_keys() {
        // `vault_base` stands in for https://api.elevenlabs.io; `env_base` is
        // the address in ELEVENLABS_API_URL.
        let (vault_base, vault_log) = stub(200, SUBSCRIPTION).await;
        let (env_base, env_log) = stub(200, SUBSCRIPTION).await;

        // With only ELEVENLABS_API_URL set and no environment key, the vault key
        // still wins and goes to its fixed origin, not to the variable's address.
        {
            let loader = Arc::new(VaultHandleLoader::default());
            loader.install_rows_for_test(&[("apikey:elevenlabs", "apikey")]);
            let (source, _) =
                MockSource::serving(&[("apikey:elevenlabs", credential("vault-key", 1))]);
            let p = provider(
                Some(source),
                loader,
                &vault_base,
                &[("ELEVENLABS_API_URL", &env_base)],
            );
            assert!(!p.own_key_is_meant());
            assert_eq!(p.handles().unwrap(), vec![vault_handle()]);
            assert!(p.fetch_handle(&vault_handle()).await.usage.is_ok());
        }
        assert_eq!(vault_log.lock().unwrap().len(), 1);
        assert_eq!(
            vault_log.lock().unwrap()[0].xi_api_key.as_deref(),
            Some("vault-key")
        );
        assert!(env_log.lock().unwrap().is_empty());

        // With both an environment key and ELEVENLABS_API_URL, the environment
        // pair goes first (as for zai), and even a direct call on the vault
        // handle still sends the vault key only to the fixed origin.
        {
            let loader = Arc::new(VaultHandleLoader::default());
            loader.install_rows_for_test(&[("apikey:elevenlabs", "apikey")]);
            let (source, _) =
                MockSource::serving(&[("apikey:elevenlabs", credential("vault-key", 1))]);
            let p = provider(
                Some(source),
                loader,
                &vault_base,
                &[
                    ("ELEVENLABS_API_KEY", "env-key"),
                    ("ELEVENLABS_API_URL", &env_base),
                ],
            );
            assert!(p.own_key_is_meant());
            assert_eq!(p.handles().unwrap(), vec![CredentialHandle::implicit()]);

            let env_attempt = p.fetch_handle(&CredentialHandle::implicit()).await;
            assert!(env_attempt.usage.is_ok());
            assert_eq!(env_attempt.source.as_deref(), Some("api"));
            assert_eq!(env_log.lock().unwrap().len(), 1);
            assert_eq!(
                env_log.lock().unwrap()[0].xi_api_key.as_deref(),
                Some("env-key")
            );

            let vault_attempt = p.fetch_handle(&vault_handle()).await;
            assert!(vault_attempt.usage.is_ok());
            assert_eq!(vault_log.lock().unwrap().len(), 2);
            assert_eq!(
                vault_log.lock().unwrap()[1].xi_api_key.as_deref(),
                Some("vault-key")
            );
            assert!(
                env_log
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|r| r.xi_api_key.as_deref() != Some("vault-key")),
                "a vault key must never reach ELEVENLABS_API_URL"
            );
        }
    }

    /// Refusal bodies and their key-vs-permission verdicts from CodexBar
    /// v0.88.3 `Sources/CodexBarCore/Resources/Plugins/elevenlabs.ts`, plus what
    /// each does to the vault report.
    #[tokio::test]
    async fn only_a_rejected_vault_key_401_is_reported_and_missing_rights_never_are() {
        let cases = [
            (
                401,
                r#"{"detail":{"status":"invalid_api_key","message":"Invalid API key private-marker"}}"#,
                "credential_rejected",
                true,
            ),
            (
                401,
                r#"{"detail":{"code":"invalid_api_key"}}"#,
                "credential_rejected",
                true,
            ),
            (
                401,
                r#"{"detail":{"status":"authentication_failed"}}"#,
                "credential_rejected",
                true,
            ),
            (
                401,
                r#"{"detail":{"code":" INVALID_API_KEY ","status":"missing_permissions"}}"#,
                "credential_rejected",
                true,
            ),
            (
                401,
                r#"{"detail":{"code":" ","status":"invalid_api_key"}}"#,
                "credential_rejected",
                true,
            ),
            (401, "not json", "credential_rejected", true),
            (
                401,
                r#"{"detail":{"status":"missing_permissions","message":"Missing user_read permission private-marker"}}"#,
                "credential_rejected",
                false,
            ),
            (
                401,
                r#"{"detail":{"code":"missing_permissions"}}"#,
                "credential_rejected",
                false,
            ),
            (
                401,
                r#"{"detail":{"code":"insufficient_permissions"}}"#,
                "credential_rejected",
                false,
            ),
            (
                401,
                r#"{"detail":{"status":" INSUFFICIENT_PERMISSIONS "}}"#,
                "credential_rejected",
                false,
            ),
            (
                403,
                r#"{"detail":{"code":"insufficient_permissions"}}"#,
                "credential_rejected",
                false,
            ),
            (
                403,
                r#"{"detail":{"status":"missing_permissions"}}"#,
                "credential_rejected",
                false,
            ),
            (
                403,
                r#"{"detail":{"status":"forbidden"}}"#,
                "credential_rejected",
                false,
            ),
            (
                403,
                r#"{"detail":{"status":"invalid_api_key"}}"#,
                "credential_rejected",
                false,
            ),
            (429, "{}", "upstream_failed", false),
            (500, "{}", "upstream_failed", false),
        ];
        for (status, body, class, reported) in cases {
            let (base, log) = stub(status, body).await;
            let (source, reports) =
                MockSource::serving(&[("apikey:elevenlabs", credential("vault-key", 11))]);
            let p = provider(
                Some(source),
                Arc::new(VaultHandleLoader::default()),
                &base,
                &[],
            );
            let attempt = p.fetch_handle(&vault_handle()).await;
            assert_eq!(
                attempt.source.as_deref(),
                Some("vault"),
                "HTTP {status} {body}"
            );
            let error = attempt.usage.unwrap_err();
            assert_eq!(
                error.error_class(),
                class,
                "HTTP {status} {body}: {error:?}"
            );
            assert!(!error.to_string().contains("private-marker"), "{error}");
            if status == 401 || status == 403 {
                assert_eq!(
                    crate::refresh::classify(&error),
                    crate::refresh::FetchClass::NonTransient,
                    "HTTP {status}"
                );
            }
            settle_reports().await;
            let expected = if reported {
                vec![("apikey:elevenlabs".to_string(), 401, 11)]
            } else {
                Vec::new()
            };
            assert_eq!(*reports.lock().unwrap(), expected, "HTTP {status} {body}");
            assert_eq!(log.lock().unwrap().len(), 1);
        }
    }

    /// An environment-lane 401 has nobody to report to and latches nothing.
    #[tokio::test]
    async fn an_environment_401_is_never_reported_to_the_vault() {
        let (base, log) = stub(401, r#"{"detail":{"status":"invalid_api_key"}}"#).await;
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[("apikey:elevenlabs", "apikey")]);
        let (source, reports) =
            MockSource::serving(&[("apikey:elevenlabs", credential("vault-key", 5))]);
        let p = provider(
            Some(source),
            loader,
            "http://127.0.0.1:9",
            &[
                ("ELEVENLABS_API_KEY", "env-key"),
                ("ELEVENLABS_API_URL", &base),
            ],
        );
        let attempt = p.fetch_handle(&CredentialHandle::implicit()).await;
        assert_eq!(
            attempt.usage.unwrap_err().error_class(),
            "credential_rejected"
        );
        settle_reports().await;
        assert!(reports.lock().unwrap().is_empty());
        assert_eq!(
            log.lock().unwrap()[0].xi_api_key.as_deref(),
            Some("env-key")
        );
    }

    #[tokio::test]
    async fn a_deposit_without_a_key_is_credential_unusable_and_sends_nothing() {
        let (base, log) = stub(200, SUBSCRIPTION).await;
        let (source, reports) = MockSource::serving(&[("apikey:elevenlabs", credential("  ", 1))]);
        let p = provider(
            Some(source),
            Arc::new(VaultHandleLoader::default()),
            &base,
            &[],
        );
        let error = p.fetch_handle(&vault_handle()).await.usage.unwrap_err();
        assert_eq!(error.error_class(), "credential_unusable");
        assert!(log.lock().unwrap().is_empty());
        settle_reports().await;
        assert!(reports.lock().unwrap().is_empty());

        // A vault handle with no credential source wired is not "key absent".
        let unwired = provider(None, Arc::new(VaultHandleLoader::default()), &base, &[]);
        let error = unwired
            .fetch_handle(&vault_handle())
            .await
            .usage
            .unwrap_err();
        assert_ne!(error.error_class(), "credential_absent");
        assert!(log.lock().unwrap().is_empty());
    }

    #[test]
    fn refusal_codes_are_read_in_order_and_only_from_strings() {
        assert_eq!(
            refusal_kind(r#"{"detail":{"code":"unauthorized","status":"invalid_api_key"}}"#),
            RefusalKind::InvalidKey
        );
        assert_eq!(
            refusal_kind(r#"{"detail":{"code":123,"status":"missing_permissions"}}"#),
            RefusalKind::Other
        );
        assert_eq!(
            refusal_kind(r#"{"detail":"missing_permissions"}"#),
            RefusalKind::Other
        );
        assert_eq!(refusal_kind(r#"{"detail":null}"#), RefusalKind::Other);
        assert_eq!(refusal_kind(""), RefusalKind::Other);
    }
}
