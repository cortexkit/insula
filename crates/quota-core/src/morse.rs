//! Morse key budgets and account balances, from CodexBar v0.86.0's
//! `Sources/CodexBarCore/Resources/Plugins/morse.ts`.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;

use crate::credential_source::{
    get_vault_credential, report_vault_auth_failure, take_utf8_payload, CredentialSource,
    VaultGetError, VAULT_READ_MIN_TTL_MS,
};
use crate::http::{provider_client_without_redirects, JsonRequest};
use crate::model::{Amount, Pool, PoolBasis, PoolFunding, Usage};
use crate::provider::{
    AccountObservation, CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider,
};
use crate::vault_handles::VaultHandleLoader;

const PROVIDER_NAME: &str = "morse";
const KEY_URL: &str = "https://inference.trymorse.ai/v1/key";
// Match the safe-integer range accepted by the upstream plugin.
const MAX_MICRODOLLARS: i64 = 9_007_199_254_740_991;

fn decode_error() -> FetchError {
    FetchError::Decode("Morse returned an unrecognized key budget or balance".into())
}

fn microdollars(value: &Value, minimum: i64) -> Result<Amount, FetchError> {
    let minor = value
        .as_i64()
        .filter(|minor| (minimum..=MAX_MICRODOLLARS).contains(minor))
        .ok_or_else(decode_error)?;
    Ok(Amount {
        minor,
        exponent: 6,
        unit: "USD".into(),
    })
}

fn reported_pool(
    id: &str,
    label: &str,
    remaining: Amount,
    total: Option<Amount>,
    resets_at: Option<String>,
) -> Pool {
    Pool {
        id: id.into(),
        label: label.into(),
        funding: PoolFunding::Unknown,
        remaining: Some(remaining),
        total,
        basis: PoolBasis::Reported,
        spendable: None,
        resets_at,
        expires_at: None,
        unlimited: None,
    }
}

fn normalize_pools(body: &[u8]) -> Result<Vec<Pool>, FetchError> {
    let key: Value = serde_json::from_slice(body).map_err(|_| decode_error())?;
    let mut pools = Vec::new();
    let limit = &key["spend_limit"];
    if !limit.is_null() {
        let total = microdollars(&limit["limit_micros"], 0)?;
        // The spend counter is required, but the live remainder is authoritative.
        microdollars(&limit["spent_micros"], 0)?;
        let remaining = microdollars(&key["spend_remaining"]["micros"], 0)?;
        let resets_at = if limit["reset"].as_str() == Some("never") {
            None
        } else {
            limit["resets_at"]
                .as_str()
                .and_then(|date| DateTime::parse_from_rfc3339(date).ok())
                .map(|date| {
                    date.with_timezone(&Utc)
                        .to_rfc3339_opts(SecondsFormat::AutoSi, true)
                })
        };
        pools.push(reported_pool(
            "key_budget",
            "Key budget",
            remaining,
            Some(total),
            resets_at,
        ));
    }
    // The account balance does not increase what a capped key can spend.
    let balance = &key["account"]["balance_micros"];
    if !balance.is_null() {
        pools.push(reported_pool(
            "account_balance",
            "Account balance",
            microdollars(balance, -MAX_MICRODOLLARS)?,
            None,
            None,
        ));
    }
    if pools.is_empty() {
        return Err(decode_error());
    }
    Ok(pools)
}

pub struct MorseProvider {
    url: String,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
}

impl MorseProvider {
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            url: KEY_URL.into(),
            credential_source,
            handle_loader,
        }
    }

    async fn read(&self, key: &str) -> Result<Vec<Pool>, FetchError> {
        let http = provider_client_without_redirects()?;
        let response = JsonRequest::get(&self.url)
            .bearer(key)
            .send_provider_status_first(&http, PROVIDER_NAME)
            .await
            .map_err(|error| match error {
                // Permission refusal is not proof of a dead key. Do not quote
                // response bodies: even an error can contain key material.
                FetchError::ProviderStatus(401, _) => {
                    FetchError::ProviderStatus(401, "Morse rejected the API key".into())
                }
                FetchError::ProviderStatus(status, _) => {
                    FetchError::Upstream(format!("Morse returned HTTP {status}"))
                }
                other => other,
            })?;
        if response.status != 200 {
            return Err(FetchError::Upstream(format!(
                "Morse returned HTTP {}",
                response.status
            )));
        }
        normalize_pools(&response.body)
    }
}

#[async_trait]
impl UsageProvider for MorseProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() {
            let handles = self.handle_loader.morse_handles()?;
            if !handles.is_empty() {
                return Ok(handles);
            }
        }
        Ok(vec![CredentialHandle::implicit()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if !handle.is_vault() {
            return FetchAttempt::failure(
                None,
                None,
                FetchError::NoSession("no apikey:morse vault deposit".into()),
            );
        }
        let Some(source) = &self.credential_source else {
            return FetchAttempt::unverified_vault_failure(VaultGetError::Permanent);
        };
        let mut credential = match get_vault_credential(source, handle, VAULT_READ_MIN_TTL_MS).await
        {
            Ok(credential) => credential,
            Err(error) => return FetchAttempt::unverified_vault_failure(error),
        };
        // The key response does not identify an account; retain the served
        // version so a replacement key cannot inherit stale pool values.
        let observed = Some(AccountObservation::new(
            None,
            Some(credential.record_version),
        ));
        let key = match take_utf8_payload(&mut credential.payload) {
            Ok(key) => key,
            Err(error) => return FetchAttempt::failure(observed, Some("vault".into()), error),
        };
        let key = key.trim();
        if key.is_empty() || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return FetchAttempt::failure(
                observed,
                Some("vault".into()),
                FetchError::CredentialUnusable("apikey:morse deposit is not an API key".into()),
            );
        }
        match self.read(key).await {
            Ok(pools) => {
                let mut attempt = FetchAttempt::success(observed, "vault", Usage::default());
                attempt.pools = Some(pools);
                attempt
            }
            Err(error) => {
                report_vault_auth_failure(Some(source), handle, credential.record_version, &error);
                FetchAttempt::failure(observed, Some("vault".into()), error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vercel::testkit::{credential, routes, MockSource};
    use crate::Registry;
    use serde_json::json;
    use tokio_util::sync::CancellationToken;

    const ID: &str = "apikey:morse:fixture";
    // Redacted GET /v1/key bodies from CodexBar v0.86.0,
    // TestsPlugin/MorsePluginTests.swift (limitedKey and unlimitedKey).
    const CAPPED: &str = r#"{"object":"key","id":"<key-id>","name":"example","prefix":"morse-test",
    "created_at":"2026-11-24T04:31:29.020797Z","revoked_at":null,"last_used_at":"2026-11-30T09:30:49.229605Z",
    "expires_at":null,"status":"active",
    "allowed_ips":[],"min_privacy":"anon","min_tier":"anon","sealed_only":false,"privacy_veil":false,
    "forward_settings":true,"spend_limit":{"limit_micros":3000000,"limit_credits":300,"reset":"never",
    "spent_micros":244598,"spent_credits":24.4598,"resets_at":null},
    "account":{"rate_limit_rpm":60,"concurrency_limit":5},"spend_remaining":{"micros":2755402,"credits":275.5402}}"#;
    const UNCAPPED: &str = r#"{"object":"key","id":"<key-id>","name":"example","prefix":"morse-test","status":"active","spend_limit":null,
    "account":{"balance_micros":1234567,"balance_credits":123.4567,"rate_limit_rpm":600,"concurrency_limit":10}}"#;

    // Minimal bodies for varying amounts, following the same tagged Swift fixtures.
    fn key(limit: &str, spent: &str, remaining: &str, reset_fields: &str) -> String {
        format!(
            r#"{{"spend_limit":{{"limit_micros":{limit},"spent_micros":{spent}{reset_fields}}},
            "account":{{"rate_limit_rpm":60,"concurrency_limit":5}},"spend_remaining":{{"micros":{remaining}}}}}"#
        )
    }

    fn balance(micros: &str) -> String {
        format!(
            r#"{{"spend_limit":null,"account":{{"balance_micros":{micros},"rate_limit_rpm":60}}}}"#
        )
    }

    fn handle() -> CredentialHandle {
        CredentialHandle::scoped(ID, "apikey")
    }

    fn provider(source: Option<Arc<dyn CredentialSource>>, base: &str) -> MorseProvider {
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[(ID, "apikey")]);
        let mut provider = MorseProvider::new_with_handle_loader(source, loader);
        provider.url = format!("{base}/v1/key");
        provider
    }

    async fn wire_entry(provider: MorseProvider) -> Value {
        let registry = Registry::new(vec![Box::new(provider)]);
        registry.refresh_tick(&CancellationToken::new()).await;
        let entries = registry.get_usage(Some("morse")).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        serde_json::to_value(&entries[0]).unwrap()
    }

    #[tokio::test]
    async fn capped_key_publishes_only_its_exact_budget_without_windows() {
        let (base, request) = crate::loopback::serve_once(200, CAPPED.as_bytes().to_vec()).await;
        let (source, reports) = MockSource::serving(&[(ID, credential("morse-test-key", 7))]);
        let wire = wire_entry(provider(Some(source), &base)).await;
        assert_eq!(wire["provider"], "morse");
        assert_eq!(wire["source"], "vault");
        assert_eq!(wire["usage"], json!({}));
        assert!(wire.get("account").is_none());
        assert!(wire.get("errorClass").is_none());
        assert_eq!(
            wire["spend"],
            json!([{
                "id": "key_budget", "label": "Key budget", "funding": "unknown", "basis": "reported",
                "remaining": {"minor": 2755402, "exponent": 6, "unit": "USD"},
                "total": {"minor": 3000000, "exponent": 6, "unit": "USD"}
            }])
        );
        let request = request.await.unwrap();
        assert!(request.starts_with("GET /v1/key HTTP/1.1\r\n"));
        assert!(request
            .lines()
            .any(|line| line == "authorization: Bearer morse-test-key"));
        assert!(reports.lock().unwrap().is_empty());
    }

    #[test]
    fn uncapped_keys_publish_only_signed_account_balances() {
        for (body, minor) in [
            (UNCAPPED.into(), 1_234_567_i64),
            (balance("-1250000"), -1_250_000),
            (balance("0"), 0),
            (balance("-9007199254740991"), -9_007_199_254_740_991),
            (r#"{"account":{"balance_micros":1}}"#.into(), 1),
        ] {
            let pools = normalize_pools(body.as_bytes()).unwrap();
            assert_eq!(
                serde_json::to_value(pools).unwrap(),
                json!([{
                    "id": "account_balance", "label": "Account balance", "funding": "unknown",
                    "basis": "reported", "remaining": {"minor": minor, "exponent": 6, "unit": "USD"}
                }])
            );
        }
    }

    #[test]
    fn a_balance_and_a_key_remainder_are_separate_overlapping_constraints() {
        let body = br#"{"spend_limit":{"limit_micros":9007199254740991,"spent_micros":0},
            "spend_remaining":{"micros":1234567},"account":{"balance_micros":10000000}}"#;
        let pools = normalize_pools(body).unwrap();
        assert_eq!(pools.len(), 2);
        assert_eq!(pools[0].id, "key_budget");
        assert_eq!(pools[0].remaining.as_ref().unwrap().minor, 1_234_567);
        assert_eq!(
            pools[0].total.as_ref().unwrap().minor,
            9_007_199_254_740_991
        );
        assert_eq!(pools[1].id, "account_balance");
        assert_eq!(pools[1].remaining.as_ref().unwrap().minor, 10_000_000);
        assert!(pools.iter().all(|pool| pool.spendable.is_none()));
    }

    #[test]
    fn only_a_readable_stated_reset_publishes_a_pool_reset_not_an_expiry() {
        // The monthly amount and timestamp are from the tagged Swift fixture.
        for (reset_fields, expected) in [
            (
                r#", "reset":"monthly","resets_at":"2026-12-01T00:00:00Z""#,
                Some("2026-12-01T00:00:00Z"),
            ),
            (
                r#", "reset":"never","resets_at":"2026-12-01T00:00:00Z""#,
                None,
            ),
            (r#", "reset":"monthly""#, None),
            (r#", "reset":"monthly","resets_at":"not-a-date""#, None),
        ] {
            let body = key("5000000", "1250000", "3750000", reset_fields);
            let pools = normalize_pools(body.as_bytes()).unwrap();
            let wire = serde_json::to_value(&pools[0]).unwrap();
            assert_eq!(wire.get("resetsAt").and_then(Value::as_str), expected);
            assert!(wire.get("expiresAt").is_none());
            assert_eq!(wire["total"]["minor"], 5_000_000);
            assert_eq!(wire["remaining"]["minor"], 3_750_000);
        }
    }

    #[test]
    fn exhausted_and_zero_caps_publish_stated_zero_remainders() {
        for (limit, spent, total) in [("3000000", "3100000", 3_000_000), ("0", "0", 0)] {
            let body = key(limit, spent, "0", r#", "reset":"never","resets_at":null"#);
            let pools = normalize_pools(body.as_bytes()).unwrap();
            assert_eq!(pools.len(), 1);
            assert_eq!(pools[0].id, "key_budget");
            assert_eq!(pools[0].total.as_ref().unwrap().minor, total);
            assert_eq!(pools[0].remaining.as_ref().unwrap().minor, 0);
        }
    }

    #[test]
    fn malformed_or_missing_amounts_fail_without_disclosure() {
        // Invalid amounts and missing reported remainder from CodexBar v0.86.0,
        // TestsPlugin/MorsePluginTests.swift.
        for body in [
            "not-json".into(),
            "[]".into(),
            "{}".into(),
            r#"{"spend_limit":null,"account":{}}"#.into(),
            r#"{"spend_limit":[],"account":{"balance_micros":1000000}}"#.into(),
            r#"{"spend_limit":{"limit_micros":3000000,"spent_micros":1000000,"reset":"never"}}"#
                .into(),
            balance(r#""1000000""#),
            balance("1000000.5"),
            balance("1e309"),
            balance("-9007199254740992"),
            key("null", "0", "0", ""),
            key("3000000", r#""private-response-marker""#, "0", ""),
            key("3000000", "true", "0", ""),
            key("3000000", "0", "-1", ""),
        ] {
            let error = normalize_pools(body.as_bytes()).expect_err(&body);
            assert_eq!(error.error_class(), "decode_failed", "{body}");
            assert!(!error.to_string().contains("private-response-marker"));
        }
    }

    #[tokio::test]
    async fn only_a_401_reports_the_served_key_and_refusals_do_not_leak() {
        // HTTP refusal cases from CodexBar v0.86.0, TestsPlugin/MorsePluginTests.swift.
        for (status, class) in [
            (401, "credential_rejected"),
            (403, "upstream_failed"),
            (429, "upstream_failed"),
            (500, "upstream_failed"),
            (404, "upstream_failed"),
            (201, "upstream_failed"),
        ] {
            let (base, served) =
                routes(move |_, _| (status, b"private-response-marker morse-test-key".to_vec()))
                    .await;
            let (source, reports) = MockSource::serving(&[(ID, credential("morse-test-key", 7))]);
            let wire = wire_entry(provider(Some(source), &base)).await;
            assert_eq!(wire["errorClass"], class, "HTTP {status}");
            let error = wire["error"].as_str().unwrap();
            assert!(error.contains(&format!("HTTP {status}")), "{error}");
            assert!(!error.contains("private-response-marker"));
            assert!(!error.contains("morse-test-key"));
            assert!(wire.get("spend").is_none());
            tokio::task::yield_now().await;
            let expected = if status == 401 {
                vec![(ID.to_string(), 401, 7)]
            } else {
                vec![]
            };
            assert_eq!(*reports.lock().unwrap(), expected, "HTTP {status}");
            assert_eq!(served.lock().unwrap().len(), 1, "HTTP {status}: no retries");
        }
    }

    #[tokio::test]
    async fn absent_invalid_and_unenumerated_keys_send_nothing() {
        let (base, served) = routes(|_, _| (200, CAPPED.as_bytes().to_vec())).await;
        let absent = provider(None, &base);
        assert_eq!(
            absent.handles().unwrap(),
            vec![CredentialHandle::implicit()]
        );
        let attempt = absent.fetch_handle(&CredentialHandle::implicit()).await;
        assert_eq!(
            attempt.usage.unwrap_err().error_class(),
            "credential_absent"
        );

        let mut invalid_utf8 = credential("", 5);
        invalid_utf8.payload = vec![0xff];
        for (bad, class) in [
            (credential("", 3), "credential_unusable"),
            (credential("key\r\nheader", 4), "credential_unusable"),
            (invalid_utf8, "decode_failed"),
        ] {
            let version = bad.record_version;
            let (source, reports) = MockSource::serving(&[(ID, bad)]);
            let attempt = provider(Some(source), &base).fetch_handle(&handle()).await;
            assert_eq!(attempt.usage.unwrap_err().error_class(), class);
            assert_eq!(attempt.observed.unwrap().record_version, Some(version));
            assert!(reports.lock().unwrap().is_empty());
        }

        let (source, _) = MockSource::serving(&[]);
        let loader = Arc::new(VaultHandleLoader::default());
        loader.await_first_answer();
        let awaiting = MorseProvider::new_with_handle_loader(Some(source), loader);
        assert!(awaiting.handles().is_err(), "could not look is not absence");
        assert!(served.lock().unwrap().is_empty());
    }

    #[test]
    fn default_registry_routes_bare_and_suffixed_morse_keys() {
        let registry = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
        assert!(registry.provider_names().contains(&"morse"));
        let (source, _) = MockSource::serving(&[]);
        let loader = Arc::new(VaultHandleLoader::default());
        let provider = MorseProvider::new_with_handle_loader(Some(source), Arc::clone(&loader));
        assert_eq!(provider.url, "https://inference.trymorse.ai/v1/key");
        for id in ["apikey:morse", ID] {
            loader.install_rows_for_test(&[(id, "apikey"), ("apikey:morse-other", "apikey")]);
            assert_eq!(
                provider.handles().unwrap(),
                vec![CredentialHandle::scoped(id, "apikey")]
            );
        }
        loader.install_rows_for_test(&[("apikey:morse", "apikey"), (ID, "apikey")]);
        assert_eq!(
            provider.handles().unwrap(),
            ["apikey:morse", ID].map(|id| CredentialHandle::scoped(id, "apikey"))
        );
    }
}
