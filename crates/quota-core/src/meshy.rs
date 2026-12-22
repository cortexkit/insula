//! Meshy's API credit balance, with no inferred quota period.
//!
//! Ported from CodexBar v0.88.0:
//! `Sources/CodexBarCore/Resources/Plugins/meshy.ts` and
//! `Sources/CodexBarCore/Providers/Meshy/MeshyProviderDescriptor.swift`.
//! Fixtures come from that tag's `TestsPlugin/MeshyPluginTests.swift`;
//! no live Meshy key was available for verification.
//!
//! Credential: a vault deposit under `apikey:meshy` when one exists, otherwise
//! `MESHY_API_KEY`, the variable upstream reads.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::value::RawValue;

use crate::credential_source::CredentialSource;
use crate::http::JsonRequest;
use crate::model::{Amount, Pool, PoolBasis, PoolFunding, Usage};
use crate::provider::{CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider};
use crate::vault_handles::VaultHandleLoader;
use crate::vercel::{default_env, EnvLookup};

pub const PROVIDER_NAME: &str = "meshy";
/// The only origin the API key is ever sent to.
const API_BASE: &str = "https://api.meshy.ai";
const BALANCE_PATH: &str = "/openapi/v2/balance";
const KEY_ENV: &str = "MESHY_API_KEY";
const CREDIT_UNIT: &str = "meshy-credit";

/// Decode failures never quote the body: it may echo the request.
fn decode() -> FetchError {
    FetchError::Decode("meshy: unrecognized balance response".to_string())
}

/// Read a JSON number that is a whole, non-negative count of credits.
///
/// The text is parsed as an integer, never through a float, so a large balance
/// keeps every digit. Upstream stops at 2^53 - 1 because its numbers are
/// floats; this reads anything that fits the wire's 64-bit amount. `125.0` is
/// the same whole number as `125`. A quoted number, `null` or a Boolean keeps
/// its JSON spelling here, so it fails to parse instead of being converted.
fn whole_credits(raw: &RawValue) -> Option<i64> {
    let text = raw.get();
    let whole = match text.split_once('.') {
        Some((whole, fraction)) if fraction.bytes().all(|b| b == b'0') => whole,
        Some(_) => return None,
        None => text,
    };
    whole.parse().ok().filter(|credits| *credits >= 0)
}

fn normalize(body: &[u8]) -> Result<Pool, FetchError> {
    // A map rather than a struct: serde would also fill a struct from a bare
    // JSON array, and an array is not a balance response.
    let fields: HashMap<String, &RawValue> = serde_json::from_slice(body).map_err(|_| decode())?;
    let credits = fields
        .get("balance")
        .and_then(|raw| whole_credits(raw))
        .ok_or_else(decode)?;
    Ok(Pool {
        id: "balance".to_string(),
        label: "Available credits".to_string(),
        // The one balance adds monthly and permanent credits together, so it
        // cannot say whether spending it costs money.
        funding: PoolFunding::Unknown,
        basis: PoolBasis::Reported,
        remaining: Some(Amount {
            minor: credits,
            exponent: 0,
            unit: CREDIT_UNIT.to_string(),
        }),
        total: None,
        spendable: None,
        // The response can carry a reset time for the monthly part. It does not
        // reset this combined balance, so it is not published here.
        resets_at: None,
        expires_at: None,
        unlimited: None,
    })
}

pub struct MeshyProvider {
    base: String,
    http: reqwest::Client,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    env: EnvLookup,
}

impl MeshyProvider {
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            base: API_BASE.to_string(),
            http: crate::http::provider_client(),
            credential_source,
            handle_loader,
            env: default_env(),
        }
    }

    async fn read(&self, key: &str) -> Result<Pool, FetchError> {
        if key.is_empty() || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(FetchError::CredentialUnusable(
                "meshy: the configured value is not an API key".to_string(),
            ));
        }
        let response = JsonRequest::get(format!("{}{BALANCE_PATH}", self.base))
            .bearer(key)
            .send_provider_status_first(&self.http, PROVIDER_NAME)
            .await
            .map_err(|error| match error {
                // Refusal excerpts are dropped entirely: upstream can echo secrets.
                FetchError::ProviderStatus(401, _) => {
                    FetchError::ProviderStatus(401, "meshy: API key rejected".to_string())
                }
                // This includes 403: a refused permission is not evidence of a
                // dead key, so the last reading stays and a retry follows.
                FetchError::ProviderStatus(status, _) => {
                    FetchError::Upstream(format!("meshy: HTTP {status}"))
                }
                other => other,
            })?;
        if response.status != 200 {
            return Err(FetchError::Upstream(format!(
                "meshy: HTTP {}",
                response.status
            )));
        }
        normalize(&response.body)
    }

    async fn fetch_vault(&self, handle: &CredentialHandle) -> FetchAttempt {
        let Some(source) = &self.credential_source else {
            return FetchAttempt::unverified_vault_failure(
                crate::credential_source::VaultGetError::Permanent,
            );
        };
        let mut credential = match crate::credential_source::get_vault_credential(
            source,
            handle,
            crate::credential_source::VAULT_READ_MIN_TTL_MS,
        )
        .await
        {
            Ok(credential) => credential,
            Err(error) => return FetchAttempt::unverified_vault_failure(error),
        };
        let result = match crate::credential_source::take_utf8_payload(&mut credential.payload) {
            Ok(key) => self.read(key.trim()).await,
            Err(error) => Err(error),
        };
        if let Err(error) = &result {
            crate::credential_source::report_vault_auth_failure(
                Some(source),
                handle,
                credential.record_version,
                error,
            );
        }
        attempt_from(result, "vault")
    }

    async fn fetch_env(&self) -> FetchAttempt {
        let Some(key) = (self.env)(KEY_ENV) else {
            return FetchAttempt::failure(
                None,
                None,
                FetchError::NoSession(format!("no {KEY_ENV} and no apikey:meshy vault deposit")),
            );
        };
        attempt_from(self.read(&key).await, "api")
    }
}

fn attempt_from(result: Result<Pool, FetchError>, source: &str) -> FetchAttempt {
    match result {
        Ok(pool) => {
            let mut attempt = FetchAttempt::success(None, source, Usage::default());
            attempt.pools = Some(vec![pool]);
            attempt
        }
        Err(error) => FetchAttempt::failure(None, Some(source.to_string()), error),
    }
}

#[async_trait]
impl UsageProvider for MeshyProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() {
            let vault = self.handle_loader.meshy_handles()?;
            if !vault.is_empty() {
                // The response names no account, so an environment key beside a
                // deposit would be a second row nothing can tell apart.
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
    use crate::vercel::testkit::{credential, routes, Log, MockSource, Reports};

    // CodexBar v0.88.0, TestsPlugin/MeshyPluginTests.swift, total-balance test.
    const BALANCE: &str = r#"{"balance":125,"monthly_credits":50,"permanent_credits":75,"monthly_resets_at":1793491200000}"#;
    const KEY: &str = "meshy_fixture";
    const ID: &str = "apikey:meshy:fixture";

    fn handle() -> CredentialHandle {
        CredentialHandle::scoped(ID, "apikey")
    }

    fn credits(minor: i64) -> Option<Amount> {
        Some(Amount {
            minor,
            exponent: 0,
            unit: "meshy-credit".to_string(),
        })
    }

    fn with_env(mut provider: MeshyProvider, base: &str, key: Option<&str>) -> MeshyProvider {
        provider.base = base.to_string();
        let key = key.map(str::to_string);
        provider.env = Arc::new(move |name| key.clone().filter(|_| name == "MESHY_API_KEY"));
        provider
    }

    /// A provider reading only the environment.
    fn env_provider(base: &str, key: Option<&str>) -> MeshyProvider {
        let provider =
            MeshyProvider::new_with_handle_loader(None, Arc::new(VaultHandleLoader::default()));
        with_env(provider, base, key)
    }

    /// A provider whose vault holds `deposit`, on a host that also sets the
    /// environment variable.
    fn vault_provider(base: &str, deposit: &str) -> (MeshyProvider, Reports) {
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[(ID, "apikey")]);
        let (source, reports) = MockSource::serving(&[(ID, credential(deposit, 7))]);
        let provider = MeshyProvider::new_with_handle_loader(Some(source), loader);
        (with_env(provider, base, Some("env-key")), reports)
    }

    async fn meshy(status: u16, body: &str) -> (String, Log) {
        let body = body.as_bytes().to_vec();
        routes(move |_, _| (status, body.clone())).await
    }

    async fn settled(reports: &Reports) -> Vec<(String, u16, u64)> {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        reports.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn the_balance_is_one_credit_pool_without_total_reset_or_window() {
        let (base, served) = meshy(200, BALANCE).await;
        let attempt = env_provider(&base, Some(KEY))
            .fetch_handle(&CredentialHandle::implicit())
            .await;
        assert_eq!(attempt.source.as_deref(), Some("api"));
        assert!(attempt.observed.is_none());
        assert_eq!(attempt.usage.unwrap(), Usage::default());
        let pools = attempt.pools.unwrap();
        assert_eq!(
            pools.len(),
            1,
            "the monthly and permanent parts are already inside the balance"
        );
        let pool = &pools[0];
        assert_eq!(pool.id, "balance");
        assert_eq!(pool.remaining, credits(125));
        assert_eq!(pool.basis, PoolBasis::Reported);
        assert_eq!(pool.funding, PoolFunding::Unknown);
        assert_eq!(pool.total, None);
        assert_eq!(pool.spendable, None);
        assert_eq!(pool.resets_at, None);
        assert_eq!(pool.expires_at, None);
        assert_eq!(pool.unlimited, None);
        let requests = served.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/openapi/v2/balance");
        assert!(requests[0].query.is_empty());
        assert_eq!(
            requests[0].authorization.as_deref(),
            Some("Bearer meshy_fixture")
        );
    }

    #[tokio::test]
    async fn a_zero_balance_is_a_healthy_reading() {
        let (base, _) = meshy(200, r#"{"balance":0}"#).await;
        let attempt = env_provider(&base, Some(KEY))
            .fetch_handle(&CredentialHandle::implicit())
            .await;
        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        assert_eq!(attempt.pools.unwrap()[0].remaining, credits(0));
    }

    #[test]
    fn whole_balances_keep_every_digit() {
        for (balance, expected) in [
            ("9007199254740993", 9_007_199_254_740_993),
            ("9223372036854775807", i64::MAX),
            ("125.0", 125),
        ] {
            let body = format!(r#"{{"balance":{balance}}}"#);
            assert_eq!(
                normalize(body.as_bytes()).unwrap().remaining,
                credits(expected),
                "{balance}"
            );
        }
    }

    #[test]
    fn missing_or_invalid_balances_are_decode_failed_and_never_echoed() {
        // The invalid bodies of upstream's test, except 2^53, which only its
        // float numbers cannot hold; then an array, an overflow and a cut body.
        for body in [
            "not-json",
            "[]",
            "{}",
            r#"{"balance":null}"#,
            r#"{"balance":"private-response-marker"}"#,
            r#"{"balance":true}"#,
            r#"{"balance":-1}"#,
            r#"{"balance":0.5}"#,
            r#"{"balance":"125"}"#,
            "[125]",
            r#"{"balance":9223372036854775808}"#,
            r#"{"balance":125"#,
            r#"{"monthly_credits":50,"permanent_credits":75}"#,
        ] {
            let error = normalize(body.as_bytes()).unwrap_err();
            assert_eq!(error.error_class(), "decode_failed", "{body}");
            assert!(!error.to_string().contains("private-response-marker"));
        }
    }

    #[tokio::test]
    async fn only_a_401_rejects_and_reports_the_served_vault_key() {
        for (status, class) in [
            (401, "credential_rejected"),
            (403, "upstream_failed"),
            (429, "upstream_failed"),
            (500, "upstream_failed"),
            (404, "upstream_failed"),
            (201, "upstream_failed"),
        ] {
            let (base, served) = meshy(status, "private-response-marker vault-key").await;
            let (provider, reports) = vault_provider(&base, "vault-key");
            let attempt = provider.fetch_handle(&handle()).await;
            assert_eq!(attempt.source.as_deref(), Some("vault"));
            assert!(attempt.pools.is_none());
            let error = attempt.usage.unwrap_err();
            assert_eq!(error.error_class(), class, "HTTP {status}");
            assert_eq!(
                crate::refresh::classify(&error) == crate::refresh::FetchClass::Transient,
                status != 401,
                "HTTP {status}"
            );
            for secret in ["private-response-marker", "vault-key"] {
                assert!(!error.to_string().contains(secret), "{error}");
            }
            let expected = if status == 401 {
                vec![(ID.to_string(), 401, 7)]
            } else {
                Vec::new()
            };
            assert_eq!(settled(&reports).await, expected, "HTTP {status}");
            assert_eq!(served.lock().unwrap().len(), 1, "no retries");
        }
    }

    #[tokio::test]
    async fn an_environment_401_is_rejected_and_never_reported_to_the_vault() {
        let (base, _) = meshy(401, "").await;
        let (provider, reports) = vault_provider(&base, "vault-key");
        let attempt = provider.fetch_handle(&CredentialHandle::implicit()).await;
        assert_eq!(attempt.source.as_deref(), Some("api"));
        assert_eq!(
            attempt.usage.unwrap_err().error_class(),
            "credential_rejected"
        );
        assert!(settled(&reports).await.is_empty());
    }

    #[tokio::test]
    async fn a_vault_deposit_replaces_the_environment_key() {
        let (base, served) = meshy(200, BALANCE).await;
        let (provider, reports) = vault_provider(&base, " vault-key\n");
        let handles = provider.handles().unwrap();
        assert_eq!(handles, vec![handle()]);
        let attempt = provider.fetch_handle(&handles[0]).await;
        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert_eq!(attempt.pools.unwrap()[0].remaining, credits(125));
        let requests = served.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].authorization.as_deref(),
            Some("Bearer vault-key")
        );
        assert!(settled(&reports).await.is_empty());

        // The same host without a deposit uses the environment.
        let (source, _) = MockSource::serving(&[]);
        let provider = with_env(
            MeshyProvider::new_with_handle_loader(
                Some(source),
                Arc::new(VaultHandleLoader::default()),
            ),
            &base,
            Some("env-key"),
        );
        assert_eq!(
            provider.handles().unwrap(),
            vec![CredentialHandle::implicit()]
        );
    }

    #[tokio::test]
    async fn no_key_anywhere_is_credential_absent_and_sends_nothing() {
        let (base, served) = meshy(200, BALANCE).await;
        let attempt = env_provider(&base, None)
            .fetch_handle(&CredentialHandle::implicit())
            .await;
        assert!(attempt.pools.is_none());
        assert_eq!(
            attempt.usage.unwrap_err().error_class(),
            "credential_absent"
        );
        assert!(served.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_unusable_key_sends_nothing_and_is_not_an_absent_one() {
        let (base, served) = meshy(200, BALANCE).await;
        for key in ["  ", "key\r\nheader", "key with spaces"] {
            let (provider, reports) = vault_provider(&base, key);
            let error = provider.fetch_handle(&handle()).await.usage.unwrap_err();
            assert_eq!(error.error_class(), "credential_unusable", "{key:?}");
            assert!(settled(&reports).await.is_empty());
        }
        let error = env_provider(&base, Some("key with spaces"))
            .fetch_handle(&CredentialHandle::implicit())
            .await
            .usage
            .unwrap_err();
        assert_eq!(error.error_class(), "credential_unusable");
        assert!(served.lock().unwrap().is_empty());
    }

    #[test]
    fn a_vault_that_has_not_answered_is_not_an_absent_credential() {
        let (source, _) = MockSource::serving(&[]);
        let loader = Arc::new(VaultHandleLoader::default());
        loader.await_first_answer();
        let provider = MeshyProvider::new_with_handle_loader(Some(source), loader);
        assert!(provider.handles().is_err());
    }

    #[test]
    fn meshy_is_registered_and_only_its_own_vault_family_routes_to_it() {
        let registry = crate::Registry::with_defaults(crate::config::QuotaConfig::default(), None);
        assert!(registry.provider_names().contains(&"meshy"));
        let loader = Arc::new(VaultHandleLoader::default());
        for id in ["apikey:meshy", ID] {
            loader.install_rows_for_test(&[(id, "apikey"), ("apikey:meshy-other", "apikey")]);
            assert_eq!(
                loader.meshy_handles().unwrap(),
                vec![CredentialHandle::scoped(id, "apikey")]
            );
        }
        assert_eq!(API_BASE, "https://api.meshy.ai");
    }
}
