//! Venice bearer-key balances from CodexBar v0.86.0,
//! `Sources/CodexBarCore/Resources/Plugins/venice.js`.

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use serde_json::value::RawValue;

use crate::credential_source::{
    get_vault_credential, report_vault_auth_failure, take_utf8_payload, CredentialSource,
    VaultGetError, VAULT_READ_MIN_TTL_MS,
};
use crate::http::{provider_client_without_redirects, JsonRequest};
use crate::model::{Amount, Pool, PoolBasis, PoolFunding, Usage};
use crate::money::parse_amount;
use crate::provider::{
    AccountObservation, CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider,
};
use crate::vault_handles::VaultHandleLoader;

const PROVIDER_NAME: &str = "venice";
const BILLING_URL: &str = "https://api.venice.ai/api/v1/billing/balance";
const RATE_LIMITS_URL: &str = "https://api.venice.ai/api/v1/api_keys/rate_limits";

type Object<'a> = BTreeMap<String, &'a RawValue>;

fn decode_error() -> FetchError {
    FetchError::Decode("Venice returned an invalid balance response".into())
}

fn object_field<'a>(object: &Object<'a>, field: &str) -> Result<Object<'a>, FetchError> {
    let raw = object.get(field).ok_or_else(decode_error)?;
    serde_json::from_str(raw.get()).map_err(|_| decode_error())
}

fn amount(raw: Option<&RawValue>, unit: &str) -> Result<Option<Amount>, FetchError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    // Keep the original JSON number's decimal text, not its nearest binary float.
    let text = raw.get();
    if text == "null" {
        return Ok(None);
    }
    let decoded;
    let text = if text.starts_with('"') {
        decoded = serde_json::from_str::<String>(text).map_err(|_| decode_error())?;
        &decoded
    } else {
        text
    };
    if text.is_empty() {
        return Ok(None);
    }
    parse_amount(text, unit).map(Some).ok_or_else(decode_error)
}

fn normalize_pools(body: &[u8], key_scope: bool) -> Result<Vec<Pool>, FetchError> {
    let envelope: Object = serde_json::from_slice(body).map_err(|_| decode_error())?;
    let (data, gate, diem_field, usd_field, allocation) = if key_scope {
        (
            object_field(&envelope, "data")?,
            "accessPermitted",
            "DIEM",
            "USD",
            None,
        )
    } else {
        if envelope
            .get("consumptionCurrency")
            .is_some_and(|raw| raw.get() != "null" && !raw.get().starts_with('"'))
        {
            return Err(decode_error());
        }
        let allocation = amount(envelope.get("diemEpochAllocation").copied(), "DIEM")?
            .filter(|value| value.minor > 0);
        (envelope, "canConsume", "diem", "usd", allocation)
    };
    let access_permitted = match data.get(gate).map(|raw| raw.get()) {
        Some("true") => true,
        Some("false") => false,
        _ => return Err(decode_error()),
    };
    let balances = object_field(&data, "balances")?;
    let diem = amount(balances.get(diem_field).copied(), "DIEM")?;
    let usd = amount(balances.get(usd_field).copied(), "USD")?;
    // The gate can close every pool, but permission to make API calls does not
    // say which denomination can be drawn on. Keep the two balances separate.
    let spendable = (!access_permitted).then_some(false);
    let mut pools = Vec::new();
    for (id, label, remaining, total) in [
        ("diem", "DIEM balance", diem, allocation),
        ("usd", "USD balance", usd, None),
    ] {
        if remaining.is_none() && total.is_none() {
            continue;
        }
        pools.push(Pool {
            id: id.into(),
            label: label.into(),
            funding: PoolFunding::Unknown,
            basis: if remaining.is_some() {
                PoolBasis::Reported
            } else {
                PoolBasis::Unstated
            },
            remaining,
            total,
            spendable,
            resets_at: None,
            expires_at: None,
            unlimited: None,
        });
    }
    if pools.is_empty() {
        return Err(FetchError::NoQuotaReported(
            "Venice did not report a USD or DIEM balance".into(),
        ));
    }
    Ok(pools)
}

pub struct VeniceProvider {
    billing_url: String,
    rate_limits_url: String,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
}

impl VeniceProvider {
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            billing_url: BILLING_URL.into(),
            rate_limits_url: RATE_LIMITS_URL.into(),
            credential_source,
            handle_loader,
        }
    }

    async fn read(&self, key: &str) -> Result<Vec<Pool>, FetchError> {
        let http = provider_client_without_redirects()?;
        let send = |url: &str| JsonRequest::get(url).bearer(key);
        let billing_status = match send(&self.billing_url)
            .send_provider_status_first(&http, PROVIDER_NAME)
            .await
        {
            Ok(response) if response.status == 200 => {
                return normalize_pools(&response.body, false)
            }
            Ok(response) => return Err(billing_failure(response.status)),
            // Billing needs Admin scope; a refusal alone cannot reject an inference key,
            // so it only selects the key-scoped route (nothing is reported here).
            Err(FetchError::ProviderStatus(status, _)) if matches!(status, 401 | 403) => status,
            Err(FetchError::ProviderStatus(status, _)) => return Err(billing_failure(status)),
            Err(error) => return Err(error),
        };
        match send(&self.rate_limits_url)
            .send_provider_status_first(&http, PROVIDER_NAME)
            .await
        {
            Ok(response) if response.status == 200 => normalize_pools(&response.body, true),
            Ok(response) => Err(key_failure(billing_status, response.status)),
            Err(FetchError::ProviderStatus(status, _)) => Err(key_failure(billing_status, status)),
            Err(error) => Err(error),
        }
    }
}

fn billing_failure(status: u16) -> FetchError {
    FetchError::Upstream(format!("Venice billing returned HTTP {status}"))
}

fn key_failure(billing_status: u16, status: u16) -> FetchError {
    let message = format!(
        "Venice billing returned HTTP {billing_status}; key balance returned HTTP {status}"
    );
    if status == 401 {
        FetchError::ProviderStatus(status, message)
    } else {
        FetchError::Upstream(message)
    }
}

#[async_trait]
impl UsageProvider for VeniceProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() {
            let handles = self.handle_loader.venice_handles()?;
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
                FetchError::NoSession("no apikey:venice vault deposit".into()),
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
        // The balance does not identify an account; remember only the served version.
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
                FetchError::CredentialUnusable("apikey:venice deposit is not an API key".into()),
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
    use serde_json::{json, Value};
    use tokio_util::sync::CancellationToken;

    const ID: &str = "apikey:venice:fixture";
    const KEY: &str = "venice-test";
    const BILLING_PATH: &str = "/api/v1/billing/balance";
    const KEY_PATH: &str = "/api/v1/api_keys/rate_limits";
    // Both response shapes come from CodexBar v0.86.0,
    // `Tests/CodexBarTests/VeniceUsageFetcherTests.swift`.
    const BILLING: &str = r#"{"canConsume":true,"consumptionCurrency":"DIEM",
        "balances":{"diem":"90.50","usd":"25.75"},"diemEpochAllocation":"100.0"}"#;
    const KEY_BALANCE: &str = r#"{"data":{"accessPermitted":true,"apiTier":{"id":"paid","isCharged":true},
        "balances":{"USD":12.5,"DIEM":0,"BUNDLED_CREDITS":0},"keyExpiration":null,"rateLimits":[]}}"#;

    fn provider(source: Option<Arc<dyn CredentialSource>>, base: &str) -> VeniceProvider {
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[(ID, "apikey")]);
        let mut provider = VeniceProvider::new_with_handle_loader(source, loader);
        provider.billing_url = format!("{base}{BILLING_PATH}");
        provider.rate_limits_url = format!("{base}{KEY_PATH}");
        provider
    }

    async fn wire_entry(provider: VeniceProvider) -> Value {
        let registry = Registry::new(vec![Box::new(provider)]);
        registry.refresh_tick(&CancellationToken::new()).await;
        let entries = registry.get_usage(Some("venice")).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        serde_json::to_value(&entries[0]).unwrap()
    }

    #[tokio::test]
    async fn billing_publishes_separate_exact_pools_without_windows() {
        let (base, served) = routes(|_, _| (200, BILLING.as_bytes().to_vec())).await;
        let (source, reports) = MockSource::serving(&[(ID, credential(KEY, 7))]);
        let wire = wire_entry(provider(Some(source), &base)).await;
        assert_eq!(wire["provider"], "venice");
        assert_eq!(wire["apiProvider"], "venice");
        assert_eq!(wire["source"], "vault");
        assert_eq!(wire["credentialRef"], ID);
        assert_eq!(wire["usage"], json!({}));
        assert!(wire.get("account").is_none());
        assert!(wire.get("errorClass").is_none());
        assert_eq!(
            wire["spend"],
            json!([
                {"id":"diem","label":"DIEM balance","funding":"unknown","basis":"reported",
                 "remaining":{"minor":9050,"exponent":2,"unit":"DIEM"},
                 "total":{"minor":1000,"exponent":1,"unit":"DIEM"}},
                {"id":"usd","label":"USD balance","funding":"unknown","basis":"reported",
                 "remaining":{"minor":2575,"exponent":2,"unit":"USD"}}
            ])
        );
        let requests = served.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, BILLING_PATH);
        assert_eq!(
            requests[0].authorization.as_deref(),
            Some("Bearer venice-test")
        );
        assert!(requests[0].query.is_empty());
        assert!(reports.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn inference_key_falls_back_on_both_admin_refusals_with_same_bearer() {
        for billing_status in [401, 403] {
            let (base, served) = routes(move |path, _| match path {
                BILLING_PATH => (
                    billing_status,
                    br#"{"error":"Admin API key required"}"#.to_vec(),
                ),
                KEY_PATH => (200, KEY_BALANCE.as_bytes().to_vec()),
                _ => (404, vec![]),
            })
            .await;
            let (source, reports) = MockSource::serving(&[(ID, credential(KEY, 7))]);
            let wire = wire_entry(provider(Some(source), &base)).await;
            assert!(wire.get("errorClass").is_none(), "{wire}");
            assert_eq!(
                wire["spend"],
                json!([
                    {"id":"diem","label":"DIEM balance","funding":"unknown","basis":"reported",
                     "remaining":{"minor":0,"exponent":0,"unit":"DIEM"}},
                    {"id":"usd","label":"USD balance","funding":"unknown","basis":"reported",
                     "remaining":{"minor":125,"exponent":1,"unit":"USD"}}
                ])
            );
            let requests = served.lock().unwrap();
            assert_eq!(requests.len(), 2);
            for (request, path) in requests.iter().zip([BILLING_PATH, KEY_PATH]) {
                assert_eq!(request.path, path);
                assert_eq!(request.authorization.as_deref(), Some("Bearer venice-test"));
                assert!(request.query.is_empty());
            }
            assert!(reports.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn denied_access_keeps_both_balances_and_debt_but_cannot_spend() {
        // The three blocked fallback fixtures retain DIEM, USD and signed debt.
        for (diem, usd, expected_diem, expected_usd) in [
            ("3.5", "0", (35, 1), (0, 0)),
            ("0", "12.5", (0, 0), (125, 1)),
            ("0", "-0.25", (0, 0), (-25, 2)),
        ] {
            let body = format!(
                r#"{{"data":{{"accessPermitted":false,"balances":{{"DIEM":{diem},"USD":{usd}}}}}}}"#
            );
            let pools = normalize_pools(body.as_bytes(), true).unwrap();
            for (pool, (unit, (minor, exponent))) in pools
                .iter()
                .zip([("DIEM", expected_diem), ("USD", expected_usd)])
            {
                assert_eq!(pool.spendable, Some(false));
                let amount = pool.remaining.as_ref().unwrap();
                assert_eq!(
                    (amount.unit.as_str(), amount.minor, amount.exponent),
                    (unit, minor, exponent)
                );
            }
            assert_eq!(pools.len(), 2);
        }
        // Billing uses a separate gate. Keep sub-cent precision instead of the
        // display rounding used by CodexBar, and keep both signs exact.
        for (usd, minor) in [("0.09549", 9549), ("-0.09549", -9549)] {
            let body = format!(
                r#"{{"canConsume":false,"consumptionCurrency":"USD","balances":{{"diem":3,"usd":{usd}}}}}"#
            );
            let pools = normalize_pools(body.as_bytes(), false).unwrap();
            assert_eq!(pools.len(), 2);
            let amount = pools[1].remaining.as_ref().unwrap();
            assert_eq!((amount.minor, amount.exponent), (minor, 5));
            assert!(pools.iter().all(|pool| pool.spendable == Some(false)));
        }
    }

    #[test]
    fn unknown_balances_do_not_publish_zero() {
        for body in [
            r#"{"canConsume":true,"consumptionCurrency":null,"balances":{"diem":null,"usd":null},"diemEpochAllocation":null}"#,
            r#"{"canConsume":false,"balances":{"usd":""}}"#,
        ] {
            let error = normalize_pools(body.as_bytes(), false).unwrap_err();
            assert_eq!(error.error_class(), "no_quota_reported");
        }
        let body = br#"{"canConsume":true,"balances":{"usd":900719925474099.13},"diemEpochAllocation":100.0}"#;
        let pools = normalize_pools(body, false).unwrap();
        assert_eq!(pools.len(), 2);
        assert_eq!(pools[0].basis, PoolBasis::Unstated);
        assert!(pools[0].remaining.is_none());
        assert_eq!(pools[0].total.as_ref().unwrap().minor, 1000);
        assert_eq!(
            pools[1].remaining.as_ref().unwrap().minor,
            90_071_992_547_409_913
        );
    }

    #[test]
    fn malformed_balances_fail_instead_of_reporting_zero() {
        for (key_scope, body) in [
            (false, "{ invalid json }"),
            (false, r#"[{"canConsume":true}]"#),
            (false, r#"{"canConsume":true,"balances":[null,0]}"#),
            (
                false,
                r#"{"canConsume":true,"consumptionCurrency":false,"balances":{"usd":4}}"#,
            ),
            (false, r#"{"canConsume":true,"balances":{"usd":"null"}}"#),
            (
                false,
                r#"{"canConsume":true,"balances":{"usd":0.0000000001}}"#,
            ),
            (
                false,
                r#"{"canConsume":true,"balances":{"diem":true,"usd":4}}"#,
            ),
            (
                false,
                r#"{"canConsume":true,"balances":{"usd":"private-response-marker"}}"#,
            ),
            (
                true,
                r#"{"data":[{"accessPermitted":true,"balances":{"USD":4}}]}"#,
            ),
            (true, r#"{"data":{"balances":{"USD":4}}}"#),
            (
                true,
                r#"{"data":{"accessPermitted":"true","balances":{"USD":4}}}"#,
            ),
        ] {
            let error = normalize_pools(body.as_bytes(), key_scope).unwrap_err();
            assert_eq!(error.error_class(), "decode_failed", "{body}");
            assert!(!error.to_string().contains("private-response-marker"));
        }
    }

    #[tokio::test]
    async fn fallback_status_decides_whether_the_vault_key_is_rejected() {
        // A scope refusal is not an authentication rejection, in either order.
        for (billing, fallback, class) in [
            (401, 403, "upstream_failed"),
            (403, 401, "credential_rejected"),
            (403, 403, "upstream_failed"),
            (401, 401, "credential_rejected"),
            (401, 429, "upstream_failed"),
            (401, 503, "upstream_failed"),
        ] {
            let (base, served) = routes(move |path, _| {
                let status = match path {
                    BILLING_PATH => billing,
                    KEY_PATH => fallback,
                    _ => 404,
                };
                (status, b"private-response-marker venice-test".to_vec())
            })
            .await;
            let (source, reports) = MockSource::serving(&[(ID, credential(KEY, 7))]);
            let wire = wire_entry(provider(Some(source), &base)).await;
            assert_eq!(
                wire["errorClass"], class,
                "{billing} then {fallback}: {wire}"
            );
            let error = wire["error"].as_str().unwrap();
            assert!(
                error.contains(&format!("billing returned HTTP {billing}")),
                "{error}"
            );
            assert!(
                error.contains(&format!("key balance returned HTTP {fallback}")),
                "{error}"
            );
            assert!(!error.contains("private-response-marker") && !error.contains(KEY));
            assert!(wire.get("spend").is_none());
            assert_eq!(served.lock().unwrap().len(), 2);
            tokio::task::yield_now().await;
            let expected = if fallback == 401 {
                vec![(ID.to_string(), 401, 7)]
            } else {
                vec![]
            };
            assert_eq!(*reports.lock().unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn billing_server_error_does_not_call_key_scope() {
        let (base, served) = routes(|_, _| (500, b"{}".to_vec())).await;
        let (source, reports) = MockSource::serving(&[(ID, credential(KEY, 7))]);
        let wire = wire_entry(provider(Some(source), &base)).await;
        assert_eq!(wire["errorClass"], "upstream_failed");
        assert!(wire["error"].as_str().unwrap().contains("HTTP 500"));
        let requests = served.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, BILLING_PATH);
        assert!(reports.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn neither_scope_follows_redirects() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let (target, diverted) = routes(|_, _| (200, BILLING.as_bytes().to_vec())).await;
        for auth_fallback in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let redirect = format!("HTTP/1.1 302 Found\r\nLocation: {target}/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let server = tokio::spawn(async move {
                if auth_fallback {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    crate::loopback::read_request(&mut stream).await;
                    stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                }
                let (mut stream, _) = listener.accept().await.unwrap();
                crate::loopback::read_request(&mut stream).await;
                stream.write_all(redirect.as_bytes()).await.unwrap();
            });
            let error = provider(None, &base).read(KEY).await.unwrap_err();
            assert_eq!(error.error_class(), "upstream_failed");
            assert!(error.to_string().contains("HTTP 302"), "{error}");
            server.await.unwrap();
            assert!(diverted.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn one_scoped_vault_key_routes_without_guessing_an_account() {
        let registry = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
        assert!(registry.provider_names().contains(&"venice"));
        let (source, _) = MockSource::serving(&[]);
        let loader = Arc::new(VaultHandleLoader::default());
        let provider = VeniceProvider::new_with_handle_loader(Some(source), Arc::clone(&loader));
        assert_eq!(
            provider.billing_url,
            "https://api.venice.ai/api/v1/billing/balance"
        );
        assert_eq!(
            provider.rate_limits_url,
            "https://api.venice.ai/api/v1/api_keys/rate_limits"
        );
        loader.await_first_answer();
        assert!(provider.handles().is_err(), "could not look is not absence");
        for id in ["apikey:venice", ID] {
            loader.install_rows_for_test(&[(id, "apikey"), ("apikey:venice-other", "apikey")]);
            assert_eq!(
                provider.handles().unwrap(),
                vec![CredentialHandle::scoped(id, "apikey")]
            );
        }
        loader.install_rows_for_test(&[("apikey:venice", "apikey"), (ID, "apikey")]);
        assert!(loader.venice_handles().unwrap().is_empty());
        assert_eq!(
            provider.handles().unwrap(),
            vec![CredentialHandle::implicit()]
        );
        let attempt = provider.fetch_handle(&CredentialHandle::implicit()).await;
        assert_eq!(
            attempt.usage.unwrap_err().error_class(),
            "credential_absent"
        );
    }

    #[tokio::test]
    async fn unusable_vault_key_sends_nothing() {
        let (base, served) = routes(|_, _| (200, KEY_BALANCE.as_bytes().to_vec())).await;
        let (source, reports) = MockSource::serving(&[(ID, credential("key\r\nheader", 7))]);
        let provider = provider(Some(source), &base);
        let attempt = provider
            .fetch_handle(&CredentialHandle::scoped(ID, "apikey"))
            .await;
        assert_eq!(
            attempt.usage.unwrap_err().error_class(),
            "credential_unusable"
        );
        assert!(served.lock().unwrap().is_empty());
        assert!(reports.lock().unwrap().is_empty());
    }
}
