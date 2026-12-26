//! Read Mistral's explicit API allowances using a vault API key. The endpoint
//! returns budget utilization, not prepaid credits or billing history.
//!
//! CodexBar v0.87.0's [API strategy][request], [validator][parser], and
//! [window mapping][windows] describe the budget endpoint and reply.
//!
//! [request]: https://github.com/steipete/CodexBar/blob/v0.87.0/Sources/CodexBarCore/Providers/Mistral/MistralBudgetFetchStrategy.swift
//! [parser]: https://github.com/steipete/CodexBar/blob/v0.87.0/Sources/CodexBarCore/Providers/Mistral/MistralSubscriptionBudgetParser.swift
//! [windows]: https://github.com/steipete/CodexBar/blob/v0.87.0/Sources/CodexBarCore/Providers/Mistral/MistralProviderDescriptor.swift

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::credential_source::{
    get_vault_credential, report_vault_auth_failure, take_utf8_payload, CredentialSource,
    VaultGetError, VAULT_READ_MIN_TTL_MS,
};
use crate::http::{provider_client_without_redirects, Header, JsonRequest};
use crate::model::{ExtraWindow, RateWindow, Usage};
use crate::provider::{
    AccountObservation, CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider,
};
use crate::vault_handles::VaultHandleLoader;

const PROVIDER_NAME: &str = "mistral";
const BUDGET_URL: &str = "https://api.mistral.ai/v1/billing/budget";

#[derive(Deserialize)]
struct Budget {
    initial_budget: f64,
    usage_percentage: f64,
    currency: String,
    reset_at: Option<String>,
}

fn malformed_budget() -> FetchError {
    FetchError::Decode("Mistral returned malformed budget data".into())
}

fn budget_window(raw: Option<&RawValue>) -> Result<Option<RateWindow>, FetchError> {
    let Some(raw) = raw.filter(|raw| raw.get() != "null") else {
        return Ok(None);
    };
    if !raw.get().starts_with('{') {
        return Err(malformed_budget());
    }
    let budget: Budget = serde_json::from_str(raw.get()).map_err(|_| malformed_budget())?;
    if !budget.initial_budget.is_finite()
        || budget.initial_budget <= 0.0
        || !budget.usage_percentage.is_finite()
        || budget.usage_percentage < 0.0
        || budget.currency.trim().is_empty()
        || !(budget.initial_budget * (budget.usage_percentage / 100.0)).is_finite()
    {
        return Err(malformed_budget());
    }
    let resets_at = budget
        .reset_at
        .and_then(|date| DateTime::parse_from_rfc3339(&date).ok())
        .map(|date| {
            date.with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::AutoSi, true)
        });
    Ok(Some(RateWindow {
        used_percent: budget.usage_percentage.min(100.0),
        resets_at,
        raw_used_percent: None,
        window_kind: None,
        window_minutes: None,
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: None,
    }))
}

fn normalize(body: &[u8]) -> Result<Usage, FetchError> {
    // Keep each budget raw until it is decoded on its own. For example, an
    // out-of-range number in the API budget must not hide a valid Vibe budget.
    let budgets: HashMap<String, &RawValue> =
        serde_json::from_slice(body).map_err(|_| malformed_budget())?;
    let api = budget_window(budgets.get("api_budget").copied());
    let vibe = budget_window(budgets.get("vibe_budget").copied());
    match (&api, &vibe) {
        (Ok(Some(_)), _) | (_, Ok(Some(_))) => {}
        (Ok(None), Ok(None)) => {
            return Err(FetchError::NoQuotaReported(
                "Mistral reported neither an API nor a Vibe budget".into(),
            ));
        }
        _ => return Err(malformed_budget()),
    }
    Ok(Usage {
        primary: api.ok().flatten(),
        extra_rate_windows: vibe.ok().flatten().map(|window| {
            vec![ExtraWindow {
                id: Some("mistral-monthly-plan".into()),
                title: Some("Monthly Plan".into()),
                window: Some(window),
            }]
        }),
        ..Usage::default()
    })
}

pub struct MistralProvider {
    url: String,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
}

impl MistralProvider {
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            url: BUDGET_URL.into(),
            credential_source,
            handle_loader,
        }
    }

    async fn read(&self, key: &str) -> Result<Usage, FetchError> {
        let http = provider_client_without_redirects()?;
        let response = JsonRequest::get(&self.url)
            .header(Header {
                name: "x-api-key",
                value: key.into(),
            })
            .timeout(Duration::from_secs(4))
            .send_raw_selecting_body(&http, |status| status == 200)
            .await?;
        // A scope refusal is not evidence that the credential itself is dead.
        match response.status {
            200 => normalize(&response.body),
            401 => Err(FetchError::ProviderStatus(
                401,
                "Mistral rejected the API key (HTTP 401)".into(),
            )),
            // Readers hide an account without a quota, and here somebody has to act.
            403 => Err(FetchError::known(
                "Give the key the right see_org_inference_usage. Mistral refused it (HTTP 403)."
                    .into(),
                crate::causes::KnownCause::KeyLacksRight,
            )),
            status => Err(FetchError::Upstream(format!(
                "Mistral returned HTTP {status}"
            ))),
        }
    }
}

#[async_trait]
impl UsageProvider for MistralProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() {
            let handles = self.handle_loader.mistral_handles()?;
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
                FetchError::NoSession("no apikey:mistral vault deposit".into()),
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
        // The budget response does not verify an account. Retain the served
        // version so a replacement key cannot inherit a stale reading.
        let observed = Some(AccountObservation::new(
            None,
            Some(credential.record_version),
        ));
        let key = match take_utf8_payload(&mut credential.payload) {
            Ok(key) => key,
            Err(error) => return FetchAttempt::failure(observed, Some("vault".into()), error),
        };
        let key = key.trim();
        if key.is_empty() || !key.bytes().all(|byte| (33..=126).contains(&byte)) {
            return FetchAttempt::failure(
                observed,
                Some("vault".into()),
                FetchError::CredentialUnusable("apikey:mistral deposit is not an API key".into()),
            );
        }
        match self.read(key).await {
            Ok(usage) => FetchAttempt::success(observed, "vault", usage),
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
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    const ID: &str = "apikey:mistral:fixture";
    const KEY: &str = "synthetic-key";
    // The successful GET and Vibe-only response come from CodexBar's budget tests:
    // https://github.com/steipete/CodexBar/blob/v0.87.0/TestsLinux/MistralBudgetAPITests.swift
    const BOTH: &str = r#"{"api_budget":{"initial_budget":30,"usage_percentage":20,"currency":"EUR",
    "reset_at":"2026-12-01T00:00:00Z"},"vibe_budget":{"initial_budget":300,"usage_percentage":45,"currency":"EUR"}}"#;
    const VIBE_ONLY: &str = r#"{"api_budget":{"currency":null},
    "vibe_budget":{"initial_budget":300,"usage_percentage":0,"currency":"EUR"}}"#;

    fn provider(source: Option<Arc<dyn CredentialSource>>, base: &str) -> MistralProvider {
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[(ID, "apikey")]);
        let mut provider = MistralProvider::new_with_handle_loader(source, loader);
        provider.url = format!("{base}/v1/billing/budget");
        provider
    }

    async fn wire_entry(provider: MistralProvider) -> Value {
        let registry = Registry::new(vec![Box::new(provider)]);
        registry.refresh_tick(&CancellationToken::new()).await;
        let entries = registry.get_usage(Some("mistral")).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        serde_json::to_value(&entries[0]).unwrap()
    }

    #[tokio::test]
    async fn budget_get_uses_only_the_api_key_and_publishes_windows_not_spend() {
        let (base, request) = crate::loopback::serve_once(200, BOTH.as_bytes().to_vec()).await;
        let (source, reports) = MockSource::serving(&[(ID, credential(KEY, 7))]);
        let wire = wire_entry(provider(Some(source), &base)).await;
        assert_eq!(wire["provider"], "mistral");
        assert_eq!(wire["apiProvider"], "mistral");
        assert_eq!(wire["source"], "vault");
        assert!(wire.get("account").is_none());
        assert!(wire.get("errorClass").is_none());
        assert!(wire.get("spend").is_none());
        assert_eq!(
            wire["usage"],
            json!({
                "primary": {"usedPercent": 20.0, "resetsAt": "2026-12-01T00:00:00Z"},
                "extraRateWindows": [{"id": "mistral-monthly-plan", "title": "Monthly Plan", "window": {"usedPercent": 45.0}}]
            })
        );
        let request = request.await.unwrap();
        assert!(request.starts_with("GET /v1/billing/budget HTTP/1.1\r\n"));
        assert!(request
            .lines()
            .any(|line| line == "accept: application/json"));
        assert!(request
            .lines()
            .any(|line| line == "x-api-key: synthetic-key"));
        assert!(!request.lines().any(|line| {
            let name = line.split_once(':').map_or(line, |(name, _)| name);
            name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("cookie")
        }));
        assert!(reports.lock().unwrap().is_empty());
    }

    #[test]
    fn either_budget_survives_an_unusable_sibling() {
        let vibe_only = json!({
            "extraRateWindows": [{"id": "mistral-monthly-plan", "title": "Monthly Plan", "window": {"usedPercent": 0.0}}]
        });
        for body in [
            VIBE_ONLY,
            r#"{"vibe_budget":{"initial_budget":300,"usage_percentage":0,"currency":"EUR"}}"#,
            r#"{"api_budget":{"initial_budget":1e309,"usage_percentage":10,"currency":"EUR"},
            "vibe_budget":{"initial_budget":300,"usage_percentage":0,"currency":"EUR"}}"#,
        ] {
            assert_eq!(
                serde_json::to_value(normalize(body.as_bytes()).unwrap()).unwrap(),
                vibe_only
            );
        }
        let api_only =
            br#"{"api_budget":{"initial_budget":30,"usage_percentage":112,"currency":" EUR ",
        "reset_at":"not-a-date"},"vibe_budget":false}"#;
        assert_eq!(
            serde_json::to_value(normalize(api_only).unwrap()).unwrap(),
            json!({"primary": {"usedPercent": 100.0}})
        );
    }

    #[test]
    fn absent_budgets_are_distinct_from_unreadable_budgets() {
        for (body, expected) in [
            ("{}", "no_quota_reported"),
            (
                r#"{"api_budget":null,"vibe_budget":null}"#,
                "no_quota_reported",
            ),
            ("", "decode_failed"),
            ("synthetic-private-response", "decode_failed"),
            ("[]", "decode_failed"),
            ("null", "decode_failed"),
            (r#"{"api_budget":[30,20,"EUR",null]}"#, "decode_failed"),
            (
                r#"{"api_budget":{"initial_budget":30,"usage_percentage":-1,"currency":"EUR"}}"#,
                "decode_failed",
            ),
            (
                r#"{"api_budget":{"initial_budget":0,"usage_percentage":0,"currency":"EUR"}}"#,
                "decode_failed",
            ),
            (
                r#"{"vibe_budget":{"initial_budget":30,"usage_percentage":0,"currency":" "}}"#,
                "decode_failed",
            ),
            (
                r#"{"api_budget":{"initial_budget":30,"usage_percentage":"20","currency":"EUR"}}"#,
                "decode_failed",
            ),
        ] {
            let error = normalize(body.as_bytes()).unwrap_err();
            assert_eq!(error.error_class(), expected, "{body}");
            assert!(!error.to_string().contains("synthetic-private-response"));
        }
    }

    #[tokio::test]
    async fn only_a_401_reports_the_served_key_and_refusals_do_not_leak() {
        // Use the tagged budget tests' refusal statuses, except that a 403
        // does not invalidate the key in insula.
        for (status, class) in [
            (401, "credential_rejected"),
            (403, "credential_unusable"),
            (429, "upstream_failed"),
            (500, "upstream_failed"),
            (201, "upstream_failed"),
        ] {
            let (base, served) =
                routes(move |_, _| (status, b"synthetic-private-response synthetic-key".to_vec()))
                    .await;
            let (source, reports) = MockSource::serving(&[(ID, credential(KEY, 7))]);
            let wire = wire_entry(provider(Some(source), &base)).await;
            assert_eq!(wire["errorClass"], class, "HTTP {status}");
            let error = wire["error"].as_str().unwrap();
            assert!(error.contains(&format!("HTTP {status}")), "{error}");
            assert!(!error.contains("synthetic-private-response"));
            assert!(!error.contains(KEY));
            tokio::task::yield_now().await;
            let expected = if status == 401 {
                vec![(ID.to_string(), 401, 7)]
            } else {
                vec![]
            };
            assert_eq!(*reports.lock().unwrap(), expected, "HTTP {status}");
            assert_eq!(
                served.lock().unwrap().len(),
                1,
                "HTTP {status}: no fallback"
            );
        }
    }

    #[tokio::test]
    async fn redirects_do_not_forward_the_api_key() {
        let (target, served) = routes(|_, _| (200, BOTH.as_bytes().to_vec())).await;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let redirect = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            crate::loopback::read_request(&mut stream).await;
            let reply = format!(
                "HTTP/1.1 302 Found\r\nLocation: {target}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        });
        let (source, reports) = MockSource::serving(&[(ID, credential(KEY, 7))]);
        let wire = wire_entry(provider(Some(source), &base)).await;
        assert_eq!(wire["errorClass"], "upstream_failed");
        assert_eq!(wire["error"], "upstream error: Mistral returned HTTP 302");
        redirect.await.unwrap();
        assert!(served.lock().unwrap().is_empty());
        assert!(reports.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn missing_and_malformed_keys_never_send_a_request() {
        let (base, served) = routes(|_, _| (200, BOTH.as_bytes().to_vec())).await;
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
            (credential("bad\r\nkey", 4), "credential_unusable"),
            (credential("not-ascii-Δ", 6), "credential_unusable"),
            (invalid_utf8, "decode_failed"),
        ] {
            let version = bad.record_version;
            let (source, reports) = MockSource::serving(&[(ID, bad)]);
            let attempt = provider(Some(source), &base)
                .fetch_handle(&CredentialHandle::scoped(ID, "apikey"))
                .await;
            assert_eq!(attempt.usage.unwrap_err().error_class(), class);
            assert_eq!(attempt.observed.unwrap().record_version, Some(version));
            assert!(reports.lock().unwrap().is_empty());
        }
        let (source, _) = MockSource::serving(&[]);
        let loader = Arc::new(VaultHandleLoader::default());
        loader.await_first_answer();
        let awaiting = MistralProvider::new_with_handle_loader(Some(source), loader);
        assert!(awaiting.handles().is_err(), "could not look is not absence");
        assert!(served.lock().unwrap().is_empty());
    }

    #[test]
    fn default_registry_routes_every_mistral_key_and_no_cookie() {
        // CodexBar's routing tests separate the API key from the browser account:
        // https://github.com/steipete/CodexBar/blob/v0.87.0/Tests/CodexBarTests/MistralAPIRoutingTests.swift
        let registry = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
        assert!(registry.provider_names().contains(&"mistral"));
        let (source, _) = MockSource::serving(&[]);
        let loader = Arc::new(VaultHandleLoader::default());
        let provider = MistralProvider::new_with_handle_loader(Some(source), Arc::clone(&loader));
        assert_eq!(provider.url, "https://api.mistral.ai/v1/billing/budget");
        for id in ["apikey:mistral", ID] {
            loader.install_rows_for_test(&[
                (id, "apikey"),
                ("apikey:mistral-other", "apikey"),
                ("cookie:mistral.ai", "cookie"),
            ]);
            assert_eq!(
                provider.handles().unwrap(),
                vec![CredentialHandle::scoped(id, "apikey")]
            );
        }
        loader.install_rows_for_test(&[("apikey:mistral", "apikey"), (ID, "apikey")]);
        assert_eq!(
            provider.handles().unwrap(),
            ["apikey:mistral", ID].map(|id| CredentialHandle::scoped(id, "apikey"))
        );
    }
}
