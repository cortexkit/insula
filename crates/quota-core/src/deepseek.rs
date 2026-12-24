//! DeepSeek — a prepaid balance and nothing else.
//!
//! This endpoint reports no rate-window fields at all, so there is no window to
//! normalize and the account's whole standing is whatever credit remains.
//!
//! DeepSeek states granted and purchased credit as separate live remainders,
//! rather than as grants with consumption tracked against their sum. A consumer
//! policy naming one pool -- "spend only granted credit" -- is therefore exact
//! here rather than a ceiling, which is why these pools carry
//! `PoolBasis::Reported`.
//!
//! - Endpoint: `GET https://api.deepseek.com/user/balance`, bearer API key.
//! - Documented at <https://api-docs.deepseek.com/api/get-user-balance>.

use async_trait::async_trait;
use serde::Deserialize;
use std::sync::Arc;

use crate::credential_source::CredentialSource;
use crate::env;
use crate::http::JsonRequest;
use crate::model::{Pool, PoolBasis, PoolFunding, Usage};
use crate::money::parse_amount;
use crate::provider::{CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider};
use crate::vault_handles::VaultHandleLoader;
use crate::LOG_TAG;

const BALANCE_URL: &str = "https://api.deepseek.com/user/balance";
const ENV_KEYS: &[&str] = &["DEEPSEEK_API_KEY", "DEEPSEEK_TOKEN"];
const OPENCODE_PROVIDER: &str = "deepseek";

/// The documented response shape.
///
/// Every amount arrives as a **string**, which is deliberate on DeepSeek's part
/// and preserved here: see [`parse_amount`].
#[derive(Debug, Deserialize)]
struct BalanceResponse {
    is_available: Option<bool>,
    balance_infos: Option<Vec<BalanceInfo>>,
}

#[derive(Debug, Deserialize)]
struct BalanceInfo {
    currency: Option<String>,
    /// Present in the payload and deliberately unpublished: it is the sum of the
    /// two pools below, and emitting it as a third pool would have a consumer
    /// adding up its own money twice.
    ///
    /// Kept in the struct so the documented shape stays visible here, and so a
    /// future reader sees that its absence from the output is a decision.
    #[allow(dead_code)]
    total_balance: Option<String>,
    granted_balance: Option<String>,
    topped_up_balance: Option<String>,
}

/// Build the pools DeepSeek reports for one currency.
///
/// `granted` and `topped_up` are published as separate pools because DeepSeek
/// states each as its own live remainder. `total_balance` is deliberately not
/// published as a third pool: it is the sum of the other two, and a consumer
/// adding up pools would count the money twice.
fn pools_from(info: &BalanceInfo) -> Vec<Pool> {
    let unit = info.currency.as_deref().unwrap_or("").trim();
    if unit.is_empty() {
        // Without a denomination an amount states a quantity of nothing. Better
        // to publish no pool than a number a consumer cannot interpret.
        return Vec::new();
    }

    let mut pools = Vec::new();
    let mut push = |raw: &Option<String>, id: &str, label: &str, funding: PoolFunding| {
        let Some(text) = raw.as_deref() else {
            return;
        };
        let Some(amount) = parse_amount(text, unit) else {
            return;
        };
        pools.push(Pool {
            id: id.to_string(),
            label: label.to_string(),
            funding,
            remaining: Some(amount),
            total: None,
            // DeepSeek states each remainder directly, so a policy keyed on one
            // pool is exact here rather than a ceiling.
            basis: PoolBasis::Reported,
            // DeepSeek publishes no per-pool enable flag. Absent, not guessed:
            // `is_available` is an account-level statement and saying it applies
            // to each pool would be this module's inference, not DeepSeek's.
            spendable: None,
            resets_at: None,
            expires_at: None,
            unlimited: None,
        });
    };

    push(
        &info.granted_balance,
        "granted_balance",
        "Granted credit",
        PoolFunding::Granted,
    );
    push(
        &info.topped_up_balance,
        "topped_up_balance",
        "Purchased credit",
        PoolFunding::Purchased,
    );
    pools
}

/// Turn a response body into the pools to publish.
pub fn normalize_pools(body: &[u8]) -> Result<Vec<Pool>, FetchError> {
    let response: BalanceResponse =
        crate::unread_keys::decode_reporting_unread("deepseek", body)
            .map_err(|error| FetchError::Decode(format!("deepseek: {error}")))?;

    let Some(infos) = response.balance_infos else {
        return Err(FetchError::Decode(
            "deepseek: response carries no balance_infos".to_string(),
        ));
    };

    let pools: Vec<Pool> = infos.iter().flat_map(pools_from).collect();

    // Nothing publishable came out of the payload: no currency block at all, or
    // every amount in them unreadable. That is a decode failure rather than an
    // account with no money, and the two call for opposite responses --
    // publishing it as "no pools" would report a parse problem as a financial
    // fact, and a consumer would stop routing here rather than retrying.
    if pools.is_empty() {
        return Err(FetchError::Decode(
            "deepseek: no readable balance in any currency".to_string(),
        ));
    }

    Ok(pools)
}

/// Whether DeepSeek reports the balance as insufficient to serve API calls.
///
/// The upstream field is `is_available`, documented as "whether the user's
/// balance is sufficient for API calls" -- a statement about spending capacity,
/// not about whether the account exists or is enabled. The threshold is not
/// documented.
///
/// Only the negative is propagated onto pools. `false` means no call will be
/// served, which is true of every pool at once and is therefore safe to state
/// about each. `true` says the account can serve calls overall, which is not a
/// claim about any individual pool, so marking pools spendable from it would
/// publish this module's inference as DeepSeek's word.
fn balance_insufficient(body: &[u8]) -> bool {
    serde_json::from_slice::<BalanceResponse>(body)
        .ok()
        .and_then(|response| response.is_available)
        .is_some_and(|available| !available)
}

/// The first environment key, without the quotes a pasted value can still carry.
///
/// DeepSeek refuses a key sent with them, which would read as a dead key.
fn env_key(lookup: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<String> {
    ENV_KEYS.iter().find_map(|name| {
        env::first_env_from(&[name], &lookup)
            .and_then(|key| crate::text::strip_wrapping_quotes(&key))
    })
}

pub struct DeepSeekProvider {
    url: String,
    http: reqwest::Client,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
}

impl DeepSeekProvider {
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            url: BALANCE_URL.to_string(),
            http: crate::http::provider_client(),
            credential_source,
            handle_loader,
        }
    }

    fn report_auth_failure(
        &self,
        handle: &CredentialHandle,
        record_version: u64,
        error: &FetchError,
    ) {
        crate::credential_source::report_vault_auth_failure(
            self.credential_source.as_ref(),
            handle,
            record_version,
            error,
        );
    }

    /// The API key, from the environment or the shared auth store.
    ///
    /// Both are checked because a host may have either: the environment is the
    /// documented way to configure this provider, and the auth store is where a
    /// user who signed in through another tool already has the same key.
    fn api_key() -> Result<Option<String>, FetchError> {
        if let Some(key) = env_key(|name| std::env::var_os(name)) {
            return Ok(Some(key));
        }
        Ok(
            match crate::opencode_auth::read_provider(OPENCODE_PROVIDER)? {
                Some(crate::opencode_auth::OpencodeAuth::Api { key }) => Some(key),
                // An OAuth entry under this name is not this provider's credential:
                // the balance endpoint takes an API key, and sending an access token
                // would produce a 401 recorded as a rejected credential.
                Some(crate::opencode_auth::OpencodeAuth::Oauth { .. }) | None => None,
            },
        )
    }

    async fn fetch_with_key(&self, key: &str) -> Result<Vec<Pool>, FetchError> {
        let body = JsonRequest::get(&self.url)
            .bearer(key)
            .send(&self.http)
            .await?;
        let mut pools = normalize_pools(&body)?;
        // Insufficient overall means no pool can currently fund a call, which is
        // a per-pool fact worth stating. Sufficient overall is not.
        if balance_insufficient(&body) {
            for pool in &mut pools {
                pool.spendable = Some(false);
            }
        }
        Ok(pools)
    }

    async fn fetch_vault(&self, handle: &CredentialHandle) -> FetchAttempt {
        let handle_id = handle.stable_id();
        let Some(credential_source) = self.credential_source.as_ref() else {
            return FetchAttempt::unverified_vault_failure(
                crate::credential_source::VaultGetError::Permanent,
            );
        };
        let mut credential = match crate::credential_source::get_vault_credential(
            credential_source,
            handle,
            crate::credential_source::VAULT_READ_MIN_TTL_MS,
        )
        .await
        {
            Ok(credential) => credential,
            Err(error) => {
                eprintln!(
                    "{LOG_TAG} warning: deepseek vault credential.get failed ({handle_id}): {error:?}"
                );
                return FetchAttempt::unverified_vault_failure(error);
            }
        };
        let record_version = credential.record_version;
        let key = match crate::credential_source::take_utf8_payload(&mut credential.payload) {
            Ok(value) => value,
            Err(error) => return FetchAttempt::failure(None, None, error),
        };

        let result = JsonRequest::get(&self.url)
            .bearer(&key)
            .send_provider_status_first(&self.http, "deepseek")
            .await
            .map(|response| response.body)
            .and_then(|body| {
                let mut pools = normalize_pools(&body)?;
                if balance_insufficient(&body) {
                    for pool in &mut pools {
                        pool.spendable = Some(false);
                    }
                }
                Ok(pools)
            });
        if let Err(error) = &result {
            self.report_auth_failure(handle, record_version, error);
        }
        match result {
            Ok(pools) => {
                let mut attempt = FetchAttempt::success(None, "vault", Usage::default());
                attempt.pools = Some(pools);
                attempt
            }
            Err(error) => FetchAttempt::failure(None, Some("vault".to_string()), error),
        }
    }
}

#[async_trait]
impl UsageProvider for DeepSeekProvider {
    fn name(&self) -> &'static str {
        "deepseek"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() {
            let vault = self.handle_loader.deepseek_handles()?;
            if !vault.is_empty() {
                // Vault-only custody once an apikey handle exists: a static API
                // key carries no inline account identity, so keeping the local
                // lane alongside a vault lane would force the emission gate to
                // collapse both into one unlabelled row with an arbitrary
                // winner. And the migration case is precisely that the key has
                // LEFT the file and been replaced by a pointer, so there is no
                // competing local value -- only garbage that produces a 401.
                return Ok(vault);
            }
        }
        Ok(vec![CredentialHandle::implicit()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.is_vault() {
            return self.fetch_vault(handle).await;
        }
        let key = match Self::api_key() {
            Ok(Some(key)) => key,
            Ok(None) => {
                return FetchAttempt::failure(
                    None,
                    None,
                    FetchError::NoSession(
                        "no DEEPSEEK_API_KEY and no deepseek entry in the opencode auth store"
                            .to_string(),
                    ),
                );
            }
            Err(error) => return FetchAttempt::failure(None, None, error),
        };

        let pools = match self.fetch_with_key(&key).await {
            Ok(pools) => pools,
            Err(error) => return FetchAttempt::failure(None, None, error),
        };

        // No windows: this endpoint reports no rate-window fields, so an empty
        // `Usage` beside a non-empty pool list is the honest shape. The wire
        // checker accepts that combination for exactly this case.
        let mut attempt = FetchAttempt::success(None, "api", Usage::default());
        attempt.pools = Some(pools);
        attempt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Amount;

    /// Live-shape fixture from the published documentation, values as sent.
    ///
    /// Synthetic in the sense that it was transcribed from DeepSeek's own
    /// example rather than captured from an account, but the SHAPE is the
    /// documented one: amounts as strings, currency alongside.
    const DOC_FIXTURE: &[u8] = br#"{
        "is_available": true,
        "balance_infos": [
          { "currency": "CNY",
            "total_balance": "110.00",
            "granted_balance": "10.00",
            "topped_up_balance": "100.00" }
        ]
    }"#;

    #[test]
    fn a_key_pasted_with_quotes_is_sent_without_them() {
        let key = |set: &[(&str, &str)]| {
            env_key(|name| {
                set.iter()
                    .find(|(known, _)| *known == name)
                    .map(|(_, value)| (*value).into())
            })
        };
        for raw in ["sk-fixture", " \"sk-fixture\" ", "'sk-fixture'"] {
            assert_eq!(
                key(&[("DEEPSEEK_API_KEY", raw)]).as_deref(),
                Some("sk-fixture")
            );
        }
        // Quotes around nothing are no key, so the next variable is read.
        assert_eq!(
            key(&[
                ("DEEPSEEK_API_KEY", "\"\""),
                ("DEEPSEEK_TOKEN", "sk-second")
            ])
            .as_deref(),
            Some("sk-second")
        );
        assert_eq!(key(&[]), None);
    }

    #[test]
    fn the_documented_payload_yields_a_granted_and_a_purchased_pool() {
        let pools = normalize_pools(DOC_FIXTURE).expect("documented shape must parse");

        assert_eq!(pools.len(), 2, "one pool per stated remainder: {pools:?}");
        assert_eq!(pools[0].id, "granted_balance");
        assert_eq!(pools[0].funding, PoolFunding::Granted);
        assert_eq!(
            pools[0].remaining,
            Some(Amount {
                minor: 1000,
                exponent: 2,
                unit: "CNY".to_string()
            })
        );
        assert_eq!(pools[1].id, "topped_up_balance");
        assert_eq!(pools[1].funding, PoolFunding::Purchased);
        assert_eq!(
            pools[1].remaining,
            Some(Amount {
                minor: 10_000,
                exponent: 2,
                unit: "CNY".to_string()
            })
        );
    }

    /// The total is not published as a pool.
    ///
    /// It is the sum of the other two, so a consumer adding pools to find what
    /// an account holds would count every unit twice and route as though it had
    /// double the credit.
    #[test]
    fn the_total_is_not_published_as_a_third_pool() {
        let pools = normalize_pools(DOC_FIXTURE).expect("parses");
        assert!(
            !pools.iter().any(|pool| pool.id.contains("total")),
            "total must not be a pool: {pools:?}"
        );
        let summed: i64 = pools
            .iter()
            .filter_map(|pool| pool.remaining.as_ref().map(|amount| amount.minor))
            .sum();
        assert_eq!(summed, 11_000, "the pools must sum to the stated total");
    }

    /// A body whose amounts are all unreadable is a decode failure, not an
    /// account with no money.
    ///
    /// Publishing it as "no pools" would report a parsing problem as a financial
    /// fact, and the two call for opposite responses: one is retried and fixed,
    /// the other is a reason to stop routing here.
    #[test]
    fn a_body_with_no_readable_amount_is_a_decode_error() {
        let body = br#"{ "is_available": true,
            "balance_infos": [ { "currency": "USD", "granted_balance": "1,000.00" } ] }"#;
        assert!(matches!(normalize_pools(body), Err(FetchError::Decode(_))));
    }

    /// An amount with no currency states a quantity of nothing.
    #[test]
    fn an_amount_without_a_currency_is_not_published() {
        let body = br#"{ "is_available": true,
            "balance_infos": [ { "granted_balance": "10.00" } ] }"#;
        assert!(matches!(normalize_pools(body), Err(FetchError::Decode(_))));
    }

    /// An insufficient balance marks every pool unspendable; a sufficient one
    /// says nothing about any single pool.
    ///
    /// `is_available` is documented as whether the balance suffices for API
    /// calls. False applies to every pool at once, so stating it per pool is
    /// faithful. True is an account-wide statement that establishes nothing
    /// about an individual pool, and propagating it would publish an inference
    /// of ours as the provider's word.
    #[test]
    fn an_insufficient_balance_marks_pools_unspendable_and_a_sufficient_one_says_nothing() {
        let insufficient = br#"{ "is_available": false,
            "balance_infos": [ { "currency": "USD", "granted_balance": "1.00" } ] }"#;
        assert!(
            balance_insufficient(insufficient),
            "false must read as insufficient"
        );

        // Sufficient, and unstated, are both "no statement about this pool".
        assert!(!balance_insufficient(DOC_FIXTURE));
        let unstated =
            br#"{ "balance_infos": [ { "currency": "USD", "granted_balance": "1.00" } ] }"#;
        assert!(!balance_insufficient(unstated));

        let pools = normalize_pools(DOC_FIXTURE).expect("parses");
        assert!(
            pools.iter().all(|pool| pool.spendable.is_none()),
            "a sufficient balance must not claim per-pool spendability: {pools:?}"
        );
    }

    /// Every pool is reported rather than derived, because DeepSeek states each
    /// remainder directly. A policy naming one pool is exact here.
    #[test]
    fn deepseek_pools_are_reported_not_derived() {
        let pools = normalize_pools(DOC_FIXTURE).expect("parses");
        assert!(
            pools.iter().all(|pool| pool.basis == PoolBasis::Reported),
            "{pools:?}"
        );
    }

    /// Malformed JSON is a decode failure naming this provider.
    #[test]
    fn a_garbage_body_is_a_decode_error() {
        assert!(matches!(
            normalize_pools(b"not json"),
            Err(FetchError::Decode(message)) if message.starts_with("deepseek: ")
        ));
    }

    use std::sync::Mutex;

    use crate::credential_source::{VaultCredential, VaultGetError};

    type Reports = Arc<Mutex<Vec<(u16, u64)>>>;

    struct MockCredentialSource {
        get_result: Result<VaultCredential, VaultGetError>,
        reports: Reports,
    }

    #[async_trait]
    impl CredentialSource for MockCredentialSource {
        async fn get_scoped(
            &self,
            _credential_id: &str,
            min_ttl_ms: u64,
        ) -> Result<VaultCredential, VaultGetError> {
            assert_eq!(min_ttl_ms, 120_000);
            self.get_result.clone()
        }

        async fn report_auth_failure_scoped(
            &self,
            _credential_id: &str,
            provider_status: u16,
            record_version: u64,
        ) {
            self.reports
                .lock()
                .unwrap()
                .push((provider_status, record_version));
        }
    }

    fn source(
        get_result: Result<VaultCredential, VaultGetError>,
    ) -> (Arc<dyn CredentialSource>, Reports) {
        let reports = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(MockCredentialSource {
                get_result,
                reports: Arc::clone(&reports),
            }),
            reports,
        )
    }

    fn credential(payload: &[u8], record_version: u64) -> VaultCredential {
        VaultCredential {
            person_id: None,
            payload: payload.to_vec(),
            expires_at_ms: None,
            record_version,
            account_id: None,
            email: None,
            org_name: None,
            project_id: None,
        }
    }

    #[test]
    fn vault_handles_replace_the_implicit_local_lane() {
        let loader = Arc::new(crate::vault_handles::VaultHandleLoader::default());
        loader.install_rows_for_test(&[("apikey:deepseek", "apikey")]);
        let (mapped_source, _) = source(Err(VaultGetError::Permanent));
        let provider = DeepSeekProvider::new_with_handle_loader(Some(mapped_source), loader);
        let handles = provider.handles().unwrap();
        assert_eq!(handles.len(), 1);
        assert!(handles[0].is_vault());
        assert_eq!(handles[0].stable_id(), "apikey:deepseek");

        // The other side of the same branch: with no vault handle mapped, the
        // implicit local lane survives.
        let (unmapped_source, _) = source(Err(VaultGetError::Permanent));
        let provider = DeepSeekProvider::new_with_handle_loader(
            Some(unmapped_source),
            Arc::new(crate::vault_handles::VaultHandleLoader::default()),
        );
        assert_eq!(
            provider.handles().unwrap(),
            vec![CredentialHandle::implicit()]
        );
    }

    /// The vault lane serves the key and reports a 401 to the store.
    #[tokio::test]
    async fn vault_lane_serves_the_key_and_reports_a_401() {
        let body = br#"{"is_available":true,"balance_infos":[{"currency":"USD","granted_balance":"10.00","topped_up_balance":"5.00"}]}"#
            .to_vec();
        let (base, request) = crate::loopback::serve_once(200, body).await;
        let (source, reports) = source(Ok(credential(b"deepseek-vault-key", 9)));
        let mut provider = DeepSeekProvider::new_with_handle_loader(
            Some(source),
            Arc::new(crate::vault_handles::VaultHandleLoader::default()),
        );
        provider.url = format!("{base}/user/balance");
        let attempt = provider
            .fetch_handle(&CredentialHandle::scoped("apikey:deepseek", "apikey"))
            .await;
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        let pools = attempt.pools.as_ref().unwrap();
        assert_eq!(pools.len(), 2);
        assert!(request
            .await
            .unwrap()
            .to_ascii_lowercase()
            .contains("authorization: bearer deepseek-vault-key"));
        assert!(reports.lock().unwrap().is_empty());
    }

    /// A 401 on the vault lane is reported to the credential store.
    #[tokio::test]
    async fn vault_401_reports_the_served_version() {
        let (base, _) = crate::loopback::serve_once(401, Vec::new()).await;
        let (source, reports) = source(Ok(credential(b"deepseek-vault-key", 44)));
        let mut provider = DeepSeekProvider::new_with_handle_loader(
            Some(source),
            Arc::new(crate::vault_handles::VaultHandleLoader::default()),
        );
        provider.url = format!("{base}/user/balance");
        let attempt = provider
            .fetch_handle(&CredentialHandle::scoped("apikey:deepseek", "apikey"))
            .await;
        assert!(matches!(
            attempt.usage,
            Err(FetchError::ProviderStatus(401, _))
        ));
        for _ in 0..20 {
            if !reports.lock().unwrap().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(*reports.lock().unwrap(), vec![(401, 44)]);
    }

    #[test]
    fn external_audit_finding_17_auth_store_failure_is_not_missing_login() {
        const CHILD_ENV: &str = "INSULA_DEEPSEEK_AUTH_TEST_CHILD";
        const TEST_NAME: &str =
            "deepseek::tests::external_audit_finding_17_auth_store_failure_is_not_missing_login";

        if std::env::var_os(CHILD_ENV).is_some() {
            let provider = DeepSeekProvider::new_with_handle_loader(
                None,
                Arc::new(crate::vault_handles::VaultHandleLoader::default()),
            );
            let attempt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(provider.fetch_handle(&CredentialHandle::implicit()));
            let error = attempt
                .usage
                .expect_err("a corrupt store must fail the fetch");
            assert!(
                matches!(
                    error,
                    FetchError::CredentialUnusable(_) | FetchError::LocalSourceUnavailable(_)
                ),
                "the store fault must survive instead of becoming credential_absent: {error:?}"
            );
            return;
        }

        // Isolate the process-global environment in a child instead of mutating it
        // in the shared unit-test process.
        let dir = crate::tests::ResetTempDir::with_prefix("deepseek-auth-store", "corrupt");
        let data_home = dir.path().join("data");
        let auth_dir = data_home.join("opencode");
        std::fs::create_dir_all(&auth_dir).unwrap();
        std::fs::write(auth_dir.join("auth.json"), "{not json").unwrap();

        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(TEST_NAME)
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .env("XDG_DATA_HOME", &data_home)
            .env_remove("DEEPSEEK_API_KEY")
            .env_remove("DEEPSEEK_TOKEN")
            .status()
            .unwrap();
        assert!(status.success(), "isolated child status: {status}");
    }
}
