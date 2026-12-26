//! What a vault record's version decides when a provider's reading names no
//! account.

use std::sync::atomic::AtomicU64;

use super::renewing_vault::{renewing_handle, RenewingVault};
use super::*;
use crate::cookie_vault::CookieVault;

const FAMILY: &str = "cookie:ollama.com";

/// A vault with one cookie, whose listing and reads both show `version`.
struct OneCookie {
    version: Arc<AtomicU64>,
}

#[async_trait]
impl CredentialSource for OneCookie {
    async fn get_scoped(&self, _: &str, _: u64) -> Result<VaultCredential, VaultGetError> {
        Ok(VaultCredential {
            person_id: None,
            payload: b"session=synthetic".to_vec(),
            expires_at_ms: None,
            record_version: self.version.load(Ordering::SeqCst),
            account_id: None,
            project_id: None,
            email: None,
            org_name: None,
        })
    }

    async fn list_scoped(&self) -> Result<ScopedSnapshot, VaultGetError> {
        let version = self.version.load(Ordering::SeqCst);
        Ok(scoped_snapshot(
            1,
            vec![scoped_row(FAMILY, "cookie", version, "active")],
        ))
    }
}

/// Reads its cookie as the cookie providers do, and is always signed out.
struct SignedOutSite {
    vault: CookieVault,
    fetches: Arc<AtomicUsize>,
    second_fetch: Option<(Arc<Notify>, Arc<Notify>)>,
}

#[async_trait]
impl UsageProvider for SignedOutSite {
    fn name(&self) -> &str {
        "ollama"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.vault.handles()
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let call = self.fetches.fetch_add(1, Ordering::SeqCst);
        let attempt = FetchAttempt::from_provider_usage(match self.vault.jar_for(handle).await {
            Ok(_) => Err(FetchError::Unauthorized("session expired".into())),
            Err(error) => Err(error),
        });
        if call == 1 {
            if let Some((started, release)) = &self.second_fetch {
                started.notify_one();
                release.notified().await;
            }
        }
        attempt
    }
}

/// A new cookie is read in the turn that lists it. The same dead cookie still
/// waits out its backoff, however often it is listed.
#[tokio::test]
async fn a_replaced_cookie_is_read_at_once_and_an_unchanged_dead_one_waits() {
    let version = Arc::new(AtomicU64::new(3));
    let source: Arc<dyn CredentialSource> = Arc::new(OneCookie {
        version: Arc::clone(&version),
    });
    let loader = Arc::new(VaultHandleLoader::default());
    let fetches = Arc::new(AtomicUsize::new(0));
    let provider = SignedOutSite {
        vault: CookieVault::new(Some(Arc::clone(&source)), Arc::clone(&loader), FAMILY),
        fetches: Arc::clone(&fetches),
        second_fetch: None,
    };
    let registry = scoped_registry(vec![Box::new(provider)], loader, source);

    for turn in 1..=4 {
        tick(&registry).await;
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            1,
            "turn {turn}: an unchanged dead cookie waits out its backoff"
        );
    }

    version.store(4, Ordering::SeqCst);
    for _ in 0..3 {
        tick(&registry).await;
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            2,
            "a new cookie is read once, at once"
        );
    }
    let entries = registry.get_usage(None).await;
    assert_eq!(entries.len(), 1);
    assert!(entries[0].account.is_none(), "a version is not an account");
}

#[tokio::test(start_paused = true)]
async fn a_vault_record_replaced_during_a_request_is_polled_next_once() {
    let version = Arc::new(AtomicU64::new(3));
    let source: Arc<dyn CredentialSource> = Arc::new(OneCookie {
        version: Arc::clone(&version),
    });
    let loader = Arc::new(VaultHandleLoader::default());
    let fetches = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let provider = SignedOutSite {
        vault: CookieVault::new(Some(Arc::clone(&source)), Arc::clone(&loader), FAMILY),
        fetches: Arc::clone(&fetches),
        second_fetch: Some((Arc::clone(&started), Arc::clone(&release))),
    };
    let registry = scoped_registry(vec![Box::new(provider)], loader, source);
    tick(&registry).await;
    tokio::time::advance(refresh::NON_TRANSIENT_BACKOFF).await;
    tokio::join!(tick(&registry), async {
        started.notified().await;
        version.store(4, Ordering::SeqCst);
        tick(&registry).await;
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        release.notify_one();
    });

    for _ in 0..2 {
        tick(&registry).await;
        assert_eq!(fetches.load(Ordering::SeqCst), 3);
    }
    let only = registry.store.lock().unwrap().snapshot().pop().unwrap().1;
    assert_eq!(only.observation.unwrap().record_version, Some(4));
}

#[derive(Clone, Copy)]
enum Evidence {
    VaultRead,
    Observation,
    NotNamedAfterFirstRead,
}

struct RenewableAccount {
    vault: Arc<RenewingVault>,
    fetches: AtomicUsize,
    second_read: Notify,
    release: Notify,
    evidence: Evidence,
    first_rejected: bool,
}

struct OAuthSite(Arc<RenewableAccount>);

#[async_trait]
impl UsageProvider for OAuthSite {
    fn name(&self) -> &str {
        "claude"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![renewing_handle()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let account = &self.0;
        let call = account.fetches.fetch_add(1, Ordering::SeqCst);
        let credential = account
            .vault
            .get_scoped(handle.stable_id(), credential_source::VAULT_READ_MIN_TTL_MS)
            .await
            .unwrap();
        let version = match account.evidence {
            Evidence::VaultRead => {
                credential_source::note_vault_read(handle, Ok(Some(credential.record_version)));
                None
            }
            Evidence::Observation => Some(credential.record_version),
            Evidence::NotNamedAfterFirstRead => (call == 0).then_some(credential.record_version),
        };
        if call == 1 {
            account.second_read.notify_one();
            account.release.notified().await;
        }
        let observation = Some(AccountObservation::new(Some("account".into()), version));
        if call == 0 && account.first_rejected {
            FetchAttempt::failure(
                observation,
                None,
                FetchError::ProviderStatus(401, String::new()),
            )
        } else {
            FetchAttempt::success(observation, "test", Usage::default())
        }
    }
}

fn renewable_account(
    evidence: Evidence,
    first_rejected: bool,
) -> (Registry, Arc<RenewableAccount>) {
    let vault = Arc::new(RenewingVault::new(refresh::CLAUDE_INTERVAL));
    let account = Arc::new(RenewableAccount {
        vault: Arc::clone(&vault),
        fetches: AtomicUsize::new(0),
        second_read: Notify::new(),
        release: Notify::new(),
        evidence,
        first_rejected,
    });
    let registry = scoped_registry(
        vec![Box::new(OAuthSite(Arc::clone(&account)))],
        Arc::default(),
        vault,
    );
    (registry, account)
}

fn only_slot(registry: &Registry) -> ProviderSlot {
    registry.store.lock().unwrap().snapshot().pop().unwrap().1
}

#[tokio::test(start_paused = true)]
async fn a_request_served_the_version_it_renewed_keeps_its_ordinary_interval() {
    for evidence in [Evidence::VaultRead, Evidence::Observation] {
        let (registry, account) = renewable_account(evidence, true);
        tick(&registry).await;
        tokio::time::advance(refresh::CLAUDE_INTERVAL).await;
        assert!(
            only_slot(&registry).next_due_at > scheduler_now(),
            "the failed slot is in backoff"
        );

        let (flights, _) = registry.desk_request_round(0, |_, _, _, _| true);
        let flights: Vec<_> = flights.into_iter().map(|request| request.flight).collect();
        account.second_read.notified().await;
        tick(&registry).await;
        assert_eq!(
            only_slot(&registry).last_accelerated_listed_version,
            Some(4)
        );
        account.release.notify_one();
        registry.wait_for_flights(&flights).await;

        assert_eq!(
            only_slot(&registry).observation.unwrap().record_version,
            Some(4)
        );
        assert_eq!(registry.backoffs_cleared.load(Ordering::SeqCst), 0);
        assert_eq!(
            only_slot(&registry).next_due_at,
            scheduler_now() + refresh::CLAUDE_INTERVAL
        );
        tokio::time::advance(refresh::CLAUDE_INTERVAL - Duration::from_secs(1)).await;
        tick(&registry).await;
        assert_eq!(account.fetches.load(Ordering::SeqCst), 2);
        tokio::time::advance(Duration::from_secs(1)).await;
        tick(&registry).await;
        assert_eq!(account.fetches.load(Ordering::SeqCst), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn a_renewal_without_a_named_version_is_polled_once_more() {
    let (registry, account) = renewable_account(Evidence::NotNamedAfterFirstRead, false);
    tick(&registry).await;
    tokio::time::advance(refresh::CLAUDE_INTERVAL).await;
    tokio::join!(tick(&registry), async {
        account.second_read.notified().await;
        tick(&registry).await;
        assert_eq!(
            only_slot(&registry).last_accelerated_listed_version,
            Some(4)
        );
        account.release.notify_one();
    });

    for _ in 0..3 {
        tick(&registry).await;
        assert_eq!(account.fetches.load(Ordering::SeqCst), 3);
    }
    let mut slot = only_slot(&registry);
    let due = slot.next_due_at;
    assert_eq!(due, scheduler_now() + refresh::CLAUDE_INTERVAL);
    // Completing the follow-up ends the special cadence even if no read could
    // identify the version. An ordinary call observation can defer polls again.
    slot.last_call_observation_at = Some(due - Duration::from_secs(1));
    assert_eq!(
        slot.poll_due_at("claude", due, false),
        due + refresh::CLAUDE_INTERVAL - Duration::from_secs(1)
    );
    tokio::time::advance(refresh::CLAUDE_INTERVAL).await;
    tick(&registry).await;
    assert_eq!(account.fetches.load(Ordering::SeqCst), 4);
}

#[tokio::test(start_paused = true)]
async fn renewing_a_token_does_not_consume_a_saved_reset_poll_wish() {
    let (registry, account) = renewable_account(Evidence::VaultRead, false);
    tick(&registry).await;
    tokio::time::advance(refresh::CLAUDE_INTERVAL).await;
    tokio::join!(tick(&registry), async {
        account.second_read.notified().await;
        registry
            .store
            .lock()
            .unwrap()
            .mark_account_due("claude", "account", scheduler_now());
        tick(&registry).await;
        assert_eq!(
            only_slot(&registry).last_accelerated_listed_version,
            Some(4)
        );
        account.release.notify_one();
    });

    for _ in 0..2 {
        tick(&registry).await;
        assert_eq!(account.fetches.load(Ordering::SeqCst), 3);
    }
}
