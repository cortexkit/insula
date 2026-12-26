//! What a vault record's version decides when a provider's reading names no
//! account.

use std::sync::atomic::AtomicU64;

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
