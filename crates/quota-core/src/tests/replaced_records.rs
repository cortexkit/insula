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

#[derive(Clone, Default)]
struct HeldSignInPoll {
    fetches: Arc<AtomicUsize>,
    started: Arc<Notify>,
    release: Arc<Notify>,
    first_retry_after: Option<i64>,
}

#[async_trait]
impl UsageProvider for HeldSignInPoll {
    fn name(&self) -> &str {
        "claude"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![renewing_handle()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        assert_eq!(*handle, renewing_handle());
        let version = 1 + self.fetches.fetch_add(1, Ordering::SeqCst) as u64;
        let usage = serde_json::json!({
            "primary": {"usedPercent": 10 * version, "windowMinutes": 300},
        });
        let observed = Some(AccountObservation::new(
            Some("synthetic".into()),
            Some(version),
        ));
        let attempt = match self.first_retry_after.filter(|_| version == 1) {
            Some(seconds) => FetchAttempt::failure(
                observed,
                Some("vault".into()),
                FetchError::ProviderStatus(429, String::new()),
            )
            .with_rate_limited(Some(crate::provider::RateLimited {
                retry_after_secs: Some(seconds),
            })),
            None => {
                FetchAttempt::success(observed, "vault", serde_json::from_value(usage).unwrap())
            }
        };
        if version == 1 {
            self.started.notify_one();
            self.release.notified().await;
        }
        attempt
    }
}

fn sign_in_row(version: u64, state: &str) -> ScopedRowState {
    ScopedRowState {
        account_id: Some("synthetic".into()),
        ..scoped_row(renewing_handle().stable_id(), "oauth", version, state)
    }
}

#[tokio::test(start_paused = true)]
async fn a_poll_already_in_flight_cannot_replace_an_ended_sign_in() {
    let handle = renewing_handle();
    let listing = |version, state| Ok(scoped_snapshot(1, vec![sign_in_row(version, state)]));
    let source = Arc::new(ScriptedScopedSource::new(vec![listing(1, "active")]));
    let provider = HeldSignInPoll::default();
    let registry = scoped_registry(
        vec![Box::new(provider.clone())],
        Arc::default(),
        source.clone(),
    );
    let cancel = registry.request_shutdown_token();
    let _cancel = cancel.clone().drop_guard();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let observe = |snapshot| {
        tx.send((scheduler_now(), snapshot)).unwrap();
        std::future::ready(())
    };
    let check = async {
        let timeout = Duration::from_secs(1);
        tokio::time::timeout(timeout, provider.started.notified())
            .await
            .expect("the first poll must start");
        source
            .replies
            .lock()
            .unwrap()
            .extend([listing(1, "needs_reauth"), listing(1, "needs_reauth")]);
        registry.saved_resets.want_turn();

        let (ended_at, ended): (_, UsageSnapshot) = tokio::time::timeout(timeout, rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ended.entries.len(), 1);
        assert_eq!(
            ended.entries[0].error_class.as_deref(),
            Some("credential_unusable")
        );
        assert_eq!(
            ended.entries[0].causes.as_ref().unwrap()[0].code,
            "sign_in_ended"
        );
        assert!(ended.entries[0].usage.is_none());
        provider.release.notify_one();

        // Check the row before discovery can put the ended row back.
        tokio::time::sleep(Duration::from_secs(4)).await;
        let key = SlotKey::new("claude", handle.clone());
        registry.with_running_keys(|running| assert!(!running(&key)));
        let before_discovery = registry.get_usage(None).await;
        assert_eq!(before_discovery.len(), 1);
        let mut observed_figures = false;
        while let Ok((_, snapshot)) = rx.try_recv() {
            observed_figures |= snapshot.entries.iter().any(|entry| entry.usage.is_some());
        }
        assert_eq!(source.list_calls.load(Ordering::SeqCst), 2);
        let (next_at, next) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let elapsed = next_at - ended_at;
        assert!(
            (Duration::from_secs(5)..=Duration::from_millis(5001)).contains(&elapsed),
            "the next discovery took {elapsed:?}"
        );
        assert_eq!(next.entries.len(), 1);
        assert_eq!(
            next.entries[0].error_class.as_deref(),
            Some("credential_unusable")
        );
        assert!(next.entries[0].usage.is_none());
        assert_eq!(provider.fetches.load(Ordering::SeqCst), 1);

        source
            .replies
            .lock()
            .unwrap()
            .push_back(listing(2, "active"));
        registry.saved_resets.want_turn();
        let (_, signed_in) = tokio::time::timeout(timeout, rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(signed_in.entries.len(), 1);
        let row = &signed_in.entries[0];
        assert!(row.error.is_none());
        assert!(row.stale.is_none());
        assert!(row.causes.is_none());
        assert_eq!(
            row.usage
                .as_ref()
                .unwrap()
                .primary
                .as_ref()
                .unwrap()
                .used_percent,
            20.0
        );
        assert_eq!(provider.fetches.load(Ordering::SeqCst), 2);

        // Check the new sign-in even if the old poll replaced the ended row.
        let row = &before_discovery[0];
        assert_eq!(
            (
                row.error_class.as_deref(),
                row.usage.is_some(),
                observed_figures
            ),
            (Some("credential_unusable"), false, false),
            "at four seconds: (serving error, serving figures, observer saw figures)"
        );
        assert_eq!(row.causes.as_ref().unwrap()[0].code, "sign_in_ended");
        cancel.cancel();
    };
    tokio::join!(
        registry.refresh_loop_observed(cancel.clone(), observe),
        check
    );
}

#[tokio::test(start_paused = true)]
async fn a_desk_poll_cannot_replace_an_ended_sign_in_before_the_latch() {
    let provider = HeldSignInPoll::default();
    let loader = Arc::new(VaultHandleLoader::default());
    let source =
        ScriptedScopedSource::new(vec![Ok(scoped_snapshot(1, vec![sign_in_row(1, "active")]))]);
    let registry = scoped_registry(
        vec![Box::new(provider.clone())],
        loader.clone(),
        Arc::new(source),
    );
    registry.refresh_turn(false).await;
    let (mut requests, _) = registry.desk_request_round(0, |_, _, _, _| true);
    let request = requests.pop().unwrap();
    let timeout = Duration::from_secs(1);
    tokio::time::timeout(timeout, provider.started.notified())
        .await
        .unwrap();

    // Discovery writes the row and sets the latch in two steps.
    let row = sign_in_row(1, "needs_reauth");
    let now = scheduler_now();
    loader.install_snapshot(scoped_snapshot(1, vec![row.clone()]), now);
    let slots = registry.store.lock().unwrap().snapshot();
    let listed = HashMap::from([(row.credential_id.as_str(), &row)]);
    registry.show_ended_sign_ins(&slots, &listed, now);
    assert!(registry.latched_vault_ids.lock().unwrap().is_empty());
    assert!(registry.get_usage(None).await[0].error.is_some());

    provider.release.notify_one();
    tokio::time::timeout(timeout, registry.wait_for_flights(&[request.flight]))
        .await
        .unwrap();
    let rows = registry.get_usage(None).await;
    assert_eq!(rows[0].error_class.as_deref(), Some("credential_unusable"));
    assert!(rows[0].usage.is_none());
    assert_eq!(rows[0].causes.as_ref().unwrap()[0].code, "sign_in_ended");
}

#[tokio::test(start_paused = true)]
async fn a_throttled_poll_cannot_replace_an_ended_sign_in() {
    let wait = Duration::from_secs(240);
    let provider = HeldSignInPoll {
        first_retry_after: Some(240),
        ..HeldSignInPoll::default()
    };
    let listing = |version, state| Ok(scoped_snapshot(1, vec![sign_in_row(version, state)]));
    let source = Arc::new(ScriptedScopedSource::new(vec![listing(1, "active")]));
    let registry = scoped_registry(
        vec![Box::new(provider.clone())],
        Arc::default(),
        source.clone(),
    );
    registry.refresh_turn(false).await;
    let cancel = registry.request_shutdown_token();
    let _cancel = cancel.clone().drop_guard();
    let flights = registry.admit_due(&cancel, refresh::FETCH_DEADLINE);
    assert_eq!(flights.len(), 1);
    let timeout = Duration::from_secs(1);
    tokio::time::timeout(timeout, provider.started.notified())
        .await
        .unwrap();
    source
        .replies
        .lock()
        .unwrap()
        .push_back(listing(1, "needs_reauth"));
    registry.refresh_turn(false).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let completed = scheduler_now();
    provider.release.notify_one();
    tokio::time::timeout(timeout, registry.wait_for_flights(&flights))
        .await
        .unwrap();

    let rows = registry.get_usage(None).await;
    let slot = only_slot(&registry);
    assert_eq!(slot.last_poll_completed_at, Some(completed));
    assert_eq!(slot.rate_limited_until, Some(completed + wait));

    source
        .replies
        .lock()
        .unwrap()
        .push_back(listing(2, "active"));
    tick(&registry).await;
    assert_eq!(provider.fetches.load(Ordering::SeqCst), 1);
    tokio::time::advance(wait - Duration::from_secs(1)).await;
    tick(&registry).await;
    assert_eq!(provider.fetches.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    tick(&registry).await;
    assert_eq!(provider.fetches.load(Ordering::SeqCst), 2);
    assert!(registry.get_usage(None).await[0].usage.is_some());

    assert_eq!(rows[0].error_class.as_deref(), Some("credential_unusable"));
    assert!(rows[0].usage.is_none());
    assert_eq!(rows[0].causes.as_ref().unwrap()[0].code, "sign_in_ended");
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
