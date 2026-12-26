use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::credential_source::{CredentialSource, CredentialStatus, VaultGetError};
use crate::provider::{
    AccountObservation, CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider,
};

struct SlowVault {
    releases: Semaphore,
    starts: Mutex<Vec<String>>,
    running: Mutex<HashSet<String>>,
}

struct Question<'a>(&'a SlowVault, &'a str);

impl Drop for Question<'_> {
    fn drop(&mut self) {
        self.0.running.lock().unwrap().remove(self.1);
    }
}

#[async_trait]
impl CredentialSource for SlowVault {
    async fn status_scoped(&self, id: &str) -> Result<CredentialStatus, VaultGetError> {
        {
            let mut running = self.running.lock().unwrap();
            assert!(
                running.insert(id.to_owned()),
                "the same slot was checked twice"
            );
            assert!(
                running.len() <= 2,
                "more than two slots were checked together"
            );
        }
        let _active = Question(self, id);
        self.starts.lock().unwrap().push(id.to_owned());
        self.releases.acquire().await.unwrap().forget();
        Ok(CredentialStatus {
            ready: true,
            record_version: Some(8),
            stale_pending: None,
        })
    }
}

struct Rejected(Arc<AtomicUsize>);

#[async_trait]
impl UsageProvider for Rejected {
    fn name(&self) -> &str {
        "rejected"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok((0..3)
            .map(|id| CredentialHandle::scoped(format!("oauth:synthetic:{id}"), "oauth"))
            .collect())
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        self.0.fetch_add(1, Ordering::SeqCst);
        FetchAttempt::failure(
            Some(AccountObservation::new(
                Some(handle.stable_id().into()),
                Some(7),
            )),
            None,
            FetchError::ProviderStatus(401, String::new()),
        )
    }
}

struct Quick(Arc<AtomicBool>);

#[async_trait]
impl UsageProvider for Quick {
    fn name(&self) -> &str {
        "quick"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(self
            .0
            .load(Ordering::SeqCst)
            .then(CredentialHandle::implicit)
            .into_iter()
            .collect())
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        FetchAttempt::success(None, "test", crate::model::Usage::default())
    }
}

async fn until(what: &str, reached: impl Fn() -> bool) {
    for _ in 0..1000 {
        if reached() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("never reached: {what}");
}

#[tokio::test(start_paused = true)]
async fn two_repair_checks_run_beside_turns_and_report_a_repair_at_once() {
    let vault = Arc::new(SlowVault {
        releases: Semaphore::new(0),
        starts: Mutex::default(),
        running: Mutex::default(),
    });
    let fetches = Arc::new(AtomicUsize::new(0));
    let available = Arc::new(AtomicBool::new(false));
    let mut registry = Registry::new(vec![
        Box::new(Rejected(Arc::clone(&fetches))),
        Box::new(Quick(Arc::clone(&available))),
    ]);
    registry.attach_credential_source(vault.clone());
    registry.refresh_tick(&CancellationToken::new()).await;
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
    let registry = Arc::new(registry);
    let cancel = registry.request_shutdown_token();
    let refresher = tokio::spawn({
        let (registry, cancel) = (Arc::clone(&registry), cancel.clone());
        async move { registry.refresh_loop(cancel).await }
    });

    tokio::time::sleep(refresh::BASE_INTERVAL + Duration::from_secs(1)).await;
    until("two unanswered checks", || {
        vault.running.lock().unwrap().len() == 2
    })
    .await;
    assert_eq!(vault.starts.lock().unwrap().len(), 2);

    available.store(true, Ordering::SeqCst);
    registry.saved_resets.want_turn();
    let quick = SlotKey::new("quick", CredentialHandle::implicit());
    until(
        "an unrelated poll published while the vault was still busy",
        || {
            registry
                .store
                .lock()
                .unwrap()
                .get(&quick)
                .is_some_and(|slot| slot.last_success_at.is_some())
        },
    )
    .await;
    assert_eq!(vault.starts.lock().unwrap().len(), 2);
    vault.releases.add_permits(1);
    until(
        "the third check and an immediate poll for the repaired sign-in",
        || vault.starts.lock().unwrap().len() == 3 && fetches.load(Ordering::SeqCst) == 4,
    )
    .await;
    assert_eq!(vault.running.lock().unwrap().len(), 2);

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(1), refresher)
        .await
        .unwrap()
        .unwrap();
    assert!(vault.running.lock().unwrap().is_empty());
}
