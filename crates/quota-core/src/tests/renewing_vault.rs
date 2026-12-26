use std::sync::atomic::AtomicU64;

use super::*;

const ID: &str = "oauth:anthropic:renewing";

pub(super) fn renewing_handle() -> CredentialHandle {
    CredentialHandle::scoped(ID, "oauth")
}

/// A token renewal is committed by the read that asks for a fresh token. Only
/// that read, not the passage of time alone, changes the listing and watch.
pub(super) struct RenewingVault {
    start: Instant,
    interval: Duration,
    version: AtomicU64,
    changed: Notify,
}

impl RenewingVault {
    pub(super) fn new(interval: Duration) -> Self {
        Self {
            start: scheduler_now(),
            interval,
            version: AtomicU64::new(3),
            changed: Notify::new(),
        }
    }

    pub(super) fn renewals(&self) -> u64 {
        self.version.load(Ordering::SeqCst) - 3
    }
}

#[async_trait]
impl CredentialSource for RenewingVault {
    async fn get_scoped(
        &self,
        id: &str,
        min_ttl_ms: u64,
    ) -> Result<VaultCredential, VaultGetError> {
        assert_eq!(id, ID);
        assert_eq!(min_ttl_ms, credential_source::VAULT_READ_MIN_TTL_MS);
        let version =
            3 + scheduler_now().duration_since(self.start).as_secs() / self.interval.as_secs();
        if self.version.fetch_max(version, Ordering::SeqCst) < version {
            self.changed.notify_one();
        }
        Ok(VaultCredential {
            person_id: None,
            payload: b"synthetic".to_vec(),
            expires_at_ms: None,
            record_version: version,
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
            vec![scoped_row(ID, "oauth", version, "active")],
        ))
    }

    async fn scoped_changed(&self) {
        self.changed.notified().await;
    }
}
