//! Recheck rejected sign-ins without making the refresher wait on the vault.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Instant;

use futures_util::{stream::FuturesUnordered, StreamExt};
use tokio::sync::Notify;

use crate::refresh::{self, ProviderSlot};
use crate::store::SlotKey;
use crate::{scheduler_now, Registry};

const STATUS_CAP: usize = 2;

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(super) struct CredentialChecks {
    wanted: Notify,
    running: Mutex<HashSet<SlotKey>>,
}

struct Check<'a> {
    owner: &'a CredentialChecks,
    key: SlotKey,
    previous: ProviderSlot,
    at: Instant,
}

impl Drop for Check<'_> {
    fn drop(&mut self) {
        self.owner
            .running
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.key);
        self.owner.wanted.notify_one();
    }
}

impl Registry {
    pub(super) fn wake_credential_checks(&self) {
        self.credential_checks.wanted.notify_one();
    }

    pub(super) async fn check_repaired_sign_ins(&self) {
        let mut checks = FuturesUnordered::new();
        loop {
            tokio::select! {
                _ = self.credential_checks.wanted.notified() => {},
                _ = checks.next(), if !checks.is_empty() => {},
            }
            for check in self.reserve_credential_checks(scheduler_now()) {
                checks.push(self.run_credential_check(check));
            }
        }
    }

    /// A caller running one turn directly also sees its status checks finish.
    pub(super) async fn poll_replaced_credentials(&self, now: Instant) {
        loop {
            let mut checks: FuturesUnordered<_> = self
                .reserve_credential_checks(now)
                .into_iter()
                .map(|check| self.run_credential_check(check))
                .collect();
            if checks.is_empty() {
                return;
            }
            while checks.next().await.is_some() {}
        }
    }

    fn reserve_credential_checks(&self, now: Instant) -> Vec<Check<'_>> {
        if self.credential_source.is_none() {
            return Vec::new();
        }
        let owner = &self.credential_checks;
        let mut running = owner.running.lock().unwrap_or_else(|p| p.into_inner());
        let free = STATUS_CAP.saturating_sub(running.len());
        if free == 0 {
            return Vec::new();
        }
        let store = self.store.lock().unwrap_or_else(|p| p.into_inner());
        store
            .snapshot()
            .into_iter()
            .filter_map(|(key, previous)| {
                (refresh::should_poll_credential_status(&previous, &key.handle, now)
                    && running.insert(key.clone()))
                .then(|| Check {
                    owner,
                    key,
                    previous,
                    at: now,
                })
            })
            .take(free)
            .collect()
    }

    async fn run_credential_check(&self, check: Check<'_>) {
        let Some((source, id)) = self
            .credential_source
            .as_ref()
            .zip(check.key.handle.vault_credential_id())
        else {
            return;
        };
        let status = source.status_scoped(id).await;
        let mut store = self.store.lock().unwrap_or_else(|p| p.into_inner());
        let Some(current) = store.get(&check.key).filter(|slot| {
            slot.incarnation == check.previous.incarnation
                && slot.attempt_sequence == check.previous.attempt_sequence
                && refresh::should_poll_credential_status(slot, &check.key.handle, scheduler_now())
        }) else {
            return;
        };
        let next = match status {
            Ok(status) => refresh::apply_credential_status(current, &status, check.at),
            Err(_) => refresh::slot_after_status_error(current, check.at),
        };
        let made_due = next.next_due_at < current.next_due_at;
        store.publish_if_current(
            &check.key,
            check.previous.incarnation,
            check.previous.attempt_sequence,
            next,
        );
        drop(store);
        if made_due {
            self.saved_resets.want_turn();
        }
    }
}
