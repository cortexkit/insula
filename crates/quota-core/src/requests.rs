//! Admission, execution and publication of provider readings.

use super::*;
use futures_util::FutureExt;
use refresh::{next_slot_after_unverified_failure, AttemptSequence, Incarnation};
use std::collections::VecDeque;
use tokio::sync::Notify;

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(super) struct Requests {
    shared: Arc<Shared>,
    shutdown: CancellationToken,
}

impl Drop for Requests {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

#[derive(Default)]
struct Shared {
    state: Mutex<RequestState>,
    finished: Notify,
    // The loop still needs a retained wake when another waiter drains the queue.
    loop_wake: Notify,
}

#[derive(Default)]
struct RequestState {
    running: HashMap<SlotKey, (Incarnation, AttemptSequence)>,
    finished: VecDeque<Finished>,
    published: u64,
    last_admitted_provider: Option<usize>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Flight {
    pub(super) key: SlotKey,
    incarnation: Incarnation,
    sequence: AttemptSequence,
}

impl Flight {
    fn is_running(&self, state: &RequestState) -> bool {
        state.running.get(&self.key) == Some(&(self.incarnation, self.sequence))
    }

    pub(super) fn matches(&self, incarnation: Incarnation, sequence: AttemptSequence) -> bool {
        self.incarnation == incarnation && self.sequence == sequence
    }

    pub(super) fn belongs_to(&self, slot: &ProviderSlot) -> bool {
        self.incarnation == slot.incarnation
    }
}

pub(super) struct DeskFlight {
    pub(super) flight: Flight,
    pub(super) started_here: bool,
}

struct Finished {
    unit: DueUnit,
    started: moment::Moment,
    completed_at: Instant,
    deadline: Duration,
    outcome: FetchOutcome,
    vault: credential_source::VaultRead,
    listed_version: Option<u64>,
    cancel: CancellationToken,
}

pub(crate) enum FetchOutcome {
    Attempt(Box<FetchAttempt>),
    TimedOut,
    Panicked,
    Cancelled,
}

pub(super) struct DueCandidate {
    provider_index: usize,
    key: SlotKey,
    incarnation: Incarnation,
}

struct DueUnit {
    provider_index: usize,
    key: SlotKey,
    prev: ProviderSlot,
    attempt_sequence: AttemptSequence,
}

pub(super) fn select_due_round_robin(
    providers: &[RegisteredProvider],
    snapshot: Vec<(SlotKey, ProviderSlot)>,
    now: Instant,
    last_admitted_provider: Option<usize>,
    codex_resets_armed: bool,
    free: usize,
) -> (Vec<DueCandidate>, Option<usize>) {
    let provider_index: HashMap<&str, usize> = providers
        .iter()
        .enumerate()
        .map(|(index, provider)| (provider.name.as_str(), index))
        .collect();
    let mut queues: Vec<VecDeque<(SlotKey, ProviderSlot)>> =
        (0..providers.len()).map(|_| VecDeque::new()).collect();

    for (key, slot) in snapshot {
        if slot.poll_due_at(&key.provider, now, codex_resets_armed) > now {
            continue;
        }
        if let Some(&index) = provider_index.get(key.provider.as_str()) {
            queues[index].push_back((key, slot));
        }
    }
    // Most-overdue first, then stable handle order as a deterministic tie-break.
    //
    // Sorting by handle alone makes admission order identical every turn, so the
    // same handle is taken each time its provider is visited. While a provider has
    // more due handles than it gets admissions per turn, a later handle can then be
    // passed over indefinitely: it never becomes "next", because the earlier handle
    // keeps returning to the front as it falls due again. Ordering by due time
    // instead makes waiting itself advance a handle's position, so a passed-over
    // handle overtakes one that was just refreshed. A never-attempted handle carries
    // the oldest due time of all, so it is admitted first rather than last.
    for queue in &mut queues {
        queue
            .make_contiguous()
            .sort_by(|(left, left_slot), (right, right_slot)| {
                left_slot
                    .next_due_at
                    .cmp(&right_slot.next_due_at)
                    .then_with(|| left.handle.sort_cmp(&right.handle))
            });
    }

    let provider_count = providers.len();
    let first_provider = last_admitted_provider
        .map(|index| (index + 1) % provider_count.max(1))
        .unwrap_or(0);
    let mut admitted = Vec::with_capacity(free);
    let mut last_admitted = last_admitted_provider;
    while admitted.len() < free && provider_count > 0 {
        let mut progressed = false;
        for offset in 0..provider_count {
            let provider_index = (first_provider + offset) % provider_count;
            let Some((key, slot)) = queues[provider_index].pop_front() else {
                continue;
            };
            admitted.push(DueCandidate {
                provider_index,
                key,
                incarnation: slot.incarnation,
            });
            last_admitted = Some(provider_index);
            progressed = true;
            if admitted.len() == free {
                break;
            }
        }
        if !progressed {
            break;
        }
    }
    (admitted, last_admitted)
}

async fn fetch(
    provider: Arc<dyn UsageProvider>,
    unit: DueUnit,
    listed_version: Option<u64>,
    deadline: Duration,
    cancel: CancellationToken,
    shutdown: CancellationToken,
) -> Finished {
    let started = moment::Moment::now();
    let handle = unit.key.handle.clone();
    let request = credential_source::noting_vault_read(unit.key.handle.clone(), async move {
        provider.fetch_handle(&handle).await
    });
    let mut request = Box::pin(AssertUnwindSafe(request).catch_unwind());
    let mut vault = credential_source::VaultRead::default();
    let outcome = tokio::select! {
        biased;
        _ = shutdown.cancelled() => FetchOutcome::Cancelled,
        _ = cancel.cancelled() => FetchOutcome::Cancelled,
        result = tokio::time::timeout_at(
            (started.steady + deadline).into(),
            &mut request,
        ) => match result {
            Ok(Ok((attempt, read))) => {
                vault = read;
                FetchOutcome::Attempt(Box::new(attempt))
            }
            Ok(Err(_panic)) => FetchOutcome::Panicked,
            Err(_) => FetchOutcome::TimedOut,
        },
    };
    // CatchUnwind only guards polling. Cancelling or timing out drops a
    // suspended provider future, which must not stop us from queuing its outcome.
    let _ = std::panic::catch_unwind(AssertUnwindSafe(|| drop(request)));
    Finished {
        unit,
        started,
        completed_at: scheduler_now(),
        deadline,
        outcome,
        vault,
        listed_version,
        cancel,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Registry {
    /// Cancel with the module's other background tasks, before reaping the loop.
    pub fn request_shutdown_token(&self) -> CancellationToken {
        self.requests.shutdown.clone()
    }

    fn spawn_request(
        &self,
        state: &mut RequestState,
        unit: DueUnit,
        cancel: &CancellationToken,
        deadline: Duration,
    ) -> Flight {
        let flight = Flight {
            key: unit.key.clone(),
            incarnation: unit.prev.incarnation,
            sequence: unit.attempt_sequence,
        };
        state
            .running
            .insert(flight.key.clone(), (flight.incarnation, flight.sequence));
        let provider = Arc::clone(&self.providers[unit.provider_index].fetcher);
        let listed_version = self.listed_row(&unit.key).map(|row| row.record_version);
        let shared = Arc::clone(&self.requests.shared);
        let cancel = cancel.clone();
        let shutdown = self.requests.shutdown.clone();
        tokio::spawn(async move {
            let finished = fetch(provider, unit, listed_version, deadline, cancel, shutdown).await;
            lock(&shared.state).finished.push_back(finished);
            shared.finished.notify_waiters();
            shared.loop_wake.notify_one();
        });
        flight
    }

    pub(super) fn admit_due(&self, cancel: &CancellationToken, deadline: Duration) -> Vec<Flight> {
        let mut state = lock(&self.requests.shared.state);
        let free = refresh::CONCURRENCY_CAP.saturating_sub(state.running.len());
        if free == 0 || cancel.is_cancelled() || self.requests.shutdown.is_cancelled() {
            return Vec::new();
        }
        let latched = lock(&self.latched_vault_ids);
        let mut store = lock(&self.store);
        let snapshot = store
            .snapshot()
            .into_iter()
            .filter(|(key, _)| can_admit(key, &state, &latched))
            .collect();
        let (candidates, last) = select_due_round_robin(
            &self.providers,
            snapshot,
            scheduler_now(),
            state.last_admitted_provider,
            self.codex_resets_armed(),
            free,
        );
        state.last_admitted_provider = last;
        candidates
            .into_iter()
            .filter_map(|candidate| {
                let (prev, attempt_sequence) =
                    store.admit(&candidate.key, candidate.incarnation)?;
                store.record_fetch_attempt(&candidate.key.provider);
                Some(self.spawn_request(
                    &mut state,
                    DueUnit {
                        provider_index: candidate.provider_index,
                        key: candidate.key,
                        prev,
                        attempt_sequence,
                    },
                    cancel,
                    deadline,
                ))
            })
            .collect()
    }

    /// Judge freshness, join or start while publication and admission are
    /// excluded. A new request cannot slip between deciding and reserving.
    pub(super) fn desk_request_round(
        &self,
        provider_index: usize,
        mut wants_poll: impl FnMut(&SlotKey, &ProviderSlot, Option<&Flight>, bool) -> bool,
    ) -> (Vec<DeskFlight>, tokio::sync::futures::Notified<'_>) {
        let shared = &self.requests.shared;
        let finished = shared.finished.notified();
        let mut state = lock(&shared.state);
        self.publish_finished(&mut state);
        let latched = lock(&self.latched_vault_ids);
        let mut store = lock(&self.store);
        let cancel = &self.requests.shutdown;
        let provider = &self.providers[provider_index].name;
        let mut waiting = Vec::new();
        for (key, slot) in store
            .snapshot()
            .into_iter()
            .filter(|(key, _)| &key.provider == provider)
        {
            let running = state
                .running
                .get(&key)
                .map(|&(incarnation, sequence)| Flight {
                    key: key.clone(),
                    incarnation,
                    sequence,
                });
            let blocked = cancel.is_cancelled()
                || key
                    .handle
                    .vault_credential_id()
                    .is_some_and(|id| latched.contains(id))
                || slot
                    .rate_limited_until
                    .is_some_and(|until| until > scheduler_now());
            if !wants_poll(&key, &slot, running.as_ref(), blocked) || blocked {
                continue;
            }
            if let Some(flight) = running {
                waiting.push(DeskFlight {
                    flight,
                    started_here: false,
                });
            } else if let Some((prev, attempt_sequence)) = store.admit(&key, slot.incarnation) {
                store.record_fetch_attempt(provider);
                let flight = self.spawn_request(
                    &mut state,
                    DueUnit {
                        provider_index,
                        key,
                        prev,
                        attempt_sequence,
                    },
                    cancel,
                    refresh::FETCH_DEADLINE,
                );
                waiting.push(DeskFlight {
                    flight,
                    started_here: true,
                });
            }
        }
        (waiting, finished)
    }

    fn publish_finished(&self, state: &mut RequestState) {
        while let Some(finished) = state.finished.pop_front() {
            // A panic while publishing must not leave the slot occupied.
            state.running.remove(&finished.unit.key);
            if self.publish_fetch(finished) {
                state.published = state.published.wrapping_add(1);
            }
        }
    }

    pub(super) async fn wait_for_flights(&self, flights: &[Flight]) {
        self.wait_for_requests(|state| flights.iter().any(|flight| flight.is_running(state)))
            .await;
    }

    async fn wait_for_requests(&self, still_running: impl Fn(&RequestState) -> bool) {
        while let Some(finished) = self.next_completion_if(&still_running) {
            finished.await;
        }
    }

    fn next_completion_if(
        &self,
        still_running: impl FnOnce(&RequestState) -> bool,
    ) -> Option<tokio::sync::futures::Notified<'_>> {
        let shared = &self.requests.shared;
        // Register for notify_waiters before examining the queue or running set.
        let finished = shared.finished.notified();
        let mut state = lock(&shared.state);
        self.publish_finished(&mut state);
        still_running(&state).then_some(finished)
    }

    pub(super) async fn finish_shutdown(&self) {
        self.requests.shutdown.cancel();
        self.wait_for_requests(|state| !state.running.is_empty())
            .await;
    }

    pub(super) async fn request_finished(&self) {
        self.requests.shared.loop_wake.notified().await;
    }

    pub(super) fn publish_request_batch(&self) -> u64 {
        let mut state = lock(&self.requests.shared.state);
        self.publish_finished(&mut state);
        state.published
    }

    /// Keep publication and admission excluded while applying discovery's wishes.
    pub(super) fn with_running_keys(&self, visit: impl FnOnce(&dyn Fn(&SlotKey) -> bool)) {
        let state = lock(&self.requests.shared.state);
        visit(&|key| state.running.contains_key(key));
    }

    /// With every place occupied, only discovery or a completion can make progress.
    pub(super) fn sleep_until_next_due(&self, now: Instant) -> Duration {
        let state = lock(&self.requests.shared.state);
        if state.running.len() >= refresh::CONCURRENCY_CAP {
            return refresh::MAX_TICK_SLEEP;
        }
        let latched = lock(&self.latched_vault_ids);
        lock(&self.store)
            .snapshot()
            .iter()
            .filter(|(key, _)| can_admit(key, &state, &latched))
            .map(|(key, slot)| slot.poll_due_at(&key.provider, now, self.codex_resets_armed()))
            .min()
            .map_or(refresh::MAX_TICK_SLEEP, |due| {
                due.saturating_duration_since(now)
                    .min(refresh::MAX_TICK_SLEEP)
            })
    }
}

fn can_admit(key: &SlotKey, state: &RequestState, latched: &HashSet<String>) -> bool {
    !state.running.contains_key(key)
        && !key
            .handle
            .vault_credential_id()
            .is_some_and(|id| latched.contains(id))
}

impl Registry {
    fn publish_fetch(&self, finished: Finished) -> bool {
        let Finished {
            unit,
            started,
            completed_at,
            deadline: fetch_deadline,
            mut outcome,
            vault,
            listed_version,
            cancel,
        } = finished;
        if cancel.is_cancelled() || self.requests.shutdown.is_cancelled() {
            return false;
        }
        let attempt_start = started.steady;
        // A call reading can arrive while the poll is in flight. Compare the
        // completion with the currently held value, not its admission snapshot.
        let mut store = self.store.lock().unwrap_or_else(|p| p.into_inner());
        let Some(prev) = store
            .get(&unit.key)
            .filter(|slot| {
                slot.incarnation == unit.prev.incarnation
                    && slot.attempt_sequence == unit.attempt_sequence
            })
            .cloned()
        else {
            return false;
        };
        // Discovery has shown that this sign-in ended while the poll was under way.
        let ended = prev.error_class == Some("credential_unusable")
            && self
                .listed_row(&unit.key)
                .is_some_and(|row| row.state == "needs_reauth");
        if let (FetchOutcome::Attempt(attempt), Some(version)) =
            (&mut outcome, vault.served_version)
        {
            refresh::note_record_version(attempt, &prev, version);
        }
        let mut kept_without_vault = false;
        if let FetchOutcome::Attempt(attempt) = &mut outcome {
            attempt.name_ended_web_sign_in(&unit.key.handle);
            kept_without_vault = vault.withheld
                && attempt.usage.is_err()
                && prev.account_id().is_some()
                && self.listing_shows_the_same_sign_in(&unit.key, &prev);
            if kept_without_vault {
                attempt.credential_resolution = provider::CredentialResolution::Verified;
            }
        }
        let unnamed = saved_resets::desk::Unnamed {
            version: vault.served_version.or(listed_version),
            same_sign_in: self.same_sign_in_as_read(&unit.key, &prev, vault.served_version),
        };
        self.saved_resets
            .note_poll(&unit.key, &prev, &outcome, started, completed_at, unnamed);
        let attempted_version = match &outcome {
            FetchOutcome::Attempt(attempt) => attempt
                .observed
                .as_ref()
                .and_then(|seen| seen.record_version),
            _ => None,
        };
        let read = matches!(&outcome, FetchOutcome::Attempt(attempt) if attempt.usage.is_ok());
        // For Copilot: the vault answered, so it may have asked GitHub.
        let vault_answered = matches!(&outcome, FetchOutcome::Attempt(attempt) if attempt.source.as_deref() == Some("vault"));
        let explain = |attempt: &FetchAttempt| {
            crate::causes::for_attempt(
                &unit.key.provider,
                &unit.key.handle,
                attempt,
                vault.failure,
                prev.rate_limited_until,
                completed_at,
            )
        };
        let causes;
        let mut next = match outcome {
            FetchOutcome::Attempt(attempt) => {
                causes = explain(&attempt);
                next_slot_after_attempt(
                    &prev,
                    &unit.key.provider,
                    *attempt,
                    attempt_start,
                    completed_at,
                )
            }
            FetchOutcome::TimedOut => {
                let error = provider::FetchError::Unreachable(format!(
                    "fetch exceeded {}ms deadline",
                    fetch_deadline.as_millis()
                ));
                let attempt = FetchAttempt::failure(None, None, error);
                causes = explain(&attempt);
                if self.listing_shows_the_same_sign_in(&unit.key, &prev) {
                    next_slot_after_attempt(
                        &prev,
                        &unit.key.provider,
                        attempt,
                        attempt_start,
                        completed_at,
                    )
                } else {
                    next_slot_after_unverified_failure(
                        &prev,
                        &unit.key.provider,
                        attempt.usage.expect_err("a timed out fetch failed"),
                        attempt_start,
                        completed_at,
                    )
                }
            }
            // A panic in our own fetch code, reported as ours: calling it a
            // decode failure would tell consumers the upstream sent a
            // malformed payload and send anyone investigating to the
            // provider's API rather than to this module.
            FetchOutcome::Panicked => {
                let error = provider::FetchError::Internal("provider fetch panicked".to_string());
                let attempt = FetchAttempt::failure(None, None, error);
                causes = explain(&attempt);
                next_slot_after_unverified_failure(
                    &prev,
                    &unit.key.provider,
                    attempt.usage.expect_err("a panicked fetch failed"),
                    attempt_start,
                    completed_at,
                )
            }
            FetchOutcome::Cancelled => return false,
        };
        if let Some(entry) = &mut next.entry {
            entry.causes = causes;
        }
        if kept_without_vault {
            // The provider wasn't asked, so its pace after repeated failures
            // doesn't apply: a vault that is back is noticed within a minute.
            next.next_due_at = completed_at + refresh::BASE_INTERVAL;
        }
        if vault.unread && !read {
            refresh::retry_unread_vault(&prev, &mut next, completed_at);
        }
        if !read {
            refresh::look_again_for_local_sign_in(
                &unit.key.provider,
                &unit.key.handle,
                &mut next,
                completed_at,
            );
        }
        // Only a poll admitted after a reset can stop requiring an own reading.
        if read
            && prev.reset_used_at == unit.prev.reset_used_at
            && prev.reset_used_at.is_some_and(|used| attempt_start >= used)
            && next.status == SlotStatus::Fresh
            && !next.label_in_flux
        {
            next.reset_used_at = None;
        }
        if unit.key.provider == copilot::PROVIDER_NAME
            && unit.key.handle.is_vault()
            && vault_answered
        {
            // A refusal by GitHub counts against the vault's fifteen minutes,
            // too. A vault throttle instead tells us exactly when they run out,
            // so after no answer at all it can be asked again soon.
            let due = next
                .rate_limited_until
                .unwrap_or(completed_at + refresh::COPILOT_VAULT_INTERVAL);
            next.next_due_at = due;
            next.rate_limited_until = Some(due);
        }
        self.note_cookie_lifetime(&unit.key.handle, &next);
        if ended {
            // The row keeps its causes. The next poll uses the end time and
            // the provider's throttle.
            let mut held = prev;
            held.last_poll_completed_at = next.last_poll_completed_at;
            held.rate_limited_until = held.rate_limited_until.max(next.rate_limited_until);
            store.publish_if_current(&unit.key, held.incarnation, held.attempt_sequence, held);
            self.saved_resets.turn_ended();
            return false;
        }
        // A read can renew its own token. A listing that changed during the
        // flight only needs another poll if this attempt didn't read that version.
        let served_version = vault.served_version.or_else(|| {
            next.observation
                .as_ref()
                .and_then(|seen| seen.record_version)
                .filter(|&version| attempted_version == Some(version))
        });
        if let Some(listed) = prev.last_accelerated_listed_version.filter(|&listed| {
            unit.prev
                .last_accelerated_listed_version
                .is_none_or(|before| listed > before)
                && served_version.is_none_or(|served| served < listed)
        }) {
            let ordinary_due = next.next_due_at;
            next.wish_for_poll_at(completed_at.min(ordinary_due));
            if prev.poll_wish_at.is_none()
                && next.last_failure_class.is_some()
                && next.next_due_at < ordinary_due
            {
                self.note_vault_backoff_cleared(
                    &unit.key,
                    served_version,
                    listed,
                    false,
                    ordinary_due - next.next_due_at,
                );
            }
        }
        // Other wishes never fall away with a token renewal. None of the wishes
        // can shorten the provider's throttle.
        if let Some(at) = prev.poll_wish_at {
            next.wish_for_poll_at(at.min(next.next_due_at));
        }
        self.publish_reading(&mut store, &unit.key, &prev, next, completed_at);
        self.saved_resets.turn_ended();
        true
    }

    /// Polled and forwarded values share comparison, drop accounting and publication.
    pub(super) fn publish_reading(
        &self,
        store: &mut SlotStore,
        key: &SlotKey,
        prev: &ProviderSlot,
        mut next: ProviderSlot,
        completed_at: Instant,
    ) {
        next.reported_failure = self.report_slot_failure(key, prev, &next, completed_at);
        // Whether this reading made the slot ENTER stale-serving; a slot already
        // stale is a continuation, not a new episode. The class and identity come
        // from the attempt that caused the transition, not from what the slot
        // keeps serving: that would name the success still on the wire rather
        // than the failure that stalled it.
        if refresh::enters_stale_transient(prev, &next) {
            let account = next
                .account_id()
                .map(|account| self.published_account(&key.provider, account));
            store.record_stale_episode(
                &key.provider,
                next.error_class,
                next.last_failure_message.as_deref(),
                account.as_deref(),
            );
        }
        // Whether this reading saw the account's used percent go DOWN. The
        // identity check inside `detect` is the load-bearing argument, not the
        // percentages: comparing one account's reading with another's fabricates
        // a transition nobody made. A failed attempt produces no new reading and
        // is counted as not comparable, which an operator needs told apart from
        // a quiet host.
        let observation = match next
            .entry
            .as_ref()
            .filter(|e| e.error.is_none())
            .and_then(|e| e.usage.as_ref())
        {
            Some(usage) => quota_drop::detect(
                prev,
                usage,
                // The time the new reading describes. For a cache-backed lane or
                // a forwarded call reading, that isn't when it reached the module.
                next.last_success_wall,
                refresh::observations_differ(prev.observation.as_ref(), next.observation.as_ref())
                    || refresh::allowances_differ(
                        prev.allowance.as_deref(),
                        next.allowance.as_deref(),
                    ),
                completed_at,
                if key.provider == copilot::PROVIDER_NAME && key.handle.is_vault() {
                    refresh::COPILOT_VAULT_INTERVAL
                } else {
                    refresh::poll_interval(&key.provider)
                },
            ),
            None => quota_drop::DropObservation::NotComparable(
                quota_drop::NotComparable::PriorReadingWasAnError,
            ),
        };
        match observation {
            quota_drop::DropObservation::Drop(drop) => {
                let person = next
                    .account_id()
                    .and_then(|account| self.codex_seat_person(key, account));
                let account = next
                    .account_id()
                    .map(|account| self.published_account(&key.provider, account));
                store.record_seat_quota_drop(
                    &key.provider,
                    account.as_deref(),
                    person.as_deref(),
                    key.handle.vault_credential_id(),
                    drop.observed_continuously,
                )
            }
            quota_drop::DropObservation::NoDrop => store.record_comparable_no_drop(),
            quota_drop::DropObservation::NotComparable(reason) => {
                store.record_not_comparable(reason)
            }
        }
        let reply_identity = if matches!(key.provider.as_str(), "claude" | "codex") {
            key.handle
                .vault_credential_id()
                .zip(next.observation.clone())
        } else {
            None
        };
        if store.publish_if_current(key, prev.incarnation, prev.attempt_sequence, next) {
            if let Some((id, observed)) = reply_identity {
                if let Some(account) = observed.account_id {
                    store
                        .reply_identities
                        .entry(id.to_owned())
                        .or_default()
                        .note(
                            account,
                            observed.person_id,
                            observed.record_version,
                            moment::Moment::now(),
                        );
                }
            }
        }
    }

    fn report_slot_failure(
        &self,
        key: &SlotKey,
        prev: &ProviderSlot,
        next: &ProviderSlot,
        now: Instant,
    ) -> Option<refresh::ReportedFailure> {
        let provider = &key.provider;
        let next_attempt = || {
            next.poll_due_at(provider, now, self.codex_resets_armed())
                .saturating_duration_since(now)
                .as_secs()
        };
        // A failure run belongs to the credential that failed. When the slot now
        // observes a different account, the earlier run is not continued by a
        // new failure and not ended by a success: that success says nothing
        // about the replaced credential.
        let prior = prev.reported_failure.as_ref().filter(|_| {
            !refresh::observations_differ(prev.observation.as_ref(), next.observation.as_ref())
        });
        if let (Some(since), Some(kind), Some(class), Some(message)) = (
            next.failing_since,
            next.last_failure_class,
            next.error_class,
            next.last_failure_message.as_deref(),
        ) {
            // Missing configuration is normal on a cold lane, but a cold
            // transient failure can be the first sign of an outage.
            if prior.is_none()
                && prev.last_success_at.is_none()
                && kind != refresh::FetchClass::Transient
            {
                return None;
            }
            if prior.is_some_and(|prior| prior.class == class && prior.message == message) {
                return prior.cloned();
            }
            let account = key.diagnostic_account(next).unwrap_or("<unattributed>");
            let event = if prior.is_some() {
                "changed"
            } else {
                "started"
            };
            eprintln!(
                "{LOG_TAG} {provider} account={account:?} slot failure {event}: class={class} \
                 retry_count={} next_attempt_in_secs={} message={message}",
                next.retry_count,
                next_attempt(),
            );
            Some(refresh::ReportedFailure {
                since: prior.map_or(since, |prior| prior.since),
                class,
                message: message.to_owned(),
            })
        } else if next.status == SlotStatus::Fresh && next.failing_since.is_none() {
            if let Some(prior) = prior {
                let account = key.diagnostic_account(prev).unwrap_or("<unattributed>");
                eprintln!(
                    "{LOG_TAG} {provider} account={account:?} slot recovered: class={} retry_count={} \
                     next_attempt_in_secs={} failing_for_secs={} message={}",
                    prior.class,
                    prev.retry_count,
                    next_attempt(),
                    now.saturating_duration_since(prior.since).as_secs(),
                    prior.message,
                );
            }
            None
        } else {
            // A discarded reading doesn't mean the slot recovered.
            prev.reported_failure.clone()
        }
    }
}
