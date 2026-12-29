//! The journal's side of a use that insula decided itself, for ChatGPT and
//! Claude: what holds it back, its record before anything is sent, and what
//! became of it.
//!
//! The records are the ones that manual uses and the older automatic settings
//! write, so each of them holds back the others, and an older insula reads
//! them.

use std::future::Future;

use super::*;
use crate::saved_resets::decide::Bounds;
use crate::saved_resets::{Gate, HeldReset, OrderResult, OrderedUse, Refusal, Why};

/// How a request ended that didn't state an outcome.
pub(crate) enum SendError {
    /// The provider decided against it, so nothing was used.
    Declined { until: Option<DateTime<Utc>> },
    /// It may have been carried out.
    InDoubt,
}

impl SendError {
    /// A refusal by status is a decision, except for the ones that can also
    /// answer a request that is being carried out: 408, 409 and 425. A failure
    /// on the provider's side or on the way says nothing.
    pub(crate) fn from_failure(error: &FetchError) -> Self {
        match error {
            FetchError::ProviderStatus(408 | 409 | 425, _) => Self::InDoubt,
            FetchError::ProviderStatus(status, _) if (400..500).contains(status) => {
                Self::Declined { until: None }
            }
            FetchError::Unauthorized(_) => Self::Declined { until: None },
            _ => Self::InDoubt,
        }
    }
}

/// A request without its answer.
pub(crate) struct Unfinished {
    pub(crate) key: String,
    pub(crate) request_id: String,
    /// The credit or grant that it named.
    pub(crate) selector: String,
    /// Absent for a manual use and for one of the older settings.
    pub(crate) why: Option<Why>,
    /// A person asked for it.
    pub(crate) by_hand: bool,
    pub(crate) attempts: u32,
    pub(crate) last: DateTime<Utc>,
    /// What every other record holds back for this account.
    pub(crate) bounds: Bounds,
}

enum Reserved {
    Send {
        request_id: String,
        selector: String,
    },
    HeldBack(Refusal),
    /// The journal already holds the final answer to this very use, so the
    /// reading that still offers it is wrong.
    Answered,
}

impl RedemptionRecord {
    pub(super) fn undecided(&self) -> bool {
        self.status == JournalStatus::Pending && !self.claude_declined
    }

    fn needs_manual(&self) -> bool {
        self.is_codex() && self.status == JournalStatus::Pending && self.codex_credit_id.is_none()
    }

    /// Insula started it, under this rule or under the older settings. Every
    /// Claude record says `manual`, so there the id tells.
    fn by_insula(&self) -> bool {
        self.automatic.is_some()
            || if self.is_codex() {
                !self.manual
            } else {
                self.redeem_request_id.starts_with("auto-")
            }
    }

    pub(super) fn selector(&self) -> Option<&str> {
        self.codex_credit_id
            .as_deref()
            .or(self.claude_grant_id.as_ref().map(|grant| grant.0.as_str()))
    }
}

/// What `records` hold back for `provider`'s accounts `keys`. Every record
/// counts, whoever asked for it and whatever became of it: the bounds limit
/// how often insula may act at all, so that a mistake elsewhere can't use two.
fn bounds_of<'r, 'k>(
    records: impl Iterator<Item = &'r RedemptionRecord>,
    provider: &str,
    keys: impl Iterator<Item = &'k str> + Clone,
    now: DateTime<Utc>,
) -> Result<Bounds, JournalError> {
    let account_bound = chrono::Duration::seconds(SPEND_BOUND_SECS);
    let provider_bound = chrono::Duration::seconds(PROVIDER_REDEMPTION_FLOOR_SECS);
    let mut bounds = Bounds::default();
    for record in records.filter(|record| record.provider == provider) {
        let latest = parse_record_latest_time(record)?;
        bounds.provider_until = bounds.provider_until.max(Some(latest + provider_bound));
        bounds.in_doubt |=
            record.undecided() && record.by_insula() && inside_spend_bound(latest, now);
        for key in keys.clone() {
            if record.spend_bound_covers(provider, key) {
                let until = bounds.account_until.entry(key.to_owned()).or_insert(latest);
                *until = (*until).max(latest + account_bound);
                if record.needs_manual() {
                    bounds.needs_manual.insert(key.to_owned());
                }
            }
            if record.is_for(provider, key) && record.undecided() && record.selector().is_some() {
                bounds.unfinished.insert(key.to_owned());
            }
        }
    }
    Ok(bounds)
}

/// What the other records hold back for a repeat of `records[repeated]`. The
/// first request may never have arrived, and then the repeat is what uses the
/// reset. So it keeps its distance from every use but itself.
fn bounds_of_repeat(
    records: &[RedemptionRecord],
    repeated: usize,
    now: DateTime<Utc>,
) -> Result<Bounds, JournalError> {
    let others = records
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != repeated)
        .map(|(_, record)| record);
    let record = &records[repeated];
    let key = record.seat_key();
    bounds_of(others, &record.provider, std::iter::once(key.as_str()), now)
}

impl RedemptionJournal {
    /// Write the record of a new use before anything is sent. The caller holds
    /// the journal lock.
    fn reserve_use(
        &self,
        mut records: Vec<RedemptionRecord>,
        provider: &str,
        key: &str,
        reset: &HeldReset,
        why: Why,
        now: DateTime<Utc>,
    ) -> Result<Reserved, JournalError> {
        let bounds = bounds_of(records.iter(), provider, std::iter::once(key), now)?;
        if let Some(refusal) = bounds.refusal(key, now) {
            return Ok(Reserved::HeldBack(refusal));
        }
        let claude = provider == CLAUDE_PROVIDER;
        // What is left here is over or can be taken up again. A request that
        // Claude declined used nothing: for the same grant it's asked again
        // under its own id. A nameless ChatGPT request is held by `bounds_of`
        // until a person finishes it: guessing which credit it used is unsafe.
        for record in &mut records {
            if !record.is_for(provider, key) || record.status != JournalStatus::Pending {
                continue;
            }
            if record.selector() == Some(reset.id.as_str()) {
                record.last_attempt_at = Some(now.to_rfc3339());
                record.attempt_count = record.attempt_count.saturating_add(1);
                record.claude_declined = false;
                record.automatic = Some(why.as_str().to_owned());
                let request_id = record.redeem_request_id.clone();
                self.save(&records)?;
                return Ok(Reserved::Send {
                    request_id,
                    selector: reset.id.clone(),
                });
            }
            record.status = JournalStatus::Abandoned;
            record.claude_grant_id = None;
        }
        let request_id = match reset.first_request_id.as_deref() {
            None => Uuid::new_v4().to_string(),
            Some(first) => {
                let mut newest = 0;
                for record in records.iter().filter(|r| r.is_for(provider, key)) {
                    let Some(number) = record
                        .request_ids()
                        .filter_map(|id| crate::claude_resets::request_number(first, id))
                        .max()
                    else {
                        continue;
                    };
                    newest = newest.max(number);
                    if !matches!(record.outcome, None | Some(ConsumeOutcome::NothingToReset)) {
                        return Ok(Reserved::Answered);
                    }
                }
                let next = match newest {
                    0 => Some(first.to_owned()),
                    newest => crate::claude_resets::request_id_after(first, newest),
                };
                match next {
                    Some(id) => id,
                    None => return Ok(Reserved::Answered),
                }
            }
        };
        let (account_id, person_id) = record_identity(provider, key);
        records.push(RedemptionRecord {
            account_id,
            person_id,
            redeem_request_id: request_id.clone(),
            created_at: now.to_rfc3339(),
            last_attempt_at: Some(now.to_rfc3339()),
            attempt_count: 1,
            status: JournalStatus::Pending,
            outcome: None,
            resolved_at: None,
            // Claude's ids are made from the grant, so their records are kept
            // for good, as those of the older automatic setting are.
            manual: claude,
            provider: provider.to_owned(),
            codex_credit_id: (!claude).then(|| reset.id.clone()),
            claude_grant_id: claude.then(|| ClaudeGrantId(reset.id.clone())),
            claude_declined: false,
            reply_request_ids: Vec::new(),
            automatic: Some(why.as_str().to_owned()),
        });
        self.save(&records)?;
        eprintln!("{LOG_TAG} {provider} reset journal reserve account_id={key} redeem_request_id={request_id}");
        Ok(Reserved::Send {
            request_id,
            selector: reset.id.clone(),
        })
    }

    /// Note one more attempt of a request that never got its answer. With
    /// `may_use_reset` the bounds hold it back like a new use, and then its
    /// record stays as it is. The caller holds the journal lock.
    fn reserve_repeat(
        &self,
        records: &[RedemptionRecord],
        provider: &str,
        key: &str,
        request_id: &str,
        may_use_reset: bool,
        now: DateTime<Utc>,
    ) -> Result<Reserved, JournalError> {
        let repeated = records.iter().enumerate().find_map(|(index, record)| {
            (record.is_for(provider, key)
                && record.redeem_request_id == request_id
                && record.undecided())
            .then(|| Some((index, record.selector()?.to_owned())))
            .flatten()
        });
        let Some((index, selector)) = repeated else {
            return Ok(Reserved::Answered);
        };
        if may_use_reset {
            if let Some(refusal) = bounds_of_repeat(records, index, now)?.refusal(key, now) {
                return Ok(Reserved::HeldBack(refusal));
            }
        }
        self.record_attempt_for(provider, key, request_id, now)?;
        Ok(Reserved::Send {
            request_id: request_id.to_owned(),
            selector,
        })
    }

    /// The provider decided against a request, so nothing was used. Claude's
    /// can be asked again under the same id; OpenAI's is over.
    fn decline(&self, provider: &str, key: &str, request_id: &str) -> Result<(), JournalError> {
        if provider == CLAUDE_PROVIDER {
            return self.mark_declined(provider, key, request_id);
        }
        let mut records = self.load()?;
        for record in &mut records {
            if record.is_for(provider, key)
                && record.redeem_request_id == request_id
                && record.status == JournalStatus::Pending
            {
                record.status = JournalStatus::Abandoned;
                record.codex_credit_id = None;
            }
        }
        self.save(&records)
    }
}

impl ResetCoordinator {
    /// What holds the next automatic use of `provider` back, for each of
    /// `keys` and for all.
    pub(crate) fn automatic_bounds<'a>(
        &self,
        provider: &str,
        keys: impl Iterator<Item = &'a str> + Clone,
        now: DateTime<Utc>,
    ) -> Result<Bounds, JournalError> {
        let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
        let records = self.journal.records()?;
        if provider == CODEX_PROVIDER {
            let held: HashSet<_> = records
                .iter()
                .filter(|r| r.needs_manual())
                .map(|r| (r.seat_key(), r.redeem_request_id.clone()))
                .collect();
            let mut announced = self
                .pending_without_credit
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for (key, _) in held.difference(&announced) {
                eprintln!("{LOG_TAG} codex reset withheld for account_id={} reason=pending_without_credit: Use a saved reset of this account by hand to finish the earlier request.", key.escape_debug());
            }
            *announced = held;
        }
        bounds_of(records.iter(), provider, keys, now)
    }

    /// `provider`'s requests that may have been carried out and named their
    /// reset.
    pub(crate) fn unfinished(
        &self,
        provider: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<Unfinished>, JournalError> {
        let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
        let mut unfinished = Vec::new();
        let records = self.journal.records()?;
        for (index, record) in records.iter().enumerate() {
            if record.provider != provider
                || !record.undecided()
                || record.has_ambiguous_codex_account()
            {
                continue;
            }
            let Some(selector) = record.selector().map(str::to_owned) else {
                continue;
            };
            unfinished.push(Unfinished {
                key: record.seat_key(),
                request_id: record.redeem_request_id.clone(),
                selector,
                why: record.automatic.as_deref().and_then(Why::parse),
                by_hand: !record.by_insula(),
                attempts: record.attempt_count,
                last: parse_record_latest_time(record)?,
                bounds: bounds_of_repeat(&records, index, now)?,
            });
        }
        Ok(unfinished)
    }

    /// Write a decided use to the journal, send it with `post`, and record what
    /// became of it. `post` gets the request id and the reset to name.
    ///
    /// `gate` is asked while the journal lock is held: a manual use or a
    /// changed setting that came first is then already seen.
    pub(crate) async fn send_automatic<F, Fut>(
        &self,
        provider: &str,
        key: &str,
        what: &OrderedUse,
        gate: &Gate,
        send_by: Instant,
        post: F,
    ) -> OrderResult
    where
        F: FnOnce(String, String) -> Fut,
        Fut: Future<Output = Result<ConsumeOutcome, SendError>>,
    {
        let reserved = {
            let _guard = self.lock_for_reservation();
            if !gate() || crate::scheduler_now() >= send_by {
                return OrderResult::NotPermitted;
            }
            self.journal.load().and_then(|before| {
                let now = Utc::now();
                let reserved = match what {
                    OrderedUse::New { reset, why } => {
                        self.journal
                            .reserve_use(before.clone(), provider, key, reset, *why, now)?
                    }
                    OrderedUse::Repeat {
                        request_id,
                        may_use_reset,
                    } => self.journal.reserve_repeat(
                        &before,
                        provider,
                        key,
                        request_id,
                        *may_use_reset,
                        now,
                    )?,
                };
                if matches!(reserved, Reserved::Send { .. })
                    && (!gate() || crate::scheduler_now() >= send_by)
                {
                    // Nothing was sent. Restore the journal to its earlier state.
                    self.journal.save(&before)?;
                    return Ok(None);
                }
                Ok(Some(reserved))
            })
        };
        let (request_id, selector) = match reserved {
            Ok(Some(Reserved::Send {
                request_id,
                selector,
            })) => (request_id, selector),
            Ok(Some(Reserved::HeldBack(refusal))) => return OrderResult::HeldBack(refusal),
            Ok(Some(Reserved::Answered)) => return OrderResult::Failed,
            Ok(None) => return OrderResult::NotPermitted,
            // The error isn't logged: it can quote the journal's text.
            Err(_) => {
                eprintln!("{LOG_TAG} warning: {provider} reset journal unusable for account_id={key}; no saved reset is used");
                return OrderResult::Failed;
            }
        };
        let answer = post(request_id.clone(), selector).await;
        let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
        let unrecorded = || {
            eprintln!("{LOG_TAG} warning: {provider} reset journal could not record the answer for account_id={key} redeem_request_id={request_id}");
        };
        match answer {
            Ok(outcome) => {
                let at = self
                    .journal
                    .resolve_for(provider, key, &request_id, outcome)
                    .unwrap_or_else(|_| {
                        unrecorded();
                        Utc::now()
                    });
                // `already_redeemed` answers a repeat with what the first
                // request did. To a new request it says that somebody else used
                // this reset, for example another computer, so insula didn't.
                let repeat = matches!(what, OrderedUse::Repeat { .. });
                match outcome {
                    ConsumeOutcome::Reset => OrderResult::Used { request_id, at },
                    ConsumeOutcome::AlreadyRedeemed if repeat => {
                        OrderResult::Used { request_id, at }
                    }
                    _ => OrderResult::Declined { until: None },
                }
            }
            Err(SendError::Declined { until }) => {
                if self.journal.decline(provider, key, &request_id).is_err() {
                    unrecorded();
                }
                OrderResult::Declined { until }
            }
            Err(SendError::InDoubt) => OrderResult::InDoubt,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_gate_closed_after_reservation_sends_nothing_and_restores_the_journal() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let directory = crate::tests::ResetTempDir::with_prefix("ck-reset", "send-gate");
        let path = directory.path().join("redemptions.json");
        let coordinator = ResetCoordinator::new(RedemptionJournal::new(path.clone())).unwrap();
        let new = OrderedUse::New {
            reset: HeldReset {
                id: "synthetic-credit".into(),
                kind: None,
                ends_at: None,
                usable: true,
                left: 1,
                first_request_id: None,
            },
            why: Why::BeforeExpiry,
        };
        let deadline = || crate::scheduler_now() + std::time::Duration::from_secs(30);
        let shut_after_reservation = || {
            let called = AtomicUsize::new(0);
            let gate: Gate = Arc::new(move || called.fetch_add(1, Ordering::SeqCst) == 0);
            gate
        };
        async fn unexpected_post(_: String, _: String) -> Result<ConsumeOutcome, SendError> {
            panic!("a reset was sent after its gate closed");
        }
        let result = coordinator
            .send_automatic(
                CODEX_PROVIDER,
                "synthetic-account",
                &new,
                &shut_after_reservation(),
                deadline(),
                unexpected_post,
            )
            .await;
        assert_eq!(result, OrderResult::NotPermitted);
        assert!(coordinator.journal.records().unwrap().is_empty());

        let open: Gate = Arc::new(|| true);
        let result = coordinator
            .send_automatic(
                CODEX_PROVIDER,
                "synthetic-account",
                &new,
                &open,
                deadline(),
                |_, _| async { Err(SendError::InDoubt) },
            )
            .await;
        assert_eq!(result, OrderResult::InDoubt);
        let before = std::fs::read(&path).unwrap();
        let request_id = coordinator
            .journal
            .records()
            .unwrap()
            .remove(0)
            .redeem_request_id;
        let repeat = OrderedUse::Repeat {
            request_id,
            may_use_reset: false,
        };
        let result = coordinator
            .send_automatic(
                CODEX_PROVIDER,
                "synthetic-account",
                &repeat,
                &shut_after_reservation(),
                deadline(),
                unexpected_post,
            )
            .await;
        assert_eq!(result, OrderResult::NotPermitted);
        assert_eq!(std::fs::read(path).unwrap(), before);
    }
}
