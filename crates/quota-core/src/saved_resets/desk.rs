//! Polls, decides and sends: for routing's question, and by itself.
//!
//! One thing at a time per provider. The journal's lock is what prevents a
//! second use; the order here only saves work.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use tokio::sync::{mpsc, watch, Notify};
#[cfg(test)]
use tokio_util::sync::CancellationToken;

use super::decide::{self, Bounds, Choice, Lane, LaneState, Provider, Terms};
use super::grounds;
use super::settings::{Rule, SavedResetPolicy};
use super::{
    Answer, AutomaticUse, Gate, LimitReading, OrderResult, OrderedUse, Question, Reason, Refusal,
    SavedResetOrder, SavedResetUse, Why, PROVIDERS,
};
use crate::codex_resets::{ResetCoordinator, Unfinished, SPEND_BOUND_SECS};
use crate::moment::Moment;
use crate::provider::CredentialHandle;
use crate::refresh::{self, AttemptSequence, Incarnation, ProviderSlot};
use crate::requests::{DeskFlight, FetchOutcome};
use crate::store::SlotKey;
use crate::{scheduler_now, Registry, LOG_TAG};

/// An account's own poll may be this old for a decision.
const FRESH_FOR: Duration = Duration::from_secs(60);
/// How long a question waits for the polls it asked for.
const POLL_PATIENCE: Duration = Duration::from_secs(15);
/// Nothing is sent later than this after the question. The slower provider,
/// Claude, gets 25 seconds to answer, so the answer to the question is there
/// within [`ANSWER_WITHIN`].
const SEND_WITHIN: Duration = Duration::from_secs(19);
const ANSWER_WITHIN: Duration = Duration::from_secs(45);
/// What a different question hears while one is running.
const BUSY_RETRY_SECS: i64 = 10;
/// Insula decides that work would stop only when routing hasn't called for
/// this long since the start.
const WITHOUT_ROUTING_AFTER: Duration = Duration::from_secs(10 * 60);
/// Held readings of this age are good enough to see whether it's worth polling
/// all accounts, and for nothing else. A poll is at most 15 minutes away while
/// reply readings arrive.
const HELD_FOR: Duration = Duration::from_secs(20 * 60);
/// The pause after a use that couldn't be sent, for example because the vault
/// didn't answer.
const FAILED_PAUSE: Duration = Duration::from_secs(5 * 60);
/// The first repeat of an unanswered request; each later one waits twice as
/// long, up to the bound for one account.
const FIRST_REPEAT_SECS: i64 = 60;

/// The last poll of one sign-in that insula made itself.
#[derive(Clone)]
struct OwnPoll {
    incarnation: Incarnation,
    sequence: AttemptSequence,
    /// When it started: the answer is at most this old.
    at: Moment,
    completed_at: Instant,
    account_id: Option<String>,
    person_id: Option<String>,
    record_version: Option<u64>,
    result: PollResult,
}

#[derive(Clone)]
enum PollResult {
    Read(Arc<LimitReading>),
    SignInRejected,
    /// There is no sign-in here at all, so no account either.
    NoAccount,
    Failed,
}

type Polls = HashMap<SlotKey, OwnPoll>;

enum PollAge<'a> {
    Recent(Duration),
    AfterUse {
        at: Instant,
        before: &'a HashMap<SlotKey, (Incarnation, AttemptSequence)>,
    },
}

impl PollAge<'_> {
    fn accepts(&self, key: &SlotKey, poll: &OwnPoll, now: Moment) -> bool {
        match self {
            Self::Recent(max_age) => {
                !max_age.is_zero() && poll.at.age(now).is_some_and(|age| age <= *max_age)
            }
            Self::AfterUse { at, before } => {
                poll.at.steady >= *at && before.get(key) != Some(&(poll.incarnation, poll.sequence))
            }
        }
    }
}

/// What is known about the vault record of a poll whose own result doesn't name
/// one: the vault refused to hand it out, or the poll never finished.
pub(crate) struct Unnamed {
    /// The version that the vault served, else the one that it listed when the
    /// poll began.
    pub(crate) version: Option<u64>,
    /// The record is still the sign-in that the last reading came from.
    pub(crate) same_sign_in: bool,
}

/// The question in progress for one provider, or insula's own work on it.
struct Running {
    /// Absent for insula's own work.
    question: Option<Question>,
    answer: watch::Receiver<Option<Answer>>,
}

type RunningByProvider = Arc<Mutex<HashMap<String, Running>>>;

/// Ends the entry in [`Desk::running`], also when the work panics.
struct Turn {
    provider: String,
    running: RunningByProvider,
}

impl Drop for Turn {
    fn drop(&mut self) {
        lock(&self.running).remove(&self.provider);
    }
}

enum Join {
    Start(Turn, watch::Sender<Option<Answer>>),
    Wait(watch::Receiver<Option<Answer>>),
    Busy,
}

pub(crate) struct Desk {
    started: Instant,
    routing_called: Arc<AtomicBool>,
    polls: Mutex<HashMap<SlotKey, OwnPoll>>,
    /// Providers with a new poll since the rule was last applied to them.
    polled: Mutex<HashSet<String>>,
    running: RunningByProvider,
    turn_ended: Notify,
    turn_wanted: Notify,
    uses: Mutex<Option<mpsc::UnboundedSender<AutomaticUse>>>,
    paused_until: Mutex<HashMap<String, Instant>>,
    /// Lines that are logged once per process.
    told: Mutex<HashSet<String>>,
    /// Why routing's last question about each provider ended without a use.
    last_no: Mutex<HashMap<String, Reason>>,
    #[cfg(test)]
    use_lines: Mutex<Vec<String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Desk {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            started: now,
            routing_called: Arc::default(),
            polls: Mutex::default(),
            polled: Mutex::default(),
            running: Arc::default(),
            turn_ended: Notify::new(),
            turn_wanted: Notify::new(),
            uses: Mutex::default(),
            paused_until: Mutex::default(),
            told: Mutex::default(),
            last_no: Mutex::default(),
            #[cfg(test)]
            use_lines: Mutex::default(),
        }
    }

    /// Keep what a finished poll says. A reported reply reading never comes
    /// here.
    pub(crate) fn note_poll(
        &self,
        key: &SlotKey,
        prev: &ProviderSlot,
        outcome: &FetchOutcome,
        at: Moment,
        completed_at: Instant,
        unnamed: Unnamed,
    ) {
        if !PROVIDERS.contains(&key.provider.as_str()) {
            return;
        }
        let mut observed = prev.observation.clone().filter(|_| unnamed.same_sign_in);
        let mut record_version = None;
        let result = match outcome {
            FetchOutcome::Cancelled => return,
            FetchOutcome::TimedOut | FetchOutcome::Panicked => PollResult::Failed,
            FetchOutcome::Attempt(attempt) => {
                if attempt.observed.is_some() {
                    observed.clone_from(&attempt.observed);
                }
                record_version = attempt
                    .observed
                    .as_ref()
                    .and_then(|seen| seen.record_version);
                match (&attempt.usage, &attempt.limit_reading) {
                    (Ok(_), Some(reading)) => PollResult::Read(Arc::new(reading.clone())),
                    (Ok(_), None) => PollResult::Failed,
                    (Err(_), _) if attempt.sign_in_rejected => PollResult::SignInRejected,
                    (Err(crate::provider::FetchError::NoSession(_)), _) => PollResult::NoAccount,
                    (Err(_), _) => PollResult::Failed,
                }
            }
        };
        // A reading counts only with the record that it names. A failure says no
        // more than that this sign-in couldn't be read, or has ended, so the record
        // that was asked for is enough.
        if !matches!(result, PollResult::Read(_)) {
            record_version = record_version.or(unnamed.version);
        }
        let (account_id, person_id) =
            observed.map_or((None, None), |seen| (seen.account_id, seen.person_id));
        let poll = OwnPoll {
            incarnation: prev.incarnation,
            sequence: prev.attempt_sequence,
            at,
            completed_at,
            account_id,
            person_id,
            record_version,
            result,
        };
        lock(&self.polls).insert(key.clone(), poll);
        lock(&self.polled).insert(key.provider.clone());
    }

    pub(crate) fn turn_ended(&self) {
        self.turn_ended.notify_one();
    }

    /// Wake the refresher's loop, because an account is due that wasn't before.
    pub(crate) fn want_turn(&self) {
        self.turn_wanted.notify_one();
    }

    pub(crate) async fn turn_wanted(&self) {
        self.turn_wanted.notified().await;
    }

    /// Hand an automatic use over for the notice. It never waits.
    pub(crate) fn announce(&self, used: AutomaticUse) {
        if let Some(uses) = &*lock(&self.uses) {
            if let Err(undelivered) = uses.send(used) {
                eprintln!("{LOG_TAG} delivery of a {} saved reset notice was not confirmed before shutdown", undelivered.0.provider);
            }
        }
    }

    fn join(&self, provider: &str, question: Option<&Question>) -> Join {
        let mut running = lock(&self.running);
        match running.get(provider) {
            Some(current) if question.is_some() && current.question.as_ref() == question => {
                Join::Wait(current.answer.clone())
            }
            Some(_) => Join::Busy,
            None => {
                let (sender, answer) = watch::channel(None);
                running.insert(
                    provider.to_owned(),
                    Running {
                        question: question.cloned(),
                        answer,
                    },
                );
                let turn = Turn {
                    provider: provider.to_owned(),
                    running: Arc::clone(&self.running),
                };
                Join::Start(turn, sender)
            }
        }
    }

    /// The log line for an answer to routing without a use. Routing may repeat its
    /// question every few seconds while work waits, so there is a line only when
    /// the reason differs from the last one.
    fn no_use_line(&self, provider: &str, answer: &Answer) -> Option<String> {
        let mut last = lock(&self.last_no);
        let Answer::None(refusal) = answer else {
            last.remove(provider);
            return None;
        };
        let known = last.insert(provider.to_owned(), refusal.reason);
        (known != Some(refusal.reason)).then(|| {
            format!(
                "{provider}: routing asked for a saved reset, none was used: {}",
                refusal.reason.as_str()
            )
        })
    }

    fn tell_once(&self, line: String) {
        if lock(&self.told).insert(line.clone()) {
            eprintln!("{LOG_TAG} {line}");
        }
    }
}

/// One sign-in of the provider with what insula's own poll says about it.
struct Seat {
    handle: CredentialHandle,
    account_id: Option<String>,
    person_id: Option<String>,
    /// The journal's key of the account.
    key: Option<String>,
    listed: bool,
    needs_sign_in: bool,
    poll: Option<OwnPoll>,
}

impl Seat {
    /// `None` also when the clocks can't tell, and then the reading counts for
    /// nothing.
    fn age(&self, now: Moment) -> Option<Duration> {
        self.poll.as_ref()?.at.age(now)
    }

    fn reading(&self) -> Option<&LimitReading> {
        match &self.poll.as_ref()?.result {
            PollResult::Read(reading) => Some(reading),
            _ => None,
        }
    }

    fn lane(&self, max_age: Duration, now: Moment) -> Lane<'_> {
        let age = self.age(now).unwrap_or(Duration::MAX);
        let state = match self.poll.as_ref().map(|poll| &poll.result) {
            _ if self.needs_sign_in => LaneState::SignInRejected,
            Some(PollResult::Read(reading)) => LaneState::Read { reading, age },
            Some(PollResult::SignInRejected) if age <= max_age => LaneState::SignInRejected,
            _ => LaneState::Unknown,
        };
        Lane {
            key: self.key.as_deref(),
            listed: self.listed,
            state,
        }
    }

    fn credential_ref(&self) -> Option<&str> {
        self.handle.vault_credential_id()
    }
}

/// Who wants a use because work would stop.
struct Wanted<'a> {
    /// Routing's question; absent when insula decides without routing, and
    /// then every account is listed.
    question: Option<&'a Question>,
    provider: &'a str,
}

/// What `decide_and_send` leaves to do: read this account again.
type Reread = Option<String>;

#[derive(Default)]
struct WorkInventory {
    generation: Option<u64>,
    versions: HashMap<String, u64>,
}

impl WorkInventory {
    /// Whether `poll` met the sign-in that the vault lists now, and not one that
    /// was replaced or renewed since. "No sign-in" for a listed record is a
    /// contradiction, so it's no reason to leave the account out.
    fn accepts(&self, key: &SlotKey, poll: &OwnPoll) -> bool {
        let Some(id) = key.handle.vault_credential_id() else {
            return true;
        };
        self.generation.is_none()
            || self.versions.get(id).is_some_and(|version| {
                !matches!(poll.result, PollResult::NoAccount)
                    && poll.record_version.is_some_and(|served| served >= *version)
            })
    }
}

#[derive(Default)]
struct SendConditions {
    without_routing: bool,
    inventory: Option<u64>,
}

impl Registry {
    /// Routing has called insula, so only its question counts from now on: it
    /// knows whether work waits.
    pub fn note_routing_call(&self) {
        self.saved_resets
            .routing_called
            .store(true, Ordering::SeqCst);
    }

    /// The automatic uses from now on, for the notice to the person.
    pub fn automatic_saved_reset_uses(&self) -> mpsc::UnboundedReceiver<AutomaticUse> {
        let (sender, receiver) = mpsc::unbounded_channel();
        *lock(&self.saved_resets.uses) = Some(sender);
        receiver
    }

    /// Decide on `config` in a registry that was built from a provider list.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn with_live_config_for_test(mut self, config: crate::config::LiveQuotaConfig) -> Self {
        self.live_config = Some(config);
        self
    }

    /// Answer `usage.request_saved_reset`. The work goes on when the caller
    /// goes away, and an identical question gets the same answer.
    pub async fn request_saved_reset(self: &Arc<Self>, question: Question) -> Answer {
        let started = Moment::now();
        let answer = match self.saved_resets.join(&question.provider, Some(&question)) {
            Join::Busy => {
                let wait = chrono::Duration::seconds(BUSY_RETRY_SECS);
                return Refusal::after(Reason::RecentlyUsed, wait).into();
            }
            Join::Wait(answer) => answer,
            Join::Start(turn, sender) => {
                let answer = sender.subscribe();
                let registry = Arc::clone(self);
                tokio::spawn(async move {
                    let wanted = Wanted {
                        question: Some(&question),
                        provider: &question.provider,
                    };
                    let (answer, reread) = registry.decide_and_send(&wanted, started).await;
                    if let Some(line) = registry
                        .saved_resets
                        .no_use_line(&question.provider, &answer)
                    {
                        eprintln!("{LOG_TAG} {line}");
                    }
                    let _ = sender.send(Some(answer));
                    drop(turn);
                    registry.read_again(&question.provider, reread).await;
                });
                answer
            }
        };
        Self::await_reset_answer(answer, started.steady + ANSWER_WITHIN).await
    }

    async fn await_reset_answer(
        mut answer: watch::Receiver<Option<Answer>>,
        deadline: Instant,
    ) -> Answer {
        match tokio::time::timeout_at(deadline.into(), answer.wait_for(Option::is_some)).await {
            Ok(Ok(answer)) => answer
                .clone()
                .unwrap_or_else(|| Refusal::new(Reason::Failed).into()),
            Ok(Err(_)) => Refusal::new(Reason::Failed).into(),
            Err(_) => Refusal::new(Reason::InDoubt).into(),
        }
    }

    fn saved_reset_rule(&self, provider: &str) -> Rule {
        self.live_config.as_ref().map_or(Rule::OFF, |config| {
            config.saved_reset_policy(provider).rule()
        })
    }

    /// For work that would stop: check the setting, read every account fresh,
    /// decide, and send.
    async fn decide_and_send(&self, wanted: &Wanted<'_>, started: Moment) -> (Answer, Reread) {
        let provider = wanted.provider;
        let refuse = |refusal: Refusal| (Answer::None(refusal), None);
        if self.saved_reset_rule(provider).choice != SavedResetUse::WhenWorkStops {
            return refuse(Refusal::new(Reason::SwitchedOff));
        }
        let Some((seats, inventory_generation)) = self
            .read_for_work(
                provider,
                wanted.question.map(|q| &q.credential_refs),
                started,
            )
            .await
        else {
            return refuse(Refusal::new(Reason::ReadingUnknown));
        };
        if started
            .age(Moment::now())
            .is_none_or(|age| age >= SEND_WITHIN)
        {
            return refuse(Refusal::new(Reason::ReadingUnknown));
        }
        // The polls themselves took part of the time.
        let max_age = FRESH_FOR + scheduler_now().saturating_duration_since(started.steady);
        let Some(journal) = self.reset_journal(provider) else {
            return refuse(Refusal::new(Reason::Failed));
        };
        let decided = self.decide_work(
            provider,
            &seats,
            wanted.question.map(|q| &q.model_window_ids),
            max_age,
            Some(&journal),
        );
        let Choice {
            lane,
            reset,
            windows,
        } = match decided {
            Ok(choice) => choice,
            Err(refusal) => return refuse(refusal),
        };
        let seat = &seats[lane];
        // Every account's reading counted, not only the chosen one's.
        let now = Moment::now();
        let counted = seats.iter().filter(|seat| seat.reading().is_some());
        let oldest = counted.filter_map(|seat| seat.age(now)).max();
        let decided_on = grounds::describe(&reset, &windows, oldest.unwrap_or_default());
        let kind = reset.kind;
        let remaining = left_after(seat);
        let what = OrderedUse::New {
            reset,
            why: Why::WorkWouldStop,
        };
        let without_routing = wanted.question.is_none();
        let result = self
            .send(
                provider,
                seat,
                what,
                SavedResetUse::WhenWorkStops,
                SendConditions {
                    without_routing,
                    inventory: inventory_generation,
                },
                started,
            )
            .await;
        let reread = result.sent().then(|| seat.key.clone()).flatten();
        self.log_use(
            provider,
            seat,
            "because work would stop",
            &result,
            Some(&decided_on),
        );
        let answer = match result {
            OrderResult::Used { request_id, at } => {
                let credential_ref = seat.credential_ref().map(str::to_owned);
                self.saved_resets.announce(AutomaticUse {
                    provider: provider.to_owned(),
                    credential_ref: credential_ref.clone(),
                    request_id: request_id.clone(),
                    why: Why::WorkWouldStop,
                    remaining,
                });
                Answer::Used {
                    provider: provider.to_owned(),
                    credential_ref: credential_ref.unwrap_or_default(),
                    kind,
                    request_id,
                    redeemed_at: at,
                    remaining,
                }
            }
            OrderResult::HeldBack(refusal) => refusal.into(),
            OrderResult::NotPermitted
                if self.saved_reset_rule(provider).choice != SavedResetUse::WhenWorkStops =>
            {
                Refusal::new(Reason::SwitchedOff).into()
            }
            OrderResult::NotPermitted | OrderResult::Failed => Refusal::new(Reason::Failed).into(),
            OrderResult::Declined { until } => Refusal {
                reason: Reason::Declined,
                retry_after: until.map(|until| until - Utc::now()),
            }
            .into(),
            OrderResult::InDoubt => Refusal::new(Reason::InDoubt).into(),
        };
        (answer, reread)
    }

    /// The shared decision over `seats`. Without `journal` the bounds are left
    /// out, for a look at whether it's worth going on.
    fn decide_work(
        &self,
        provider: &str,
        seats: &[Seat],
        models: Option<&BTreeSet<String>>,
        max_age: Duration,
        journal: Option<&ResetCoordinator>,
    ) -> Result<Choice, Refusal> {
        let failed = Refusal::new(Reason::Failed);
        let now = Utc::now();
        let bounds = match journal {
            None => Bounds::default(),
            Some(journal) => bounds(journal, provider, seats, now).ok_or(failed)?,
        };
        let terms = Terms {
            provider: Provider::named(provider).ok_or(failed)?,
            rule: self.saved_reset_rule(provider),
            bounds: &bounds,
            max_age,
            now,
        };
        let read_now = Moment::now();
        let lanes: Vec<_> = seats.iter().map(|s| s.lane(max_age, read_now)).collect();
        let none = BTreeSet::new();
        decide::decide_for_work(&terms, &lanes, models.unwrap_or(&none), None)
    }

    /// The vault's sign-ins that a decision for waiting work has to know, or
    /// `None` while the vault doesn't say for sure. Without a vault there are
    /// none of them.
    fn work_inventory(&self) -> Option<WorkInventory> {
        if self.credential_source.is_none() {
            return Some(WorkInventory::default());
        }
        let listing = self.vault_handle_loader.as_ref()?.capture_listing();
        let generation = listing.current_listing_generation()?;
        let rows = listing.snapshot().map(|snapshot| snapshot.rows);
        Some(WorkInventory {
            generation: Some(generation),
            versions: rows
                .unwrap_or_default()
                .into_iter()
                .map(|row| (row.credential_id, row.record_version))
                .collect(),
        })
    }

    async fn read_for_work(
        &self,
        provider: &str,
        listed: Option<&BTreeSet<String>>,
        started: Moment,
    ) -> Option<(Vec<Seat>, Option<u64>)> {
        loop {
            let inventory = self.work_inventory()?;
            let until = started.steady + POLL_PATIENCE;
            if scheduler_now() > until {
                return None;
            }
            let polls = self
                .poll(
                    provider,
                    PollAge::Recent(FRESH_FOR),
                    until,
                    |_| true,
                    Some(&inventory),
                )
                .await;
            if inventory.generation.is_none_or(|generation| {
                self.vault_handle_loader
                    .as_ref()
                    .and_then(|loader| loader.current_listing_generation())
                    == Some(generation)
            }) {
                let seats =
                    self.seats_for_inventory(provider, listed, Some(&inventory), Some(&polls));
                return Some((seats, inventory.generation));
            }
        }
    }

    /// Hand a decided use to the provider. It runs in a task of its own, so
    /// that a request that's on its way is always recorded.
    ///
    /// `needs` is the least the setting must still allow at the last moment.
    async fn send(
        &self,
        provider: &str,
        seat: &Seat,
        what: OrderedUse,
        needs: SavedResetUse,
        conditions: SendConditions,
        started: Moment,
    ) -> OrderResult {
        let (Some(config), Some(fetcher), Some(account_id), Some(key)) = (
            self.live_config.clone(),
            self.providers.iter().find(|p| p.name == provider),
            seat.account_id.clone(),
            seat.key.clone(),
        ) else {
            return OrderResult::Failed;
        };
        let routing_called = Arc::clone(&self.saved_resets.routing_called);
        let vault = self.vault_handle_loader.clone();
        let name = provider.to_owned();
        let gate: Gate = Arc::new(move || {
            config.check_user_file();
            let choice = config.saved_reset_policy(&name).rule().choice;
            let allowed = match needs {
                SavedResetUse::WhenWorkStops => choice == SavedResetUse::WhenWorkStops,
                _ => choice.before_expiry(),
            };
            // `send_by` doesn't notice when the computer slept after the decision.
            let age = started.age(Moment::now());
            allowed
                && age.is_some_and(|age| age <= SEND_WITHIN)
                && !(conditions.without_routing && routing_called.load(Ordering::SeqCst))
                && conditions.inventory.is_none_or(|generation| {
                    vault
                        .as_ref()
                        .and_then(|loader| loader.current_listing_generation())
                        == Some(generation)
                })
        });
        let order = SavedResetOrder {
            handle: seat.handle.clone(),
            account_id,
            person_id: seat.person_id.clone(),
            key,
            what,
            gate,
            send_by: started.steady + SEND_WITHIN,
        };
        let fetcher = Arc::clone(&fetcher.fetcher);
        let sending = tokio::spawn(async move { fetcher.send_saved_reset(order).await });
        match tokio::time::timeout_at((started.steady + ANSWER_WITHIN).into(), sending).await {
            Ok(Ok(result)) => result,
            _ => OrderResult::InDoubt,
        }
    }

    /// The last polls say what was before the use. Every lane of the account
    /// is read again, and a turn of the refresher publishes the reading.
    async fn read_again(&self, provider: &str, account: Reread) {
        let Some(key) = account else { return };
        let seats = self.seats(provider, None);
        let accounts: HashSet<&str> = seats
            .iter()
            .filter(|seat| seat.key.as_deref() == Some(key.as_str()))
            .filter_map(|seat| seat.account_id.as_deref())
            .collect();
        let (at, before) = {
            let mut store = lock(&self.store);
            let at = scheduler_now();
            let before = store
                .snapshot()
                .into_iter()
                .filter(|(key, _)| key.provider == provider)
                .map(|(key, slot)| (key, (slot.incarnation, slot.attempt_sequence)))
                .collect();
            for account in &accounts {
                store.mark_account_due(provider, account, at);
            }
            (at, before)
        };
        // An older request can take up to one deadline to leave the slot. The
        // follow-up then gets its full fetch deadline; nobody awaits the reply here.
        self.poll(
            provider,
            PollAge::AfterUse {
                at,
                before: &before,
            },
            at + refresh::FETCH_DEADLINE * 2,
            |slot| slot.account_id().is_some_and(|id| accounts.contains(id)),
            None,
        )
        .await;
        self.saved_resets.want_turn();
    }

    /// Poll `provider`'s sign-ins whose own poll is older than `max_age`, all
    /// at once, and wait `patience` at most. What isn't there by then stays
    /// unread. A sign-in that has to be renewed is left out, and so is one that
    /// a 429 told to wait.
    #[cfg(test)]
    async fn poll_older_than(
        &self,
        provider: &str,
        max_age: Duration,
        patience: Duration,
        wanted: impl Fn(&ProviderSlot) -> bool,
    ) {
        self.poll(
            provider,
            PollAge::Recent(max_age),
            scheduler_now() + patience,
            wanted,
            None,
        )
        .await;
    }

    async fn poll(
        &self,
        provider: &str,
        age: PollAge<'_>,
        until: Instant,
        wanted: impl Fn(&ProviderSlot) -> bool,
        inventory: Option<&WorkInventory>,
    ) -> Polls {
        let Some(provider_index) = self.providers.iter().position(|p| p.name == provider) else {
            return Polls::new();
        };
        let shutdown = self.request_shutdown_token();
        let mut tracked = HashMap::<SlotKey, DeskFlight>::new();
        let mut decided = HashMap::<SlotKey, (Incarnation, Option<OwnPoll>)>::new();
        loop {
            if shutdown.is_cancelled() {
                return Polls::new();
            }
            let now = Moment::now();
            let expired = now.steady >= until;
            let (waiting, change) =
                self.desk_request_round(provider_index, |key, slot, running, blocked| {
                    if decided
                        .get(key)
                        .is_some_and(|(incarnation, _)| *incarnation == slot.incarnation)
                    {
                        return false;
                    }
                    let mut done = |poll| {
                        decided.insert(key.clone(), (slot.incarnation, poll));
                        false
                    };
                    let polls = lock(&self.saved_resets.polls);
                    let last = polls.get(key).filter(|poll| {
                        poll.incarnation == slot.incarnation && poll.completed_at <= until
                    });
                    let acceptable =
                        |poll: &&OwnPoll| inventory.is_none_or(|set| set.accepts(key, poll));
                    let held = last.filter(acceptable);
                    if let Some(request) = tracked.get(key) {
                        if running == Some(&request.flight) {
                            return if expired || blocked { done(None) } else { true };
                        }
                        let result = last
                            .filter(|poll| request.flight.matches(poll.incarnation, poll.sequence));
                        if request.started_here
                            || (matches!(age, PollAge::Recent(_))
                                && request.flight.belongs_to(slot)
                                && result
                                    .is_none_or(|poll| !matches!(poll.result, PollResult::Read(_))))
                        {
                            // A joined failure is evidence that the account could
                            // not be read, not a reason to fetch it a second time.
                            return done(result.filter(acceptable).cloned());
                        }
                    }
                    if held.is_some_and(|poll| age.accepts(key, poll, now))
                        || !wanted(slot)
                        || blocked
                    {
                        return done(held.cloned());
                    }
                    if expired {
                        return done(None);
                    }
                    true
                });
            if waiting.is_empty() {
                return decided
                    .into_iter()
                    .filter_map(|(key, (_, poll))| Some((key, poll?)))
                    .collect();
            }
            for request in waiting {
                let key = request.flight.key.clone();
                if !tracked.get(&key).is_some_and(|old| old.started_here) {
                    tracked.insert(key, request);
                }
            }
            tokio::select! {
                _ = shutdown.cancelled() => return Polls::new(),
                _ = change => {},
                _ = tokio::time::sleep_until(until.into()) => {},
            }
        }
    }

    /// Every sign-in of `provider` that insula knows. `listed` are the vault ids
    /// that the waiting work may use; without it, all of them.
    fn seats(&self, provider: &str, listed: Option<&BTreeSet<String>>) -> Vec<Seat> {
        self.seats_for_inventory(provider, listed, None, None)
    }

    fn seats_for_inventory(
        &self,
        provider: &str,
        listed: Option<&BTreeSet<String>>,
        inventory: Option<&WorkInventory>,
        accepted: Option<&Polls>,
    ) -> Vec<Seat> {
        let (slots, enumerated) = {
            let store = lock(&self.store);
            (
                store.snapshot(),
                store.enumeration_succeeded(provider)
                    && inventory
                        .and_then(|inventory| inventory.generation)
                        .is_none_or(|generation| generation == store.vault_listing_generation),
            )
        };
        let polls = lock(&self.saved_resets.polls).clone();
        let latched = lock(&self.latched_vault_ids).clone();
        let mut seats: Vec<Seat> = slots
            .into_iter()
            .filter(|(key, _)| key.provider == provider)
            .filter_map(|(key, slot)| {
                let poll = polls
                    .get(&key)
                    .filter(|poll| poll.incarnation == slot.incarnation)
                    .filter(|poll| inventory.is_none_or(|inventory| inventory.accepts(&key, poll)))
                    // A late or superseding poll belongs to the next decision.
                    .filter(|poll| {
                        accepted.is_none_or(|accepted| {
                            accepted
                                .get(&key)
                                .is_some_and(|read| read.sequence == poll.sequence)
                        })
                    })
                    .cloned();
                if matches!(
                    poll.as_ref().map(|p| &p.result),
                    Some(PollResult::NoAccount)
                ) {
                    return None;
                }
                let (account_id, person_id) = poll.as_ref().map_or((None, None), |poll| {
                    (poll.account_id.clone(), poll.person_id.clone())
                });
                let id = key.handle.vault_credential_id();
                Some(Seat {
                    key: account_id.as_deref().map(|account| {
                        crate::codex_resets::seat_key(account, person_id.as_deref())
                    }),
                    listed: listed.is_none_or(|listed| id.is_some_and(|id| listed.contains(id))),
                    needs_sign_in: id.is_some_and(|id| latched.contains(id)),
                    account_id,
                    person_id,
                    handle: key.handle,
                    poll,
                })
            })
            .collect();
        // A second sign-in of an account that another one read says nothing
        // more when it fails. Several people can share one ChatGPT workspace,
        // though, and as long as the vault doesn't know them all, the one that
        // failed may be somebody with room.
        let read: HashSet<String> = seats
            .iter()
            .filter(|seat| seat.reading().is_some())
            .filter_map(|seat| seat.key.clone())
            .collect();
        seats.retain(|seat| {
            let same_account = seat.reading().is_none()
                && seat.key.as_ref().is_some_and(|key| read.contains(key))
                && (provider != crate::codex::PROVIDER_NAME
                    || !seat.handle.is_vault()
                    || seat
                        .account_id
                        .as_deref()
                        .is_some_and(|account| self.codex_people_known(provider, account)));
            !same_account
        });
        if !enumerated {
            // There may be accounts that insula can't name.
            seats.push(Seat {
                handle: CredentialHandle::implicit(),
                account_id: None,
                person_id: None,
                key: None,
                listed: false,
                needs_sign_in: false,
                poll: None,
            });
        }
        seats.sort_by(|left, right| left.handle.sort_cmp(&right.handle));
        seats
    }

    fn reset_journal(&self, provider: &str) -> Option<Arc<ResetCoordinator>> {
        let journal = self
            .providers
            .iter()
            .find(|p| p.name == provider)?
            .fetcher
            .reset_journal();
        if journal.is_none() {
            self.saved_resets.tell_once(format!(
                "warning: the journal of saved resets can't be used, so no saved reset of \
                 {provider} is used by itself"
            ));
        }
        journal
    }

    /// Apply the rule after each turn that polled a provider, until dropped.
    pub(crate) async fn use_saved_resets_by_rule(&self) {
        loop {
            self.saved_resets.turn_ended.notified().await;
            self.forget_removed_sign_ins();
            for provider in PROVIDERS {
                self.apply_saved_reset_rule(provider).await;
            }
        }
    }

    /// Drop the polls of sign-ins that are gone. A sign-in leaves the store only
    /// when a listing succeeded without it, so a failed listing drops nothing.
    fn forget_removed_sign_ins(&self) {
        let store = lock(&self.store);
        lock(&self.saved_resets.polls).retain(|key, poll| {
            store
                .get(key)
                .is_some_and(|slot| slot.incarnation == poll.incarnation)
        });
    }

    /// Insula's own uses of `provider`'s saved resets: first finish a request
    /// without an answer, then a reset that would end unused, then work that
    /// would stop, if there's no routing. One at a time.
    pub(crate) async fn apply_saved_reset_rule(&self, provider: &str) {
        let Some(config) = self.live_config.as_ref() else {
            return;
        };
        let SavedResetPolicy::Rule(rule) = config.saved_reset_policy(provider) else {
            return;
        };
        for ignored in config.ignored_reset_settings(provider) {
            self.saved_resets.tell_once(format!(
                "{ignored} is ignored because {provider}.saved_resets is set"
            ));
        }
        let now = scheduler_now();
        let paused = lock(&self.saved_resets.paused_until)
            .get(provider)
            .is_some_and(|until| *until > now);
        if !rule.choice.before_expiry()
            || paused
            || !lock(&self.saved_resets.polled).remove(provider)
        {
            return;
        }
        let Join::Start(turn, _answer) = self.saved_resets.join(provider, None) else {
            // A question is running. Look again after the next turn.
            lock(&self.saved_resets.polled).insert(provider.to_owned());
            return;
        };
        let reread = self.use_by_itself(provider, rule).await;
        drop(turn);
        self.read_again(provider, reread).await;
    }

    async fn use_by_itself(&self, provider: &str, rule: Rule) -> Reread {
        let journal = self.reset_journal(provider)?;
        if let Some((account, result)) = self.repeat_unfinished(provider, &journal).await {
            self.pause_after(provider, &result);
            return result.sent().then_some(account).flatten();
        }
        let seats = self.seats(provider, None);
        if let Some((seat, result)) = self
            .use_before_expiry(provider, rule, &seats, &journal)
            .await
        {
            self.pause_after(provider, &result);
            return result.sent().then(|| seat.key.clone()).flatten();
        }
        let up = scheduler_now().saturating_duration_since(self.saved_resets.started);
        if rule.choice != SavedResetUse::WhenWorkStops
            || self.saved_resets.routing_called.load(Ordering::SeqCst)
            || up < WITHOUT_ROUTING_AFTER
        {
            return None;
        }
        // Polling every account costs requests, so look at what is held first.
        self.decide_work(provider, &seats, None, HELD_FOR, Some(&journal))
            .ok()?;
        let wanted = Wanted {
            question: None,
            provider,
        };
        let (answer, reread) = self.decide_and_send(&wanted, Moment::now()).await;
        if answer == Answer::None(Refusal::new(Reason::Failed)) {
            self.pause_after(provider, &OrderResult::Failed);
        }
        reread
    }

    fn pause_after(&self, provider: &str, result: &OrderResult) {
        if *result == OrderResult::Failed {
            lock(&self.saved_resets.paused_until)
                .insert(provider.to_owned(), scheduler_now() + FAILED_PAUSE);
        }
    }

    /// Send a request again whose answer never arrived, under its own id. It
    /// must be a while ago, and either harmless or what insula would decide
    /// now; see [`decide::may_repeat`]. With the result comes the account's key.
    async fn repeat_unfinished(
        &self,
        provider: &str,
        journal: &ResetCoordinator,
    ) -> Option<(Reread, OrderResult)> {
        let bound = chrono::Duration::seconds(SPEND_BOUND_SECS);
        for request in journal.unfinished(provider, Utc::now()).ok()? {
            let wait = if request.by_hand {
                // The person may be trying again right now.
                bound
            } else {
                let doubled = FIRST_REPEAT_SECS << request.attempts.saturating_sub(1).min(5);
                chrono::Duration::seconds(doubled).min(bound)
            };
            let started = Moment::now();
            if started.wall - request.last < wait {
                continue;
            }
            let mut seats = self.seats(provider, None);
            let held = self.may_send_again(provider, &seats, &request, FRESH_FOR, HELD_FOR);
            let Some((mut index, mut needs, mut may_use_reset)) = held else {
                continue;
            };
            let mut inventory = None;
            if needs == SavedResetUse::WhenWorkStops {
                // If the first request never arrived, this one uses the reset.
                // So it needs every account read as fresh as a new use does.
                let Some((updated_seats, generation)) =
                    self.read_for_work(provider, None, started).await
                else {
                    continue;
                };
                let max_age = FRESH_FOR + scheduler_now().saturating_duration_since(started.steady);
                seats = updated_seats;
                let fresh = self.may_send_again(provider, &seats, &request, max_age, max_age);
                let Some(fresh) = fresh else { continue };
                (index, needs, may_use_reset) = fresh;
                if needs == SavedResetUse::WhenWorkStops {
                    inventory = generation;
                }
            }
            let seat = &seats[index];
            let reading = seat.reading()?;
            let listed = reading.resets().iter().any(|r| r.id == request.selector);
            let remaining = if listed {
                left_after(seat)
            } else {
                reading.count()
            };
            let what = OrderedUse::Repeat {
                request_id: request.request_id.clone(),
                may_use_reset,
            };
            let result = self
                .send(
                    provider,
                    seat,
                    what,
                    needs,
                    SendConditions {
                        inventory,
                        ..SendConditions::default()
                    },
                    started,
                )
                .await;
            self.log_use(
                provider,
                seat,
                "asked for before, without an answer",
                &result,
                None,
            );
            if let (OrderResult::Used { request_id, .. }, Some(why), false) =
                (&result, request.why, request.by_hand)
            {
                self.saved_resets.announce(AutomaticUse {
                    provider: provider.to_owned(),
                    credential_ref: seat.credential_ref().map(str::to_owned),
                    request_id: request_id.clone(),
                    why,
                    remaining,
                });
            }
            return Some((seat.key.clone(), result));
        }
        None
    }

    /// Whether `request` may go out again by what `seats` say: which of them
    /// sends it, the least the setting must still allow at the last moment, and
    /// whether it could use the reset.
    /// The account's own reading may be `own_age` old, the others' `max_age`.
    fn may_send_again(
        &self,
        provider: &str,
        seats: &[Seat],
        request: &Unfinished,
        own_age: Duration,
        max_age: Duration,
    ) -> Option<(usize, SavedResetUse, bool)> {
        let now = Moment::now();
        // The reading must be newer than the request, or it can't show what
        // the request did.
        let newest = own_age.min((now.wall - request.last).to_std().ok()?);
        let (index, seat) = seats.iter().enumerate().find(|(_, seat)| {
            seat.key.as_deref() == Some(request.key.as_str())
                && seat.age(now).is_some_and(|age| age < newest)
                && seat.reading().is_some()
        })?;
        let terms = Terms {
            provider: Provider::named(provider)?,
            rule: self.saved_reset_rule(provider),
            bounds: &request.bounds,
            max_age,
            now: now.wall,
        };
        let only = Some(request.selector.as_str());
        // Enough for a repeat that's harmless, too.
        let mut needs = SavedResetUse::BeforeExpiry;
        let mut may_use_reset = false;
        let decided_again = || {
            may_use_reset = true;
            let mut lanes: Vec<_> = seats.iter().map(|s| s.lane(max_age, now)).collect();
            for (other, lane) in lanes.iter_mut().enumerate() {
                lane.listed = other == index;
            }
            if matches!(
                decide::decide_before_expiry(&terms, &lanes[index], only),
                Some(Ok(_))
            ) {
                return true;
            }
            needs = SavedResetUse::WhenWorkStops;
            decide::decide_for_work(&terms, &lanes, &BTreeSet::new(), only).is_ok()
        };
        let again = decide::may_repeat(seat.reading()?, &request.selector, decided_again, now.wall);
        again.then_some((index, needs, may_use_reset))
    }

    /// Use the reset that ends first of those that would end unused. Of several
    /// that end together, the one whose limit comes back last.
    async fn use_before_expiry<'a>(
        &self,
        provider: &str,
        rule: Rule,
        seats: &'a [Seat],
        journal: &ResetCoordinator,
    ) -> Option<(&'a Seat, OrderResult)> {
        let started = Moment::now();
        let now = started.wall;
        let bounds = bounds(journal, provider, seats, now)?;
        let terms = Terms {
            provider: Provider::named(provider)?,
            rule,
            bounds: &bounds,
            max_age: FRESH_FOR,
            now,
        };
        let mut chosen: Option<(&Seat, super::HeldReset, Option<DateTime<Utc>>)> = None;
        for seat in seats {
            let lane = seat.lane(FRESH_FOR, started);
            let decided = decide::decide_before_expiry(&terms, &lane, None);
            if let Some(key) = seat.key.as_deref() {
                let withheld = decided.as_ref().and_then(|d| d.as_ref().err());
                let line = withheld.map(|refusal| {
                    format!(
                        "{provider} reset withheld for account_id={key} reason={}: a saved reset \
                         that ends soon is not used yet",
                        refusal.reason.as_str()
                    )
                });
                journal.announce_withheld(key, line.as_deref());
            }
            if let Some(Ok(reset)) = decided {
                let back = decide::brought_back(terms.provider, seat.reading()?, &reset)
                    .iter()
                    .filter_map(|window| window.resets_at)
                    .max();
                if chosen.as_ref().is_none_or(|(_, first, first_back)| {
                    reset.ends_at < first.ends_at
                        || (reset.ends_at == first.ends_at && back > *first_back)
                }) {
                    chosen = Some((seat, reset, back));
                }
            }
        }
        let (seat, reset, _) = chosen?;
        let windows = decide::brought_back(terms.provider, seat.reading()?, &reset);
        let age = seat.age(started).unwrap_or_default();
        let decided_on = grounds::describe(&reset, &windows, age);
        let what = OrderedUse::New {
            reset,
            why: Why::BeforeExpiry,
        };
        let result = self
            .send(
                provider,
                seat,
                what,
                SavedResetUse::BeforeExpiry,
                SendConditions::default(),
                started,
            )
            .await;
        self.log_use(
            provider,
            seat,
            "before it expires",
            &result,
            Some(&decided_on),
        );
        if let OrderResult::Used { request_id, .. } = &result {
            self.saved_resets.announce(AutomaticUse {
                provider: provider.to_owned(),
                credential_ref: seat.credential_ref().map(str::to_owned),
                request_id: request_id.clone(),
                why: Why::BeforeExpiry,
                remaining: left_after(seat),
            });
        }
        Some((seat, result))
    }

    /// One line per use. The provider's own text isn't in the result, so it
    /// can't get into the log. `decided_on` comes from [`grounds::describe`]; a
    /// repeated request has none, because an earlier line has it.
    fn log_use(
        &self,
        provider: &str,
        seat: &Seat,
        why: &str,
        result: &OrderResult,
        decided_on: Option<&str>,
    ) {
        let outcome = match result {
            OrderResult::HeldBack(_) => return,
            OrderResult::NotPermitted => "not sent, the settings or the time changed",
            OrderResult::Failed => "not sent, the sign-in or the journal can't be used",
            OrderResult::Used { .. } => "used",
            OrderResult::Declined { .. } => "declined, nothing was used",
            OrderResult::InDoubt => "no clear answer, the same request goes out again",
        };
        let decided_on = decided_on.map(|on| format!("; {on}")).unwrap_or_default();
        let line = format!(
            "{provider} ({}): saved reset {why}: {outcome}{decided_on}",
            seat.handle.stable_id()
        );
        eprintln!("{LOG_TAG} {line}");
        #[cfg(test)]
        lock(&self.saved_resets.use_lines).push(line);
    }
}

/// What the journal holds back for these accounts, or `None` when it can't be
/// read, and then nothing may be used.
fn bounds(
    journal: &ResetCoordinator,
    provider: &str,
    seats: &[Seat],
    now: DateTime<Utc>,
) -> Option<Bounds> {
    let keys = seats.iter().filter_map(|seat| seat.key.as_deref());
    journal.automatic_bounds(provider, keys, now).ok()
}

/// How many saved resets the account has after one more use.
fn left_after(seat: &Seat) -> Option<u32> {
    seat.reading()?.count()?.checked_sub(1)
}

#[cfg(test)]
#[path = "desk_tests.rs"]
mod tests;
