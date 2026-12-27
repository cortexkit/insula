//! Refresher-owned active fetch units behind the registry mutex.
//!
//! The store only performs in-memory reconciliation, snapshots, heartbeat
//! updates, and incarnation-fenced whole-slot publication. Enumeration, sorting,
//! transition computation, and all asynchronous work happen outside its lock.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::Instant;

use chrono::{DateTime, Utc};

use crate::moment::Moment;
use crate::provider::CredentialHandle;
use crate::vault_handles::{vault_lane_identity, LaneIdentity};

/// How many drop records the ring holds.
///
/// SIZED AS A GAP-CLOSER. At the measured rate on a busy host (~1.4/hour) and a
/// 30-second consumer poll, a hundred records is days of margin -- the ring only
/// has to survive the interval between two consecutive polls, because the durable
/// record is the consumer's own log. Overflow is not silent: `oldest_retained`
/// tells a consumer its cursor fell off.
/// How close two drop records must be to be one reset seen by sibling slots.
///
/// One base interval: slots of the same account are fetched in the same tick or
/// the next, so siblings land inside one poll cycle, while two REAL resets for
/// one account within 60s would need two window boundaries in a minute.
///
/// Deliberately not tied to `refresh::BASE_INTERVAL` by import: this file is the
/// store and that one is the scheduler, and a fold window that silently tracked a
/// cadence change would widen without anyone deciding to widen it.
const SIBLING_FOLD_SECS: i64 = 60;

const DROP_LOG_CAPACITY: usize = 100;

/// One observed decrease in an account's used percent.
///
/// Named for the OBSERVATION rather than a cause. A window rollover, a redeemed
/// reset credit, a goodwill grant and an upstream correction are identical from
/// here, so the record states what was seen and leaves the reading to whoever has
/// more context.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DropRecord {
    /// Monotonic within one `epoch`. Meaningless across epochs.
    pub seq: u64,
    /// Wall clock at the moment the drop was observed, RFC3339 with nanoseconds.
    pub at: String,
    pub provider: String,
    /// Which account the decrease was observed on, when the credential resolves
    /// one.
    ///
    /// WITHOUT THIS A CONSUMER COUNTING RESETS DOUBLE-COUNTS. Detection runs per
    /// SLOT, and a provider can reach one account through several credentials --
    /// a vault handle beside a plugin account, say -- so one underlying reset
    /// produces one record per credential, milliseconds apart and identical on
    /// the wire. Observed live: eight antigravity records in pairs where the real
    /// event count was four.
    ///
    /// The same key `usage.get` entries carry, so drops join to entries without a
    /// second mapping. Absent when the credential resolves no account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The vault record when there is no account to name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    /// The person within `account` the decrease was observed for, for a
    /// ChatGPT workspace published one row per person; the same `personId`
    /// the `usage.get` row carries. Absent everywhere else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub person_id: Option<String>,
    /// Whether the two readings either side were taken across a CONTINUOUS poll
    /// interval. False means the interval had a gap -- suspend, blackout, backoff
    /// -- and a gap hides magnitude: a drop plus later consumption reads smaller
    /// than it was, and a drop followed by a re-fill reads as nothing.
    pub observed_continuously: bool,
}

/// One page of the drop ring.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DropPage {
    /// Identifies the ring these sequences belong to. A different value means the
    /// module restarted and any held cursor is meaningless.
    pub epoch: String,
    /// The oldest sequence still retained, or absent when the ring is empty. A
    /// consumer whose cursor is older than this LOST entries; without it, an
    /// empty page and a lost cursor are the same bytes.
    pub oldest_retained: Option<u64>,
    /// The sequence the next record will take. A consumer resumes from here.
    pub next: u64,
    pub drops: Vec<DropRecord>,
}

use crate::refresh::{AttemptSequence, Incarnation, ProviderSlot};

/// Active fetch-unit identity. The account label is not part of the key because
/// a credential can change accounts without changing its handle.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SlotKey {
    pub provider: String,
    pub handle: CredentialHandle,
}

impl SlotKey {
    pub fn new(provider: impl Into<String>, handle: CredentialHandle) -> Self {
        Self {
            provider: provider.into(),
            handle,
        }
    }

    pub(crate) fn diagnostic_account<'a>(&'a self, slot: &'a ProviderSlot) -> Option<&'a str> {
        slot.account_id()
            .or_else(|| self.handle.vault_credential_id())
    }
}

/// Successful handle enumerations indexed before acquiring the store mutex.
pub(crate) struct AuthoritativeHandles<'a> {
    ordered: Vec<(&'a str, &'a [CredentialHandle])>,
    by_provider: HashMap<&'a str, HashSet<&'a CredentialHandle>>,
}

impl<'a> AuthoritativeHandles<'a> {
    pub(crate) fn new(
        providers: impl IntoIterator<Item = (&'a str, &'a [CredentialHandle])>,
    ) -> Self {
        let ordered: Vec<_> = providers.into_iter().collect();
        let by_provider = ordered
            .iter()
            .map(|(provider, handles)| (*provider, handles.iter().collect()))
            .collect();
        Self {
            ordered,
            by_provider,
        }
    }
}

/// Refresher state protected by [`Registry`](crate::Registry)'s mutex.
/// One stale-serving episode, kept so a climbing counter can be diagnosed.
///
/// `class` is the SAME `errorClass` vocabulary a degraded entry publishes, so a
/// reader does not learn a second set of names: the difference is that a stale
/// entry keeps serving its last healthy window while a degraded one does not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleEpisode {
    pub provider: String,
    /// Absent where the credential resolves no identity, which is most cookie
    /// lanes. Absent means unattributable, never "all accounts".
    pub account: Option<String>,
    /// Absent when the failure carried no class, which the transient paths can
    /// legitimately do.
    pub class: Option<&'static str>,
    /// What the failure SAID, bounded and already redacted. The class is coarse
    /// on purpose -- `upstream_failed` is a 429, a 5xx and a transport error
    /// alike -- and a stale-serving entry publishes no error of its own. Keep
    /// the message here so the cause is still visible after the slot recovers.
    pub message: Option<String>,
    pub at: DateTime<Utc>,
}

pub struct SlotStore {
    pub(crate) vault_listing_generation: u64,
    pub(crate) reply_identities: HashMap<String, crate::call_observations::ReplyIdentity>,
    slots: HashMap<SlotKey, ProviderSlot>,
    /// Providers whose most recent handle enumeration succeeded.
    ///
    /// Replaced wholesale each turn, so a provider that succeeded once and then
    /// failed is removed rather than keeping a stale claim. Empty until the
    /// first turn, which is what keeps a completeness claim unrepresentable
    /// before the refresher has ever run.
    ///
    /// A failed enumeration is not the same as one returning nothing: the first
    /// retains the provider's existing slots and can say nothing about which
    /// accounts it has, while the second is an authoritative statement that it
    /// has none. Both leave the provider with no fresh handle list, so without
    /// recording the outcome the two are indistinguishable afterwards.
    enumerated_ok: HashSet<String>,
    /// The incarnation of each vault record as the previous turn listed it.
    record_incarnations: HashMap<String, String>,
    created_at: Instant,
    last_tick: Option<Moment>,
    next_incarnation: u128,
    next_attempt_sequence: u128,
    /// Monotonic count of stale-serving episodes since process start.
    ///
    /// An episode is a slot ENTERING `StaleTransient` from any other status; a
    /// slot that stays stale across many refresh turns is one episode. In-memory
    /// and reset by a restart on purpose: this answers "has stale-serving fired
    /// since boot", and a durable file would be a second state store with its
    /// own crash semantics for a diagnostic.
    ///
    /// NOT part of the conservation identity. It counts events over time, not
    /// members of a population, so folding it into `fresh + stale + ... ==
    /// providersTotal` would break an instrument consumers rely on.
    stale_episodes: u64,

    /// How many stale-serving episodes each provider has had since boot.
    ///
    /// Beside the total, this answers what the total cannot: seventeen episodes
    /// spread evenly over ten lanes is an environmental problem, and seventeen
    /// concentrated on one lane is that provider. Those want opposite responses.
    ///
    /// THIS REPLACED A SET OF NAMES, which was the first version and which
    /// SATURATES. Every serving lane flaps eventually, so after enough uptime the
    /// set lists all of them and stops discriminating -- observed here after
    /// fourteen hours, with a lane known to flap hourly hidden inside a list that
    /// looked like uniform noise. A structure that only grows answers its
    /// question only while it is young.
    ///
    /// Still bounded by the registry (37 keys at most) however long the process
    /// runs or how often a lane flaps, which is what the set was chosen for.
    stale_episodes_by_provider: BTreeMap<String, u64>,
    /// Dispatched upstream fetch attempts per provider since process start.
    ///
    /// Counted when the refresher schedules each fetch, before the fetch runs, so
    /// successes, failures, timeouts, and panics all describe the same unit of work.
    /// Forwarded call readings are not fetch attempts and never enter this counter.
    fetch_attempts_by_provider: BTreeMap<String, u64>,
    /// The most recent stale-serving episode, with the detail the counters
    /// cannot carry. See `record_stale_episode` for why only the last one.
    last_stale_episode: Option<StaleEpisode>,

    /// How many used-percent decreases have been observed per provider.
    ///
    /// Counted per provider for the same reason as the stale episodes beside it:
    /// a total says how many and the spread says whether one lane is doing all of
    /// it. Bounded by the registry however long the process runs.
    quota_drops_by_provider: BTreeMap<String, u64>,

    /// How many of those decreases were seen across a CONTINUOUS poll interval.
    ///
    /// The rest were inferred across a gap, where the reading understates what
    /// happened: a drop plus subsequent consumption looks smaller than it was,
    /// and a drop followed by a re-fill looks like nothing at all. Published as a
    /// pair with the total, because the ratio is the finding -- if most drops are
    /// inferred, a consumable record needs to say so on every row.
    quota_drops_observed_continuously: u64,

    /// How many paired readings ran and found no decrease.
    ///
    /// The denominator the drop counts were missing. Without it a low drop count
    /// reads the same whether the host was quiet or nothing was comparable.
    quota_comparisons_no_drop: u64,

    /// How many readings could not be compared, by reason.
    ///
    /// Keyed by a stable string from `NotComparable::as_key`, and incremented in
    /// the same statement that returns the reason so the two cannot disagree.
    quota_not_comparable: BTreeMap<String, u64>,

    /// Recent drops, oldest first, so a consumer polling every minute cannot
    /// miss one that happened between two polls.
    ///
    /// A GAP-CLOSER, NOT AN ARCHIVE. Its job is to survive the interval between
    /// two consecutive consumer polls; the durable record is the consumer's own
    /// log. Depth is therefore poll interval times expected rate with margin,
    /// rather than a history depth -- and exceeding it is DETECTABLE rather than
    /// silent, because the page reports the oldest sequence it still holds.
    drop_log: VecDeque<DropRecord>,

    /// The sequence the next record will take. Monotonic within one process.
    drop_log_next_seq: u64,

    /// Identifies THIS process's ring.
    ///
    /// The ring is in memory, so it dies with the process, and a consumer
    /// holding `since=500` across a restart would otherwise resume against a
    /// fresh ring whose sequence means something else entirely. A consumer
    /// cannot currently detect a restart from the wire at all: a
    /// process-lifetime counter that resets to the value it already had reads as
    /// continuous, which is exactly what `vaultConnectionsEstablished` did across
    /// a real restart (insula#5).
    ///
    /// The module already fences this internally with incarnations, attempt
    /// sequences and vault connection generations. This is the same fence made
    /// visible.
    drop_log_epoch: String,
}

impl SlotStore {
    pub fn new(now: Instant) -> Self {
        Self {
            vault_listing_generation: 0,
            reply_identities: HashMap::new(),
            slots: HashMap::new(),
            enumerated_ok: HashSet::new(),
            record_incarnations: HashMap::new(),
            created_at: now,
            last_tick: None,
            next_incarnation: 1,
            next_attempt_sequence: 1,
            stale_episodes: 0,
            stale_episodes_by_provider: BTreeMap::new(),
            fetch_attempts_by_provider: BTreeMap::new(),
            last_stale_episode: None,
            quota_drops_by_provider: BTreeMap::new(),
            quota_drops_observed_continuously: 0,
            quota_comparisons_no_drop: 0,
            quota_not_comparable: BTreeMap::new(),
            drop_log: VecDeque::new(),
            drop_log_next_seq: 0,
            // Wall time at startup, to nanoseconds. Meaningful as well as
            // unique: a consumer can see when this ring began, which a random
            // token would not tell them.
            drop_log_epoch: Utc::now().format("%Y%m%dT%H%M%S%.9f").to_string(),
        }
    }

    /// Whether this provider's most recent handle enumeration succeeded.
    pub fn enumeration_succeeded(&self, provider: &str) -> bool {
        self.enumerated_ok.contains(provider)
    }

    /// Drop the readings of stored keys and web sessions whose vault record is a
    /// new one under the same id: they belong to the credential before it, and the
    /// new record's version can be lower than the one that was read.
    ///
    /// Reconciling gives each its slot back, due now, and a poll of the old record
    /// that is still under way can't publish into it. Sign-ins stay: their
    /// readings carry the account, which the next poll confirms or replaces.
    pub(crate) fn forget_replaced_records<'a>(
        &mut self,
        listed: impl Iterator<Item = (&'a str, &'a str)>,
    ) {
        let now: HashMap<String, String> = listed
            .map(|(id, incarnation)| (id.to_owned(), incarnation.to_owned()))
            .collect();
        self.slots.retain(|key, _| {
            let replaced = key.handle.vault_credential_id().is_some_and(|id| {
                self.record_incarnations
                    .get(id)
                    .zip(now.get(id))
                    .is_some_and(|(before, now)| before != now)
            });
            !replaced || vault_lane_identity(&key.provider, &key.handle) == LaneIdentity::SignIn
        });
        self.record_incarnations = now;
    }

    /// Apply every successful provider enumeration with one store-wide retain pass.
    pub(crate) fn reconcile_batch(
        &mut self,
        authoritative: &AuthoritativeHandles<'_>,
        now: Instant,
    ) {
        // Every provider is enumerated each turn and only the successes reach
        // here, so the set of providers present IS the set that succeeded.
        // Replaced rather than extended: a provider that succeeded last turn and
        // failed this one must lose the claim, not keep it.
        self.enumerated_ok = authoritative
            .ordered
            .iter()
            .map(|(provider, _)| (*provider).to_string())
            .collect();

        self.slots.retain(|key, _| {
            let Some(active) = authoritative.by_provider.get(key.provider.as_str()) else {
                // An absent provider failed enumeration, so its last-known slots remain active.
                return true;
            };
            active.contains(&key.handle)
        });

        for (provider, handles) in &authoritative.ordered {
            self.insert_missing(provider, handles, now);
        }
    }

    /// Give handles a failed enumeration still knows about a slot, without
    /// reaping anything or counting the enumeration as a success.
    ///
    /// Called after [`Self::reconcile_batch`] for providers whose enumeration
    /// failed partway (see `HandlesError::with_known`). Existing slots are left
    /// as they are, exactly as for any failed enumeration.
    pub(crate) fn insert_known(
        &mut self,
        provider: &str,
        handles: &[CredentialHandle],
        now: Instant,
    ) {
        self.insert_missing(provider, handles, now);
    }

    fn insert_missing(&mut self, provider: &str, handles: &[CredentialHandle], now: Instant) {
        for handle in handles {
            let key = SlotKey::new(provider, handle.clone());
            if self.slots.contains_key(&key) {
                continue;
            }
            let incarnation = Incarnation::from_counter(self.next_incarnation);
            // Exhaustion is practically unreachable, but wrapping is safer than
            // panicking while the scheduler owns the cache mutex.
            self.next_incarnation = self.next_incarnation.wrapping_add(1);
            self.slots
                .insert(key, ProviderSlot::due_now(now, incarnation));
        }
    }

    pub fn get(&self, key: &SlotKey) -> Option<&ProviderSlot> {
        self.slots.get(key)
    }

    /// Clone active slots for computation after releasing the mutex.
    pub fn snapshot(&self) -> Vec<(SlotKey, ProviderSlot)> {
        self.slots
            .iter()
            .map(|(key, slot)| (key.clone(), slot.clone()))
            .collect()
    }

    /// Clone the slots of one vault credential, of whatever type it is listed as.
    pub(crate) fn slots_for_credential(
        &self,
        provider: &str,
        credential_id: &str,
    ) -> Vec<(SlotKey, ProviderSlot)> {
        self.slots
            .iter()
            .filter(|(key, _)| {
                key.provider == provider && key.handle.vault_credential_id() == Some(credential_id)
            })
            .map(|(key, slot)| (key.clone(), slot.clone()))
            .collect()
    }

    /// Refresh every lane for the redeemed identity, not only the chosen handle:
    /// a duplicate lane must not keep serving its pre-reset credit count.
    ///
    /// `reset_used_at` is what makes "now" stick. While reply readings arrive,
    /// `poll_due_at` holds the poll (up to 15 minutes after the last one),
    /// whatever `next_due_at` says. And those reply readings can't show the reset
    /// themselves: a reading whose period starts before the held reset time is
    /// refused as `early_new_period`. So without this, a redeemed account kept its
    /// pre-reset reading for up to 15 minutes.
    ///
    /// A lane that an HTTP 429 told to wait keeps its wait.
    pub(crate) fn mark_account_due(&mut self, provider: &str, account_id: &str, now: Instant) {
        for (key, slot) in &mut self.slots {
            if key.provider == provider
                && slot
                    .observation
                    .as_ref()
                    .and_then(|o| o.account_id.as_deref())
                    == Some(account_id)
            {
                slot.wish_for_poll_at(now);
                slot.reset_used_at = Some(now);
            }
        }
    }

    /// After the computer slept, poll each slot whose last fetch worked at `due`,
    /// unless it's due sooner anyway. Deadlines count on a clock that stands still
    /// during a sleep, so the slot would otherwise wait out a time that has long
    /// passed.
    ///
    /// A slot that waits after a failure keeps its wait, a 429's included: a
    /// clock that was only set forward must not cut it short. Slow balances and
    /// Copilot vault sign-ins keep their ordinary poll times, too.
    pub(crate) fn mark_healthy_due(
        &mut self,
        now: Instant,
        due: Instant,
        codex_resets_armed: bool,
        running: impl Fn(&SlotKey) -> bool,
    ) {
        for (key, slot) in &mut self.slots {
            let keeps_its_time = crate::refresh::is_billing_poll(&key.provider)
                || (key.provider == crate::copilot::PROVIDER_NAME && key.handle.is_vault());
            if !keeps_its_time
                && slot.last_failure_class.is_none()
                && (running(key) || slot.poll_due_at(&key.provider, now, codex_resets_armed) > due)
            {
                slot.wish_for_poll_at(due);
                // A reply from before the sleep doesn't put the poll off.
                slot.last_call_observation_at = None;
            }
        }
    }

    /// Reserve an ordered attempt for an active incarnation. Only the newest
    /// reservation is allowed to publish.
    pub fn admit(
        &mut self,
        key: &SlotKey,
        incarnation: Incarnation,
    ) -> Option<(ProviderSlot, AttemptSequence)> {
        if self.slots.get(key)?.incarnation != incarnation {
            return None;
        }
        let sequence = AttemptSequence::from_counter(self.next_attempt_sequence);
        self.next_attempt_sequence = self.next_attempt_sequence.wrapping_add(1);
        let current = self.slots.get_mut(key)?;
        current.attempt_sequence = sequence;
        // A wish made after this reservation belongs to a later poll.
        current.poll_wish_at = None;
        // Admission means the previous relaxation proof is no longer current:
        // serve its raw usage while the next upstream observation is in flight.
        current.relax_eligible = false;
        Some((current.clone(), sequence))
    }

    /// Publish only into the exact active lifetime and latest admitted attempt.
    pub fn publish_if_current(
        &mut self,
        key: &SlotKey,
        incarnation: Incarnation,
        attempt_sequence: AttemptSequence,
        mut next: ProviderSlot,
    ) -> bool {
        let Some(current) = self.slots.get_mut(key) else {
            return false;
        };
        if current.incarnation != incarnation || current.attempt_sequence != attempt_sequence {
            return false;
        }
        // A listing can accelerate the slot while a fetch is in flight. The
        // fetch can publish its result but cannot make that version new again.
        next.last_accelerated_listed_version = next
            .last_accelerated_listed_version
            .max(current.last_accelerated_listed_version);
        *current = next;
        true
    }

    pub fn mark_tick(&mut self, now: Instant) {
        self.mark_tick_at(now.into());
    }

    pub(crate) fn mark_tick_at(&mut self, moment: Moment) {
        self.last_tick = Some(moment);
    }

    pub fn last_tick_at(&self) -> Option<Instant> {
        self.last_tick.map(|tick| tick.steady)
    }

    pub(crate) fn last_tick_wall_time(&self) -> Option<DateTime<Utc>> {
        self.last_tick.map(|tick| tick.wall)
    }

    pub fn created_at(&self) -> Instant {
        self.created_at
    }

    /// Monotonic count of stale-serving episodes since process start.
    pub fn stale_episodes(&self) -> u64 {
        self.stale_episodes
    }

    /// Per-provider stale-episode counts since boot, ordered by provider name.
    ///
    /// Ordered because it is published on a health surface that gets diffed
    /// between polls, and a map whose order wanders makes every poll look like a
    /// change.
    pub fn stale_episodes_by_provider(&self) -> BTreeMap<String, u64> {
        self.stale_episodes_by_provider.clone()
    }

    /// Per-provider upstream fetch attempts dispatched since process start.
    pub fn fetch_attempts_by_provider(&self) -> BTreeMap<String, u64> {
        self.fetch_attempts_by_provider.clone()
    }

    /// The most recent stale-serving episode, or None if none has occurred.
    pub fn last_stale_episode(&self) -> Option<StaleEpisode> {
        self.last_stale_episode.clone()
    }

    /// Per-provider counts of observed used-percent decreases, by provider name.
    pub fn quota_drops_by_provider(&self) -> BTreeMap<String, u64> {
        self.quota_drops_by_provider.clone()
    }

    /// Record one upstream fetch attempt when the refresher schedules it to run.
    pub(crate) fn record_fetch_attempt(&mut self, provider: &str) {
        *self
            .fetch_attempts_by_provider
            .entry(provider.to_string())
            .or_insert(0) += 1;
    }

    /// How many observed decreases were seen across a continuous poll interval.
    pub fn quota_drops_observed_continuously(&self) -> u64 {
        self.quota_drops_observed_continuously
    }

    /// Paired readings that ran and found no decrease.
    pub fn quota_comparisons_no_drop(&self) -> u64 {
        self.quota_comparisons_no_drop
    }

    /// Readings that could not be compared, by reason.
    pub fn quota_not_comparable(&self) -> BTreeMap<String, u64> {
        self.quota_not_comparable.clone()
    }

    /// Record a comparison that ran and found the account had not gone down.
    pub(crate) fn record_comparable_no_drop(&mut self) {
        self.quota_comparisons_no_drop = self.quota_comparisons_no_drop.saturating_add(1);
    }

    /// Record a reading that could not be compared, under its own reason.
    pub(crate) fn record_not_comparable(&mut self, reason: crate::quota_drop::NotComparable) {
        *self
            .quota_not_comparable
            .entry(reason.as_key().to_string())
            .or_insert(0) += 1;
    }

    /// A page of the drop ring, plus what the consumer needs to trust it.
    pub fn drop_page(&self, since: Option<u64>) -> DropPage {
        let drops: Vec<DropRecord> = match since {
            Some(cursor) => self
                .drop_log
                .iter()
                .filter(|record| record.seq > cursor)
                .cloned()
                .collect(),
            None => self.drop_log.iter().cloned().collect(),
        };
        DropPage {
            epoch: self.drop_log_epoch.clone(),
            // The oldest sequence STILL HELD, so a consumer whose cursor is older
            // than this knows it lost entries rather than reading an empty page
            // as a quiet interval. An observation gap that looks identical to
            // silence is the defect this exists to prevent.
            oldest_retained: self.drop_log.front().map(|record| record.seq),
            next: self.drop_log_next_seq,
            drops,
        }
    }

    /// Record one observed decrease in an account's used percent, for an
    /// account with no seats. Tests use it; production records through
    /// `record_seat_quota_drop`.
    #[cfg(test)]
    pub(crate) fn record_quota_drop(
        &mut self,
        provider: &str,
        account: Option<&str>,
        observed_continuously: bool,
    ) {
        self.record_seat_quota_drop(provider, account, None, None, observed_continuously);
    }

    /// Record one observed decrease for one seat of an account: `person` is the
    /// person within `account` for a ChatGPT workspace published one row per
    /// person, and `None` everywhere else. Two seats are two allowances, so
    /// their drops are never folded into one.
    ///
    /// Both figures move from the same call, so the continuous count can never
    /// exceed the total by construction rather than by discipline.
    pub(crate) fn record_seat_quota_drop(
        &mut self,
        provider: &str,
        account: Option<&str>,
        person: Option<&str>,
        credential: Option<&str>,
        observed_continuously: bool,
    ) {
        let now = Utc::now();
        // ONE RESET IS ONE EVENT, EVEN WHEN SEVERAL SLOTS WATCH IT HAPPEN.
        //
        // Detection is per slot and that is correct -- each slot genuinely saw its
        // own reading fall. But an account can be served by several slots (a vault
        // handle beside a plugin-account handle, both resolving one identity), and
        // they observe the same window reset within seconds of each other. Counting
        // each observation makes every reset on such an account arrive twice.
        //
        // Reported on insula#5 with the sampling behind it: three drop pairs 8-30s
        // apart, inside one 61s poll cycle, one of them caught mid-flip with the
        // SAME `fetchedAt` on both sides of a source change -- two slots, one
        // reading, one reset. Their structural argument is the stronger half and it
        // checks out here: antigravity's `handles()` enumerates the vault handle AND
        // one per stored plugin account, so a labelled account present in both is
        // two slots BY CONSTRUCTION.
        //
        // I had recorded that stamping the account "collapses one reset reached
        // through several credentials to one event". Attribution makes that
        // collapse POSSIBLE for a consumer; it does not perform it, and the
        // published counter never did. This is that claim made true.
        //
        // ONLY WHERE THE ACCOUNT IS KNOWN. An unidentified slot cannot be shown to
        // be the same account as another unidentified slot, and collapsing two
        // genuinely different accounts would hide a real reset -- the expensive
        // direction. Cookie lanes resolve no identity, so they are never folded.
        //
        // The window is one base interval: siblings observe within one poll cycle,
        // while two real resets for one account inside 60s would require two window
        // boundaries in a minute.
        if let Some(account) = account {
            let already_seen = self.drop_log.iter().rev().any(|record| {
                record.provider == provider
                    && record.account.as_deref() == Some(account)
                    && record.person_id.as_deref() == person
                    && Self::within_sibling_window(&record.at, now)
            });
            if already_seen {
                return;
            }
        }
        self.push_drop_record(provider, account, person, credential, observed_continuously);
        *self
            .quota_drops_by_provider
            .entry(provider.to_string())
            .or_insert(0) += 1;
        if observed_continuously {
            self.quota_drops_observed_continuously =
                self.quota_drops_observed_continuously.saturating_add(1);
        }
    }

    /// Is a recorded drop recent enough to be a sibling slot watching the same reset?
    ///
    /// Parsed from the record's own stamp rather than tracked separately, so the
    /// window is measured against the thing a consumer reads. An unparseable stamp
    /// answers NO: the fold is an optimisation over honesty, and a record that cannot
    /// be dated must not silently swallow a real reset.
    fn within_sibling_window(recorded_at: &str, now: chrono::DateTime<Utc>) -> bool {
        let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(recorded_at) else {
            return false;
        };
        let age = now.signed_duration_since(parsed.with_timezone(&Utc));
        age >= chrono::Duration::zero() && age < chrono::Duration::seconds(SIBLING_FOLD_SECS)
    }

    /// Append one record to the ring, evicting the oldest when full.
    fn push_drop_record(
        &mut self,
        provider: &str,
        account: Option<&str>,
        person: Option<&str>,
        credential: Option<&str>,
        observed_continuously: bool,
    ) {
        let record = DropRecord {
            seq: self.drop_log_next_seq,
            // BOTH a sequence and a timestamp, so a consumer that lost its cursor
            // can re-derive its position from the last line of its OWN log. Every
            // process on a busy host dies eventually; the log file is what
            // survives, so requiring separate durable cursor state asks the
            // consumer to keep exactly the thing that does not survive.
            at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, false),
            provider: provider.to_string(),
            account: account.map(str::to_string),
            credential_ref: credential.filter(|_| account.is_none()).map(str::to_owned),
            person_id: person.map(str::to_string),
            observed_continuously,
        };
        self.drop_log_next_seq = self.drop_log_next_seq.saturating_add(1);
        if self.drop_log.len() >= DROP_LOG_CAPACITY {
            self.drop_log.pop_front();
        }
        self.drop_log.push_back(record);
    }

    /// Record one slot entering stale-serving. Called under the store lock at
    /// the transition site, so the increment is a cheap counter op consistent
    /// with everything else that lock guards.
    ///
    /// THE COUNTERS ANSWER "WHETHER" AND THE DETAIL ANSWERS "WHY", and until
    /// this carried the detail there was no way to get the second. Measured on
    /// this host 2026-09-19: eighteen episodes, all on one provider, and the
    /// only way to learn the class was to poll `usage.get` for three minutes
    /// hoping to catch a window -- because `stale: { since, class }` is
    /// published only WHILE an entry is stale-serving, and these runs end.
    /// Nothing is logged on that path either.
    ///
    /// So the detail is kept where the counter already is. The LAST episode
    /// only, deliberately: a ring is the heavier answer and buys per-episode
    /// timing nobody has asked for, whereas "which account, failing how" is the
    /// question an operator has when a count climbs on one provider.
    pub(crate) fn record_stale_episode(
        &mut self,
        provider: &str,
        class: Option<&'static str>,
        message: Option<&str>,
        account: Option<&str>,
    ) {
        self.stale_episodes = self.stale_episodes.saturating_add(1);
        // Counted on every episode, so the per-provider figures always sum to
        // the total above. Two numbers describing one event must be produced
        // from the same statement or they drift.
        *self
            .stale_episodes_by_provider
            .entry(provider.to_string())
            .or_insert(0) += 1;
        // Overwritten rather than accumulated, and the field name says "last"
        // so a reader cannot take it for a summary of the run.
        self.last_stale_episode = Some(StaleEpisode {
            provider: provider.to_string(),
            account: account.map(str::to_string),
            class,
            message: message.map(str::to_string),
            at: Utc::now(),
        });
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn drops_of_two_seats_of_one_workspace_are_two_events() {
        let mut store = SlotStore::new(Instant::now());
        store.record_seat_quota_drop("codex", Some("workspace-1"), Some("person-1"), None, true);
        store.record_seat_quota_drop("codex", Some("workspace-1"), Some("person-2"), None, true);
        // Two sign-ins of the same seat still fold.
        store.record_seat_quota_drop("codex", Some("workspace-1"), Some("person-2"), None, true);
        assert_eq!(store.drop_log.len(), 2, "each seat has its own allowance");
        let wire = serde_json::to_value(&store.drop_log).unwrap();
        assert_eq!(wire[0]["personId"], "person-1");
        assert_eq!(wire[1]["personId"], "person-2");
        store.record_quota_drop("codex", Some("workspace-2"), true);
        let merged = serde_json::to_value(store.drop_log.back().unwrap()).unwrap();
        assert!(merged.get("personId").is_none(), "{merged}");
    }

    /// A drop record names the account, so one reset counted twice is
    /// distinguishable from two accounts resetting.
    ///
    /// Detection runs per SLOT, and a provider can reach one account through
    /// several credentials, so one underlying reset emits one record per
    /// credential -- milliseconds apart and, without this field, IDENTICAL on the
    /// wire. Seen live: eight antigravity records arriving in pairs, where a
    /// consumer reading them as reset events would count double.
    ///
    /// The absent case is asserted too, and it is the honest half: a credential
    /// that resolves no identity (browser cookies, a token with no account claim)
    /// genuinely cannot be attributed from here, so the field is omitted rather
    /// than filled with a stand-in. A consumer that sees no account knows
    /// attribution is unavailable; one handed a fabricated discriminator would not.
    /// The fold window has two sides, and only one of them was defended.
    ///
    /// I told a reporter I could not test the over-fold risk here, because this
    /// host has no account that resets twice inside a minute. That was wrong: the
    /// risk is a CONSTANT, not a host condition, and a constant is constructible.
    /// `SIBLING_FOLD_SECS` appeared in exactly two places -- its definition and its
    /// one use -- so widening it to an hour would have passed every test while
    /// silently swallowing real resets.
    ///
    /// Both sides in one fixture, because each survives the other's mutation:
    /// shrinking the window folds nothing and doubles every reset, widening it eats
    /// genuine events. The second is the expensive direction and it is the one
    /// nothing was watching.
    #[test]
    fn the_fold_window_folds_siblings_and_spares_a_later_reset() {
        let mut store = SlotStore::new(Instant::now());

        // Two slots, one account, same instant: one event.
        store.record_quota_drop("antigravity", Some("acct-1"), false);
        store.record_quota_drop("antigravity", Some("acct-1"), false);
        assert_eq!(store.drop_log.len(), 1, "siblings fold");

        // Age that record past the window by rewriting ITS OWN STAMP -- the field
        // the fold parses, so this drives the real comparison rather than a
        // parallel clock the production path never reads.
        // LITERAL SECONDS, NOT `SIBLING_FOLD_SECS + 1`. Deriving the fixture from
        // the constant under test makes the test invariant to it: widening the
        // window moves the fixture with it and nothing reddens. Measured -- my
        // first version of this test passed with the window set to an hour.
        //
        // 90s comes from the requirement rather than from today's value: two
        // credentials of one account are fetched within a poll cycle of each
        // other, so anything separated by more than about a minute and a half is a
        // second event whatever the constant currently says.
        let aged = Utc::now() - chrono::Duration::seconds(90);
        store.drop_log[0].at = aged.to_rfc3339_opts(chrono::SecondsFormat::Nanos, false);

        // A LATER reset on the same account is a second event, not a sibling.
        store.record_quota_drop("antigravity", Some("acct-1"), false);
        assert_eq!(
            store.drop_log.len(),
            2,
            "a decrease past the window is a new reset and must survive"
        );
        assert_eq!(
            store.quota_drops_by_provider().get("antigravity").copied(),
            Some(2),
            "and it must count"
        );

        // The boundary itself: just inside still folds. Placed AFTER the survivor,
        // so the fixture also proves the window moves with the newest record rather
        // than with the first one ever written.
        let just_inside = Utc::now() - chrono::Duration::seconds(5);
        store.drop_log[1].at = just_inside.to_rfc3339_opts(chrono::SecondsFormat::Nanos, false);
        store.record_quota_drop("antigravity", Some("acct-1"), false);
        assert_eq!(
            store.drop_log.len(),
            2,
            "inside the window is still one reset"
        );

        // And one second past a 60-second window is a new reset. Paired with the
        // 90-second case above, this pins the edge rather than leaving room for
        // the window to widen by half a minute unnoticed.
        let just_outside = Utc::now() - chrono::Duration::seconds(61);
        store.drop_log[1].at = just_outside.to_rfc3339_opts(chrono::SecondsFormat::Nanos, false);
        store.record_quota_drop("antigravity", Some("acct-1"), false);
        assert_eq!(
            store.drop_log.len(),
            3,
            "61 seconds after the last reset is a second reset"
        );
    }

    #[test]
    fn a_drop_record_names_the_account_when_one_resolves() {
        let mut store = SlotStore::new(Instant::now());
        // Two credentials, one account, within one poll cycle: ONE reset seen
        // twice. This test previously asserted the pair SURVIVED and left the
        // collapse to the consumer -- which is what `quotaDropsByProvider`
        // could not do, so every reset on such an account was published twice
        // (insula#5, with the sampling behind it: pairs 8-30s apart, one caught
        // mid-flip with identical `fetchedAt` on both sides).
        store.record_quota_drop("antigravity", Some("acct-1"), false);
        store.record_quota_drop("antigravity", Some("acct-1"), false);
        // A different account of the same provider: genuinely two events.
        store.record_quota_drop("antigravity", Some("acct-2"), false);
        // And a lane with no identity at all. NEVER FOLDED -- two unidentified
        // slots cannot be shown to be one account, and collapsing two real
        // accounts would hide a reset, which is the expensive direction.
        store.record_quota_drop("ollama", None, true);
        store.record_quota_drop("ollama", None, true);

        let page = store.drop_page(None);
        let accounts: Vec<Option<&str>> = page
            .drops
            .iter()
            .map(|record| record.account.as_deref())
            .collect();
        assert_eq!(
            accounts,
            vec![Some("acct-1"), Some("acct-2"), None, None],
            "one reset is one record; unidentified lanes stay separate"
        );

        // THE PUBLISHED COUNTER IS THE THING THAT WAS WRONG. Attribution made the
        // collapse possible for a consumer; it never performed it, and the metric
        // had no account to collapse on.
        assert_eq!(
            store.quota_drops_by_provider().get("antigravity").copied(),
            Some(2),
            "two accounts reset once each, not one account counted twice"
        );

        // An absent account must not appear as a key at all, so a consumer
        // decoding into a typed struct does not meet a null it has to interpret.
        // Checked on the parsed object, with the attributed record as the
        // control: a renamed key would otherwise pass a substring check.
        let absent = serde_json::to_value(&page.drops[2]).expect("serialises");
        assert!(
            absent.get("account").is_none(),
            "an unattributable drop omits the field: {absent}"
        );
        let named = serde_json::to_value(&page.drops[0]).expect("serialises");
        assert_eq!(named.get("account"), Some(&serde_json::json!("acct-1")));
    }

    #[test]
    fn vault_key_drops_name_the_credential_without_folding_siblings() {
        let mut store = SlotStore::new(Instant::now());
        for id in ["apikey:deepseek", "apikey:deepseek:server"] {
            store.record_seat_quota_drop("deepseek", None, None, Some(id), true);
        }
        store.record_seat_quota_drop(
            "openrouter",
            Some("fixture-account"),
            None,
            Some("apikey:openrouter"),
            true,
        );
        let page = serde_json::to_value(store.drop_page(None)).unwrap();
        let drops = page["drops"].as_array().unwrap();
        assert_eq!(drops.len(), 3);
        assert_eq!(drops[0]["credentialRef"], "apikey:deepseek");
        assert_eq!(drops[1]["credentialRef"], "apikey:deepseek:server");
        assert!(drops[0].get("account").is_none());
        assert!(drops[1].get("account").is_none());
        assert_eq!(drops[2]["account"], "fixture-account");
        assert!(drops[2].get("credentialRef").is_none());
    }

    /// A cursor older than the ring reports its loss instead of reading empty.
    ///
    /// THE CONDITION A CONSUMER ASKED FOR FIRST, and the one worth defending
    /// hardest: an observation gap that reads identically to a quiet period is
    /// how a monitoring series records silence where an outage was. `usage.get`
    /// already gives them this shape with `completeProviders`; this is the same
    /// property for events.
    #[test]
    fn a_cursor_that_fell_off_the_ring_is_distinguishable_from_a_quiet_interval() {
        let mut store = SlotStore::new(Instant::now());
        for _ in 0..(DROP_LOG_CAPACITY + 10) {
            store.record_quota_drop("codex", None, true);
        }

        // A cursor from before the eviction.
        let page = store.drop_page(Some(2));
        let oldest = page.oldest_retained.expect("a full ring retains something");
        assert!(
            oldest > 2,
            "the ring must say its oldest sequence is newer than the cursor, so a \
             consumer can tell it lost records: oldest {oldest}"
        );

        // And the quiet case is genuinely different: a current cursor yields an
        // empty page whose oldest is NOT newer than the cursor.
        let caught_up = store.drop_page(Some(page.next - 1));
        assert!(
            caught_up.drops.is_empty(),
            "nothing new since the last page"
        );
        assert!(
            caught_up.oldest_retained.is_some_and(|old| old < page.next),
            "a caught-up consumer must not look like one that lost records"
        );
    }

    /// The ring is bounded, so a long-running process cannot grow it forever.
    #[test]
    fn the_ring_is_bounded_by_its_capacity() {
        let mut store = SlotStore::new(Instant::now());
        for _ in 0..(DROP_LOG_CAPACITY * 3) {
            store.record_quota_drop("claude", None, false);
        }
        let page = store.drop_page(None);
        assert_eq!(page.drops.len(), DROP_LOG_CAPACITY);
        assert_eq!(
            page.next,
            (DROP_LOG_CAPACITY * 3) as u64,
            "sequences keep counting past what is retained"
        );
    }

    /// Records carry both a sequence and a timestamp.
    ///
    /// So a consumer that lost its cursor re-derives its position from the last
    /// line of its OWN log. Every process on a busy host dies eventually and the
    /// log file is what survives, so requiring a separate durable cursor asks the
    /// consumer to keep precisely the state that does not.
    #[test]
    fn a_record_carries_both_a_sequence_and_a_timestamp() {
        let mut store = SlotStore::new(Instant::now());
        store.record_quota_drop("antigravity", None, true);
        let page = store.drop_page(None);
        let record = &page.drops[0];

        assert_eq!(record.seq, 0);
        assert!(record.observed_continuously);
        assert_eq!(record.provider, "antigravity");
        chrono::DateTime::parse_from_rfc3339(&record.at)
            .expect("the timestamp must be canonical RFC3339");
    }

    /// Two stores do not share an epoch.
    ///
    /// A consumer holding a cursor across a module restart would otherwise resume
    /// against a fresh ring whose sequences mean something else. A
    /// process-lifetime counter that resets to the value it already had reads as
    /// continuous -- which is exactly what a consumer observed across a real
    /// restart, and why the epoch is stated rather than inferred.
    #[test]
    fn a_new_store_gets_a_new_epoch() {
        let first = SlotStore::new(Instant::now()).drop_page(None).epoch;
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = SlotStore::new(Instant::now()).drop_page(None).epoch;
        assert_ne!(
            first, second,
            "a restarted module must not claim the previous ring's identity"
        );
    }
    use super::*;

    const NONE: &[CredentialHandle] = &[];

    /// A handle that is no longer enumerated loses its slot, and no other does.
    #[test]
    fn a_batch_reaps_only_the_handle_that_is_gone() {
        let now = Instant::now();
        let a_both = [CredentialHandle::new("kept"), CredentialHandle::new("gone")];
        let b_both = [CredentialHandle::new("o1"), CredentialHandle::new("o2")];
        let mut store = SlotStore::new(now);
        store.insert_known("a", &a_both, now);
        store.insert_known("b", &b_both, now);

        store.reconcile_batch(
            &AuthoritativeHandles::new([("a", &a_both[..1]), ("b", &b_both[..])]),
            now,
        );

        let mut left: Vec<String> = store
            .slots
            .keys()
            .map(|key| format!("{}/{}", key.provider, key.handle.stable_id()))
            .collect();
        left.sort();
        assert_eq!(left, ["a/kept", "b/o1", "b/o2"]);
    }

    #[test]
    fn batch_reconciliation_preserves_slots_for_failed_providers() {
        let now = Instant::now();
        let a_old = CredentialHandle::new("A-old");
        let a_new = CredentialHandle::new("A-new");
        let b_handles = [CredentialHandle::new("B1"), CredentialHandle::new("B2")];
        let mut store = SlotStore::new(now);
        store.insert_known("a", std::slice::from_ref(&a_old), now);
        store.insert_known("b", &b_handles, now);

        for handle in &b_handles {
            let key = SlotKey::new("b", handle.clone());
            // Built through the constructor rather than as a struct literal:
            // a literal here would silently keep its own defaults for any field
            // added later, so this fixture could drift from a real entry
            // without anything failing.
            store.slots.get_mut(&key).unwrap().entry = Some(crate::model::ProviderUsage::healthy(
                "b",
                Some(handle.stable_id().to_string()),
                "cached",
                crate::model::Usage::default(),
            ));
        }
        let b_before: Vec<_> = b_handles
            .iter()
            .map(|handle| {
                let slot = store.get(&SlotKey::new("b", handle.clone())).unwrap();
                (slot.incarnation, slot.entry.clone())
            })
            .collect();

        let a_handles = [a_new.clone()];
        let authoritative = AuthoritativeHandles::new([("a", a_handles.as_slice())]);
        store.reconcile_batch(&authoritative, now);

        assert!(store.get(&SlotKey::new("a", a_old)).is_none());
        assert!(store.get(&SlotKey::new("a", a_new)).is_some());
        for (handle, (incarnation, entry)) in b_handles.iter().zip(b_before) {
            let slot = store.get(&SlotKey::new("b", handle.clone())).unwrap();
            assert_eq!(slot.incarnation, incarnation);
            assert_eq!(slot.entry, entry);
        }
    }

    #[test]
    fn remove_and_readd_assigns_a_new_incarnation() {
        let now = Instant::now();
        let handle = CredentialHandle::new("H");
        let key = SlotKey::new("mock", handle.clone());
        let mut store = SlotStore::new(now);

        store.insert_known("mock", std::slice::from_ref(&handle), now);
        let first = store.get(&key).unwrap().incarnation;
        store.reconcile_batch(&AuthoritativeHandles::new([("mock", NONE)]), now);
        store.insert_known("mock", std::slice::from_ref(&handle), now);
        let second = store.get(&key).unwrap().incarnation;

        assert_ne!(first, second);
    }

    #[test]
    fn changing_a_scoped_handles_type_rekeys_and_is_immediately_due() {
        let now = Instant::now();
        // The row's type participates in its key even when the id is unchanged.
        let first_handle = CredentialHandle::scoped("chatgpt:openai", "apikey");
        let second_handle = CredentialHandle::scoped("chatgpt:openai", "oauth");
        assert_ne!(first_handle, second_handle);

        let first_key = SlotKey::new("codex", first_handle.clone());
        let second_key = SlotKey::new("codex", second_handle.clone());
        let mut store = SlotStore::new(now);
        store.insert_known("codex", &[first_handle], now);
        let mut observed = store.get(&first_key).unwrap().clone();
        observed.observation = Some(crate::provider::AccountObservation::new(
            Some("prior-account".to_string()),
            Some(3),
        ));
        let first_incarnation = observed.incarnation;
        assert!(store.publish_if_current(
            &first_key,
            observed.incarnation,
            observed.attempt_sequence,
            observed,
        ));

        let retyped = [second_handle];
        store.reconcile_batch(
            &AuthoritativeHandles::new([("codex", retyped.as_slice())]),
            now,
        );

        assert!(store.get(&first_key).is_none());
        let rekeyed = store.get(&second_key).unwrap();
        assert_ne!(rekeyed.incarnation, first_incarnation);
        assert!(rekeyed.observation.is_none());
        assert_eq!(rekeyed.next_due_at, now);
    }

    #[test]
    fn stale_publication_cannot_resurrect_or_overwrite_a_readded_key() {
        let now = Instant::now();
        let handle = CredentialHandle::new("H");
        let key = SlotKey::new("mock", handle.clone());
        let mut store = SlotStore::new(now);

        store.insert_known("mock", std::slice::from_ref(&handle), now);
        let old_incarnation = store.get(&key).unwrap().incarnation;
        let (old, old_sequence) = store.admit(&key, old_incarnation).unwrap();
        store.reconcile_batch(&AuthoritativeHandles::new([("mock", NONE)]), now);
        assert!(!store.publish_if_current(&key, old_incarnation, old_sequence, old.clone()));
        assert!(store.get(&key).is_none());

        store.insert_known("mock", std::slice::from_ref(&handle), now);
        assert!(!store.publish_if_current(&key, old_incarnation, old_sequence, old));
        assert_ne!(store.get(&key).unwrap().incarnation, old_incarnation);
    }

    #[test]
    fn older_attempt_cannot_publish_after_a_newer_admission() {
        let now = Instant::now();
        let handle = CredentialHandle::new("H");
        let key = SlotKey::new("mock", handle.clone());
        let mut store = SlotStore::new(now);
        store.insert_known("mock", std::slice::from_ref(&handle), now);
        let incarnation = store.get(&key).unwrap().incarnation;

        let (old, old_sequence) = store.admit(&key, incarnation).unwrap();
        let (new, new_sequence) = store.admit(&key, incarnation).unwrap();
        assert!(!store.publish_if_current(&key, incarnation, old_sequence, old));
        assert!(store.publish_if_current(&key, incarnation, new_sequence, new));
    }

    #[test]
    fn fetch_publication_preserves_listing_acceleration_recorded_in_flight() {
        let now = Instant::now();
        let handle = CredentialHandle::scoped("oauth:anthropic", "oauth");
        let key = SlotKey::new("claude", handle.clone());
        let mut store = SlotStore::new(now);
        store.insert_known("claude", &[handle], now);
        let incarnation = store.get(&key).unwrap().incarnation;
        let (in_flight, sequence) = store.admit(&key, incarnation).unwrap();

        let mut accelerated = in_flight.clone();
        accelerated.last_accelerated_listed_version = Some(3);
        assert!(store.publish_if_current(&key, incarnation, sequence, accelerated));
        assert!(store.publish_if_current(&key, incarnation, sequence, in_flight));

        assert_eq!(
            store.get(&key).unwrap().last_accelerated_listed_version,
            Some(3)
        );
    }

    /// The incarnation half of the publish fence has to be load-bearing on its
    /// own, independently of the attempt sequence beside it.
    ///
    /// A handle removed and re-added gets a fresh incarnation, and an attempt
    /// admitted before the removal may still be in flight. Its sequence can be
    /// the newest one the re-added slot has issued -- nothing resets the
    /// sequence counter across a reconcile -- so the sequence check alone lets
    /// that attempt publish into a slot it never belonged to. The published
    /// usage would then describe whatever credential the handle pointed at
    /// before it was replaced, under the identity of the one that replaced it.
    ///
    /// The neighbouring test covers a re-added key whose in-flight attempt was
    /// admitted under the OLD incarnation and never re-admitted, which the
    /// sequence check happens to reject as well. This one constructs the case
    /// where only the incarnation differs, so it fails if that conjunct is
    /// dropped.
    #[test]
    fn an_attempt_from_a_previous_incarnation_cannot_publish_into_a_readded_slot() {
        let now = Instant::now();
        let handle = CredentialHandle::new("H");
        let key = SlotKey::new("mock", handle.clone());
        let mut store = SlotStore::new(now);

        store.insert_known("mock", std::slice::from_ref(&handle), now);
        let old_incarnation = store.get(&key).unwrap().incarnation;
        let (in_flight, _) = store.admit(&key, old_incarnation).unwrap();

        // The handle goes away and comes back: a new incarnation, and the slot
        // is fresh.
        store.reconcile_batch(&AuthoritativeHandles::new([("mock", NONE)]), now);
        store.insert_known("mock", std::slice::from_ref(&handle), now);
        let new_incarnation = store.get(&key).unwrap().incarnation;
        assert_ne!(new_incarnation, old_incarnation);

        // Publish with the sequence the re-added slot currently holds, so the
        // sequence check passes and the incarnation check is the only thing
        // left to reject it. Without that check, this stale attempt publishes.
        let current_sequence = store.get(&key).unwrap().attempt_sequence;
        assert!(
            !store.publish_if_current(&key, old_incarnation, current_sequence, in_flight),
            "an attempt from a previous incarnation published into the re-added slot"
        );
    }
}

#[cfg(test)]
mod redeem_due_tests {
    use super::*;
    use crate::provider::AccountObservation;
    use std::time::Duration;

    /// The type isn't part of what a reply names, so every type matches. Another
    /// provider's record and a local lane of the same name don't.
    #[test]
    fn a_credential_finds_its_slots_of_every_type_and_no_others() {
        let mut store = SlotStore::new(Instant::now());
        let wanted = [
            CredentialHandle::scoped("oauth:anthropic", "apikey"),
            CredentialHandle::scoped("oauth:anthropic", "oauth"),
        ];
        let others = [
            CredentialHandle::scoped("oauth:anthropic:second", "oauth"),
            CredentialHandle::new("oauth:anthropic"),
        ];
        let handles = [wanted.clone(), others].concat();
        store.insert_known("claude", &handles, Instant::now());
        store.insert_known("codex", &wanted, Instant::now());

        let mut found: Vec<_> = store
            .slots_for_credential("claude", "oauth:anthropic")
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        found.sort_by_key(|key| key.handle.vault_credential_type().map(str::to_string));
        assert_eq!(found, wanted.map(|handle| SlotKey::new("claude", handle)));
        assert!(store
            .slots_for_credential("claude", "oauth:absent")
            .is_empty());
    }

    /// A redeemed account is polled on the next tick even while reply readings
    /// are deferring its poll. Seen live: a phone redeem at 17:19:38Z left the
    /// account at its pre-reset 96% until the deferred poll 15 minutes later.
    #[test]
    fn a_redeem_polls_now_even_while_reply_readings_defer_the_poll() {
        let start = Instant::now();
        let mut store = SlotStore::new(start);
        let key = SlotKey::new("codex", CredentialHandle::ImplicitLocal);
        let mut slot = ProviderSlot::due_now(start, Incarnation::from_counter(1));
        slot.observation = Some(AccountObservation::new(Some("acct-1".into()), None));
        slot.last_poll_completed_at = Some(start);
        slot.next_due_at = start + Duration::from_secs(60);
        slot.last_call_observation_at = Some(start + Duration::from_secs(5));
        store.slots.insert(key.clone(), slot);

        let redeemed = start + Duration::from_secs(10);
        let deferred = store
            .get(&key)
            .unwrap()
            .poll_due_at("codex", redeemed, false);
        assert_eq!(
            deferred,
            start + Duration::from_secs(5) + crate::refresh::BASE_INTERVAL,
            "fixture must start inside the reply-reading deferral"
        );

        store.mark_account_due("codex", "acct-1", redeemed);
        assert_eq!(
            store
                .get(&key)
                .unwrap()
                .poll_due_at("codex", redeemed, false),
            redeemed,
            "a redeemed account kept the 15-minute deferral and served its pre-reset reading"
        );
    }

    /// A second login of the same account that a 429 told to wait is not polled
    /// earlier because the first login used a saved reset. Any other failure
    /// doesn't hold the poll back.
    #[test]
    fn a_redeem_keeps_the_wait_after_a_429_and_no_other() {
        use crate::provider::{FetchAttempt, FetchError, RateLimited};
        use crate::refresh::next_slot_after_attempt;

        let start = Instant::now();
        let redeemed = start + Duration::from_secs(10);
        let key = SlotKey::new("claude", CredentialHandle::ImplicitLocal);
        let due_after = |status: u16, rate_limited| {
            let failed = FetchAttempt::failure(
                Some(AccountObservation::new(Some("acct-1".into()), None)),
                None,
                FetchError::ProviderStatus(status, String::new()),
            )
            .with_rate_limited(rate_limited);
            let mut slot = ProviderSlot::due_now(start, Incarnation::from_counter(1));
            slot.observation = failed.observed.clone();
            let slot = next_slot_after_attempt(&slot, "claude", failed, start, start);
            assert!(slot.next_due_at > redeemed, "{status}: no wait to test");
            let mut store = SlotStore::new(start);
            store.slots.insert(key.clone(), slot);
            store.mark_account_due("claude", "acct-1", redeemed);
            let slot = store.get(&key).unwrap();
            slot.poll_due_at("claude", redeemed, false)
        };
        let told_to_wait = Some(RateLimited {
            retry_after_secs: Some(600),
        });
        assert_eq!(
            due_after(429, told_to_wait),
            start + Duration::from_secs(600)
        );
        assert_eq!(due_after(503, None), redeemed);
    }
}
