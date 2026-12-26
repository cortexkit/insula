//! Handle-scoped refresher state, failure classification, and backoff logic.
//!
//! This module is pure scheduling state: no I/O and no locks. The registry
//! performs credential enumeration and fetches outside its store mutex, then
//! publishes one whole slot through an incarnation fence.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

use crate::credential_source::CredentialStatus;
use crate::model::{AccountInfo, ProviderUsage, SavedResets};
use crate::provider::{
    AccountObservation, CredentialHandle, CredentialResolution, FetchAttempt, FetchError,
    RateLimited,
};

/// Nominal refresh cadence for a healthy fetch unit.
///
/// Nominal because it is a floor, not a period: a unit becomes due this long
/// after its last completion, and is then admitted subject to the concurrency
/// cap. Measured from the wire, every serving provider on this host refreshed
/// every 60-65s, so the cap is not currently the binding constraint -- but with
/// enough fetch units it would be, and the interval each unit actually gets
/// would grow beyond this value.
///
/// See [`FRESH_HORIZON`] for the relationship that must hold between them.
///
/// A CHANGE HERE MOVES A CONSUMER'S ALARM, which is not visible from this file.
/// The credential-status poll runs at this cadence, so a lane recovering from a
/// non-transient failure comes back at `2 x BASE_INTERVAL + execution`: one
/// interval for the failing fetch to fall due, one for the poll that clears the
/// backoff. That floor was measured to the millisecond across seven live
/// rotations on a consumer's host (insula#16) and is now the low edge of their
/// out-of-band alarm.
///
/// So halving this would put every healthy recovery under their floor and read as
/// a scheduling defect on their side, with nothing in either repository
/// connecting the two. Their standing rule is that a reading below the floor
/// means this constant changed rather than that scheduling broke -- which is
/// correct, and only works if someone tells them. Say so in the same commit.
pub const BASE_INTERVAL: Duration = Duration::from_secs(60);

/// How much of a failure's own words slot diagnostics keep.
///
/// Shorter than the wire's 1 KiB cap because this rides a health metric read at
/// a glance. Enough for an HTTP status and the first clause of an upstream's
/// refusal, which is what separates a rate limit from a network fault.
pub const STALE_MESSAGE_CHARS: usize = 160;

/// Anthropic rate-limits the OAuth usage endpoint per account; model calls
/// refresh its two routing windows without spending another endpoint request.
pub const CLAUDE_INTERVAL: Duration = Duration::from_secs(180);
pub const CALL_OBSERVED_INTERVAL: Duration = Duration::from_secs(900);

/// The Claude Console credit balance is a billing page read with the user's own
/// browser session. API spend moves it slowly and grants arrive monthly, so a
/// read every minute bought nothing and put one more automated client on a
/// session the user is also signed in to.
pub const CLAUDE_CONSOLE_INTERVAL: Duration = Duration::from_secs(900);

/// Prepaid Platform balances do not need per-minute polling, even after a poll failure.
pub const OPENAI_PLATFORM_INTERVAL: Duration = Duration::from_secs(900);

/// The vault reserves one attempt per Copilot sign-in every fifteen minutes.
pub(crate) const COPILOT_VAULT_INTERVAL: Duration = Duration::from_secs(900);

pub fn poll_interval(provider: &str) -> Duration {
    match provider {
        "claude" => CLAUDE_INTERVAL,
        "claude-console" => CLAUDE_CONSOLE_INTERVAL,
        "openai-platform" => OPENAI_PLATFORM_INTERVAL,
        _ => BASE_INTERVAL,
    }
}

/// Whether this provider is polled slowly because it states a prepaid balance.
/// Such a balance is no reason for an extra request after a sleep.
pub(crate) fn is_billing_poll(provider: &str) -> bool {
    matches!(provider, "claude-console" | "openai-platform")
}

/// From this difference between the clocks on, a turn takes it that the computer
/// slept since the turn before. Small corrections of the wall clock stay below.
pub(crate) const SLEPT: Duration = Duration::from_secs(60);

/// How long after such a turn the healthy accounts are polled. There is only one
/// extra round, and a computer that just woke often has no network yet.
pub(crate) const AFTER_SLEEP: Duration = Duration::from_secs(10);

/// A served window is `fresh` while its last success is within this horizon.
///
/// **Must exceed [`BASE_INTERVAL`] + [`FETCH_DEADLINE`].** A healthy unit falls
/// due one base interval after its last success, and the fetch then admitted may
/// run until the deadline -- and freshness is measured from the last *success*,
/// so the served window keeps ageing throughout. A horizon below that sum lets
/// every provider age out of `fresh` between its own successful fetches, while
/// serving current data with nothing failing.
///
/// Two consequences follow, in opposite directions: the health metrics would
/// report the whole registry as `stale`, and the banked-reset relaxation, which
/// is gated on freshness, would stop applying for most of each cycle and publish
/// the raw percent instead.
///
/// Today that is 120 against 60 + 35, leaving 25 seconds. Changing any of the
/// three means checking the relationship, not just the constant being changed;
/// `a_healthy_slot_stays_fresh_across_its_whole_refresh_cycle` asserts it.
pub const FRESH_HORIZON: Duration = Duration::from_secs(120);
/// The refresher is considered stalled if its heartbeat is older than this.
///
/// **Must exceed [`FETCH_DEADLINE`] + [`MAX_TICK_SLEEP`].** The heartbeat is
/// stamped at the *start* of a turn, so a turn's own duration counts against
/// this horizon: the loop stamps, runs its fetches (each bounded by the
/// deadline), then sleeps at most the idle bound before stamping again. The
/// widest gap a healthy loop can produce is therefore that sum.
///
/// A horizon below it reports a refresher that is working normally as stalled,
/// and this is not a cosmetic metric: it drives the module's health status to
/// `degraded`, which the supervising daemon acts on. The failure also runs the
/// wrong way -- the slower the fetches, the more certainly a working module is
/// declared unhealthy.
///
/// Today that is 300 against 35 + 5. The margin is deliberately wide because
/// this is a liveness signal rather than a freshness one: it should fire when
/// the loop has genuinely stopped, not when a turn ran slowly.
/// `a_healthy_refresher_is_not_reported_stalled_between_its_own_turns` asserts
/// the relationship.
pub const STALL_HORIZON: Duration = Duration::from_secs(300);
/// Fixed re-probe delay for a non-transient failure.
pub const NON_TRANSIENT_BACKOFF: Duration = Duration::from_secs(300);
/// Ceiling on the exponential transient backoff.
/// Consumers drop readings older than 15 minutes, so leave time for several
/// retries within that window after a network outage ends.
pub const MAX_TRANSIENT_BACKOFF: Duration = Duration::from_secs(300);

/// First delay after a fetch that couldn't read the vault, doubling per failure
/// in a row up to [`BASE_INTERVAL`]: 5, 10, 20, 40, then 60 seconds. After
/// those the ordinary backoff takes over.
///
/// Short because nothing was asked of the provider, and because the vault is on
/// this computer: after a sleep or a restart it answers again within seconds.
pub const UNREAD_VAULT_FIRST_RETRY: Duration = Duration::from_secs(5);
/// How many retries after an unread vault come sooner than the ordinary ones.
const UNREAD_VAULT_RETRIES: u32 = 5;

/// First delay after a Claude usage-endpoint 429 that carried no usable
/// `retry-after`, doubling per consecutive failure up to
/// [`CLAUDE_RATE_LIMIT_MAX_BACKOFF`].
///
/// Larger than the generic 60 s start because a rate limit is not a blip: after
/// a module restart, two accounts were refused with 429 on every attempt for more
/// than seventeen minutes while the generic ladder kept asking (insula#36). Each
/// early retry is one more request against the per-account limit being
/// enforced, so retrying quickly can only prolong the lockout. The last good
/// reading keeps serving, marked stale, while the lane waits.
pub const CLAUDE_RATE_LIMIT_INITIAL_BACKOFF: Duration = Duration::from_secs(300);
/// Ceiling on the Claude 429 ladder above: 5, 10, 20, then 30 minutes.
pub const CLAUDE_RATE_LIMIT_MAX_BACKOFF: Duration = Duration::from_secs(1800);
/// Longest wait taken on a Claude `retry-after`, however long it asks for.
///
/// Bounds how long a single upstream number can park a lane. Anthropic's real
/// window is not yet known; the headers recorded with each 429 are the evidence
/// that would justify moving this.
pub const CLAUDE_RETRY_AFTER_CAP: Duration = Duration::from_secs(3600);
/// A `retry-after` beyond this, or below zero, is treated as absent.
///
/// Such a value is a server or clock fault rather than a statement about this
/// account, and honouring even its capped form would park the lane for an hour
/// on a number nobody meant. The default 429 ladder applies instead.
pub const RETRY_AFTER_SANITY_LIMIT: Duration = Duration::from_secs(86_400);
/// Maximum fetch units admitted in one bounded scheduler turn.
///
/// A turn drains every unit it admitted before the next one starts, so a turn
/// costs its *slowest* unit and a full sweep of `n` units takes `ceil(n / cap)`
/// turns. That makes this constant the one that decides how long a whole fleet
/// takes to refresh, and the interval on [`BASE_INTERVAL`] is a floor: if a
/// sweep takes longer than the interval, the achieved period is the sweep time.
///
/// Measured on a 35-provider registry from a cold start, where every unit is due
/// at once: a full sweep completes in 9.5-10.6s, about 2s per turn. Successful
/// fetches would have to average roughly 24s per turn before a sweep exceeded
/// [`FRESH_HORIZON`], or the fleet would have to reach several hundred units at
/// today's latency. Both are far away, so raising this is not currently
/// warranted -- but the fleet has grown from 19 providers to 35, and this is the
/// constant to revisit when it grows again.
///
/// **Deliberately not asserted as an invariant.** The only constant bound on a
/// turn is [`FETCH_DEADLINE`], and `ceil(35 / 8) * 35s` already exceeds the
/// freshness horizon -- yet that costs nothing, because a unit that runs to its
/// deadline has failed, and a failing slot is *legitimately* stale rather than
/// wrongly reported so. An assertion over the constants would therefore fire on
/// a condition that is not a defect, which is worse than no assertion: it would
/// be tuned into silence and take the real check with it. Re-measure instead.
pub const CONCURRENCY_CAP: usize = 8;
/// Hard deadline around a whole handle fetch.
///
/// Also the ceiling on how long a served window keeps ageing after it was due
/// to be replaced, so it is one of the three constants in the freshness
/// relationship described on [`FRESH_HORIZON`].
pub const FETCH_DEADLINE: Duration = Duration::from_secs(35);

/// How long every previously-working lane may go without a success before this
/// module stops calling itself healthy.
///
/// WHY THIS EXISTS. `STALL_HORIZON` watches the refresher LOOP, which is a
/// liveness signal about the loop and not about the work: a process whose every
/// fetch fails keeps ticking, keeps stale-serving (transient failures have no
/// upper age bound by design), and reads `ok` forever. Measured on 2026-08-19 --
/// the deployed module served 10-hour-old windows to every consumer, health said
/// `ok`, `refresherStalled` said false, and a fresh process on the same host
/// fetched everything in 20 seconds. Nothing escalated because nothing was
/// watching whether ticking PRODUCED anything.
///
/// DERIVED, NOT PICKED. The longest a single healthy-then-failing lane may
/// legitimately go between successes is `MAX_TRANSIENT_BACKOFF + FETCH_DEADLINE`
/// for the generic transient ladder, since each attempt may run to the deadline.
/// This horizon is comfortably above that ordinary retry gap, and it is fenced
/// against those two constants by test rather than by comment.
pub const FETCH_BLACKOUT_HORIZON: Duration = Duration::from_secs(1800);
/// Maximum idle sleep, which also bounds discovery of newly added handles.
///
/// With [`FETCH_DEADLINE`] it bounds the gap between heartbeats, so it is one of
/// the three constants in the liveness relationship described on
/// [`STALL_HORIZON`].
pub const MAX_TICK_SLEEP: Duration = Duration::from_secs(5);

/// A monotonically assigned lifetime for an active `(provider, handle)` key.
/// A removed and later re-added key receives a different value, preventing an
/// old in-flight fetch from publishing into the new lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Incarnation(u128);

impl Incarnation {
    pub(crate) fn from_counter(value: u128) -> Self {
        Self(value)
    }
}

/// Orders overlapping attempts within one active incarnation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttemptSequence(u128);

impl AttemptSequence {
    pub(crate) fn from_counter(value: u128) -> Self {
        Self(value)
    }
}

/// How a fetch failure is treated for backoff and stale-serving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchClass {
    /// A network or upstream blip. A previous healthy window may remain stale.
    Transient,
    /// Missing/rejected credentials or an unusable response. Stale data is unsafe.
    NonTransient,
}

/// The serving state of a slot, distinct from whether its data is fresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotStatus {
    Pending,
    Fresh,
    StaleTransient,
    Degraded,
}

/// What became of a reply that said 100 for a window that Claude's last poll had
/// below it. Replies state whole percents, and 100 can stand for 99.1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum FullReply {
    #[default]
    Unseen,
    /// Replies don't put the next poll off, so that it comes at the ordinary pace.
    WaitsForPoll,
    /// One poll was made for it. There's no second one in the same period: Claude
    /// answers polls that come too often with a pause.
    Checked,
}

impl FullReply {
    /// After a poll that worked. A figure that went down starts a new period.
    fn after_poll(self, before: [Option<f64>; 2], polled: [Option<f64>; 2]) -> Self {
        let went_down = before
            .into_iter()
            .zip(polled)
            .any(|pair| matches!(pair, (Some(before), Some(polled)) if polled < before));
        match self {
            _ if went_down => Self::Unseen,
            Self::WaitsForPoll => Self::Checked,
            state => state,
        }
    }
}

/// State for one active `(provider, handle)` fetch unit.
#[derive(Debug, Clone)]
pub struct ProviderSlot {
    /// Lifetime fence assigned when the key entered the active set.
    pub incarnation: Incarnation,
    /// Latest attempt admitted for this incarnation. Older completions are dropped.
    pub attempt_sequence: AttemptSequence,
    /// Value eligible for serving. `None` is an honest unavailable state.
    pub entry: Option<ProviderUsage>,
    /// Most recent independently observed credential identity.
    pub observation: Option<AccountObservation>,
    /// Highest listed version that already pulled a fetch forward. A failed
    /// fetch may not observe that version, but must still keep its retry deadline.
    pub last_accelerated_listed_version: Option<u64>,
    /// The credential changed but no successful usage belongs to the new label.
    /// Readers suppress the slot until a success closes the transition.
    pub label_in_flux: bool,
    /// Whether fresh reads may zero the raw percentages stored in `entry`.
    pub relax_eligible: bool,
    pub last_success_at: Option<Instant>,
    /// The same success, read from the WALL clock.
    ///
    /// Carried beside the `Instant` rather than derived from it, because on macOS
    /// `Instant` is `CLOCK_UPTIME_RAW` -- explicitly documented in std as a clock
    /// that "does not increment while the system is asleep". `fetchedAt` used to
    /// be computed as a startup wall anchor plus monotonic elapsed, so across a
    /// suspend every stamp fell behind real time by the suspended duration and
    /// stayed there, because the anchor is fixed for the life of the process. A
    /// laptop lid-close made a healthy module publish permanently ancient
    /// timestamps.
    ///
    /// The `Instant` stays for DURATIONS -- scheduling, backoff, freshness
    /// horizons -- where a monotonic clock is the right tool and a wall clock that
    /// can jump is not. This field exists only to be published.
    pub last_success_wall: Option<DateTime<Utc>>,
    /// Until when the held reading may be shown, if its source sets a limit. It
    /// stays with the reading through failures; readers withhold it afterwards.
    pub value_expires_at: Option<DateTime<Utc>>,
    /// When the CURRENT run of consecutive failures began, cleared on success.
    ///
    /// Distinct from `last_attempt_at`, which moves on every retry: during an
    /// hour-long outage that is always seconds ago, while this stays at the
    /// hour-old first failure. The gap between this and `last_success_at` is how
    /// long the refresher has been unable to look, which is what a consumer's
    /// staleness policy wants -- an entry can be minutes old with the refresher
    /// perfectly healthy, or seconds old with it failing since just after the
    /// read.
    pub failing_since: Option<Instant>,
    /// The same first failure, read from the WALL clock, and published as
    /// `stale.since`. Same reason as `last_success_wall`.
    pub failing_since_wall: Option<DateTime<Utc>>,
    pub last_attempt_at: Option<Instant>,
    /// Keep poll completion separate from call readings, so frequent calls
    /// cannot defer the next poll indefinitely.
    pub last_poll_completed_at: Option<Instant>,
    /// Primary and secondary percentages from the poll, not the latest reply.
    /// A reply that establishes a different period clears the old baseline.
    pub(crate) poll_window_used_percent: [Option<f64>; 2],
    pub last_call_observation_at: Option<Instant>,
    /// When the last accepted reply that named the primary and the secondary
    /// window was observed, since the poll that they come from. A reply can name
    /// one of them only, so `last_success_wall` doesn't say it.
    pub(crate) window_replied_at: [Option<DateTime<Utc>>; 2],
    /// When a saved reset of the account was used, until a poll that started
    /// later is taken in. Until then replies don't put the poll off: one names
    /// its own windows only, not the restored one or the resets that are left.
    pub(crate) reset_used_at: Option<Instant>,
    /// Whether a reply's full window still has to be checked by a poll.
    pub(crate) full_reply: FullReply,
    pub status: SlotStatus,
    /// Why the most recent attempt failed, as a stable class name.
    ///
    /// Kept beside the entry rather than read back out of its message, because
    /// the message is prose with no stability promise -- the same reason
    /// consumers are told not to branch on it. Without this, a caller wanting to
    /// separate "nobody configured this provider" from "it is configured and
    /// broken" has only the text to go on.
    ///
    /// The slot keeps the current failure class even when it serves a prior
    /// healthy entry that has no error of its own.
    pub error_class: Option<&'static str>,
    /// What the failing attempt SAID, bounded, beside the class that categorises
    /// it.
    ///
    /// The class is deliberately coarse -- `upstream_failed` covers a 429, a 5xx
    /// and a transport error alike -- and for a lane that is STALE-SERVING there
    /// is nowhere else to recover the difference: the published entry is the last
    /// healthy one and carries no error at all. Live case: four claude accounts
    /// on one endpoint, three of them flapping in rotation, and rate limiting
    /// versus a network fault want opposite responses.
    ///
    /// Already redacted, because `FetchError`'s Display is what produced it:
    /// transport URLs stripped, credential paths omitted, length capped.
    pub last_failure_message: Option<String>,
    /// Last reported failure in the current run. Attribution can suppress an
    /// intervening reading without resolving the failure or ending the run.
    pub(crate) reported_failure: Option<ReportedFailure>,
    pub next_due_at: Instant,
    /// Until when a rate-limited login must wait. Claude's 429 sets this until
    /// its retry; Copilot vault reads reserve time even when they succeed.
    /// A saved reset does not move a login's poll ahead of this deadline.
    pub(crate) rate_limited_until: Option<Instant>,
    pub retry_count: u32,
    /// How many of the latest fetches in a row couldn't read the vault. Counted
    /// apart from `retry_count`, which starts again each time that the account
    /// can't be confirmed.
    pub(crate) unread_vault_count: u32,
    /// Class of the most recent completed fetch, when it failed.
    ///
    /// Status is polled only while this is [`FetchClass::NonTransient`]. A
    /// degraded slot can also be a transient failure with nothing to stale-serve,
    /// and those retry on their own ladder -- they must not pick up this poll.
    pub last_failure_class: Option<FetchClass>,
    /// When this slot last asked the vault for `credential.status`.
    ///
    /// Cadence bookkeeping for the poll, not serving state. A failed poll still
    /// stamps it so a vault that cannot answer is not asked every tick.
    pub last_status_poll_at: Option<Instant>,
    /// The allowance that the last reading was for, or the one that a failed
    /// attempt asked for since. See [`FetchAttempt::allowance`].
    pub(crate) allowance: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ReportedFailure {
    pub(crate) since: Instant,
    pub(crate) class: &'static str,
    pub(crate) message: String,
}

impl ProviderSlot {
    /// A brand-new active fetch unit, due immediately.
    pub fn due_now(now: Instant, incarnation: Incarnation) -> Self {
        Self {
            failing_since: None,
            failing_since_wall: None,
            incarnation,
            attempt_sequence: AttemptSequence::from_counter(0),
            entry: None,
            error_class: None,
            last_failure_message: None,
            reported_failure: None,
            observation: None,
            last_accelerated_listed_version: None,
            label_in_flux: false,
            relax_eligible: false,
            last_success_at: None,
            last_success_wall: None,
            value_expires_at: None,
            last_attempt_at: None,
            last_poll_completed_at: None,
            poll_window_used_percent: [None; 2],
            last_call_observation_at: None,
            window_replied_at: [None; 2],
            reset_used_at: None,
            full_reply: FullReply::Unseen,
            status: SlotStatus::Pending,
            next_due_at: now,
            rate_limited_until: None,
            retry_count: 0,
            unread_vault_count: 0,
            last_failure_class: None,
            last_status_poll_at: None,
            allowance: None,
        }
    }

    /// Whether a poll or forwarded call succeeded recently. Not whether every
    /// field in the held inventory is recent.
    ///
    /// Those were the same question until a lane began serving a value from a
    /// source it does not poll, and the difference is now load-bearing: an
    /// antigravity row served from the editor plugin's cache fetches every 60
    /// seconds while carrying a reading that may be an hour old. This answers
    /// TRUE for it, correctly -- the poll is healthy -- and a caller asking
    /// "is the value recent" would get a wrong answer with no symptom.
    ///
    /// Both callers today want the polling question and are right to use this:
    /// ranking which slot to serve, and counting fresh-versus-stale providers on
    /// the health surface. The banked-reset relaxation gate also uses it, which
    /// is safe while codex polls its own credits, and would need re-examining if
    /// that ever changed -- zeroing a percent against an hour-old reading is
    /// exactly the shape this doc exists to prevent.
    ///
    /// VALUE AGE IS `last_success_wall`, the field published as `fetchedAt`. Two
    /// defects came from asking this one instead: a dedup that published four
    /// readings in rotation, and a drop record stamped as continuously observed
    /// across an hour-wide gap. Both looked correct in review.
    pub fn is_fresh(&self, now: Instant) -> bool {
        let horizon = self
            .entry
            .as_ref()
            .map(|e| {
                let interval = if e.provider == "copilot" && e.source.as_deref() == Some("vault") {
                    COPILOT_VAULT_INTERVAL
                } else {
                    poll_interval(&e.provider)
                };
                interval + FETCH_DEADLINE
            })
            .unwrap_or(BASE_INTERVAL)
            .max(FRESH_HORIZON);
        self.last_success_at
            .map(|t| now.saturating_duration_since(t) <= horizon)
            .unwrap_or(false)
    }

    /// Recompute the call-based delay whenever deciding whether to schedule a
    /// poll, so call silence restores the normal polling cadence. Failed polls
    /// and vault-repair deadlines keep priority.
    ///
    /// Reply readings replace a poll only while they keep arriving: the poll is
    /// held until one normal poll interval after the newest reply reading, and
    /// never past the 15-minute backstop after the last poll. Holding it to the
    /// backstop regardless let an idle session's reading age up to 15 minutes,
    /// and consumers that treat a reading over a few minutes old as absent then
    /// fell back to polling the provider themselves.
    ///
    /// A replaced record is read when it's due, however many replies arrive:
    /// they can still come from the credential that it replaced. So is an
    /// account whose saved reset was used, see `reset_used_at`, and one that only
    /// a reply calls full, see [`FullReply`].
    pub fn poll_due_at(&self, provider: &str, now: Instant, codex_resets_armed: bool) -> Instant {
        if provider == "copilot" {
            if let Some(until) = self.rate_limited_until {
                return self.next_due_at.max(until);
            }
        }
        // Billing reads stay slow even after failures or a vault replacement
        // makes next_due_at immediate. Neither event replenishes API credits.
        if provider == "openai-platform" {
            if let Some(last_poll) = self.last_poll_completed_at {
                return self.next_due_at.max(last_poll + poll_interval(provider));
            }
        }
        if !(provider == "codex" && codex_resets_armed)
            && self.last_failure_class.is_none()
            && !self.awaits_replaced_record()
            && self.reset_used_at.is_none()
            && self.full_reply != FullReply::WaitsForPoll
            && self
                .last_call_observation_at
                .is_some_and(|at| now.saturating_duration_since(at) < CALL_OBSERVED_INTERVAL)
        {
            if let (Some(last_poll), Some(last_call)) =
                (self.last_poll_completed_at, self.last_call_observation_at)
            {
                let held =
                    (last_call + poll_interval(provider)).min(last_poll + CALL_OBSERVED_INTERVAL);
                return self.next_due_at.max(held);
            }
        }
        self.next_due_at
    }

    /// Whether the vault listed a newer record than the last one read. True until
    /// a fetch reads that record, also when it isn't admitted at once.
    fn awaits_replaced_record(&self) -> bool {
        let read = self.observation.as_ref().and_then(|o| o.record_version);
        self.last_accelerated_listed_version
            .is_some_and(|listed| read.is_none_or(|read| listed > read))
    }

    /// Resolved account label, if the credential source exposes one.
    pub fn account_id(&self) -> Option<&str> {
        self.observation
            .as_ref()
            .and_then(|observation| observation.account_id.as_deref())
    }
}

/// Whether a reading's time is so far ahead of this computer's clock that one of
/// the two must be wrong.
pub(crate) fn is_ahead_of_the_clock(value_time: DateTime<Utc>) -> bool {
    value_time > Utc::now() + chrono::Duration::seconds(60)
}

/// Both polled and forwarded readings use this intra-slot value-time fence.
/// Polls may repeat a source timestamp; forwarded calls must be strictly newer.
///
/// After the clock was set back, a held time lies in the future. It orders
/// nothing, and heeding it would refuse every reading until the clock is there.
pub(crate) fn value_time_supersedes(
    incoming: Option<DateTime<Utc>>,
    held: Option<DateTime<Utc>>,
    strict: bool,
) -> bool {
    match (incoming, held) {
        (Some(incoming), Some(held)) => {
            incoming > held || (!strict && incoming == held) || is_ahead_of_the_clock(held)
        }
        _ => true,
    }
}

/// Classify a fetch failure for stale-serving and scheduling.
pub fn classify(err: &FetchError) -> FetchClass {
    match err {
        FetchError::Upstream(_) | FetchError::UpstreamAction(_) => FetchClass::Transient,
        // The local program may be running again at any moment, so a cached
        // window keeps being served rather than being replaced by a degraded
        // entry every time someone closes an application.
        FetchError::LocalSourceUnavailable(_) => FetchClass::Transient,
        FetchError::ProviderStatus(401 | 403, _)
        | FetchError::NoSession(_)
        | FetchError::CredentialUnusable(_)
        | FetchError::NoQuotaReported(_)
        | FetchError::Unauthorized(_)
        | FetchError::Decode(_)
        // A defect here reproduces on the next fetch with the same input, so
        // retrying quickly buys nothing.
        | FetchError::Internal(_) => FetchClass::NonTransient,
        FetchError::ProviderStatus(..) => FetchClass::Transient,
    }
}

/// Delay after a failure, measured from attempt completion.
pub fn backoff(class: FetchClass, retry_count: u32) -> Duration {
    match class {
        FetchClass::NonTransient => NON_TRANSIENT_BACKOFF,
        FetchClass::Transient => {
            let exp = retry_count.saturating_sub(1).min(6);
            let secs = 60u64.saturating_mul(1u64 << exp);
            Duration::from_secs(secs).min(MAX_TRANSIENT_BACKOFF)
        }
    }
}

/// Delay after a failed attempt, measured from attempt completion.
///
/// Every failure takes [`backoff`], except a Claude usage-endpoint 429: the
/// endpoint enforces a per-account limit, and asking again sooner than it allows
/// only extends the refusal. That one case waits for the upstream's
/// `retry-after` when it is believable, and otherwise for a ladder that starts
/// at five minutes. Other providers' 429s keep the generic ladder, because
/// nothing has been measured about their limits.
pub fn failure_delay(
    provider_name: &str,
    class: FetchClass,
    retry_count: u32,
    rate_limited: Option<RateLimited>,
) -> Duration {
    match rate_limited {
        Some(rate_limited) if provider_name == "claude" => {
            claude_rate_limit_delay(rate_limited, retry_count)
        }
        _ => backoff(class, retry_count),
    }
}

/// How long a Claude account waits after its usage endpoint answered 429.
///
/// A believable `retry-after` (0 s to a day) is honoured but never shortens the
/// ordinary poll interval -- a lane is not polled more often because it was
/// refused -- and never exceeds [`CLAUDE_RETRY_AFTER_CAP`]. Without one, the
/// wait is 5, 10, 20, then 30 minutes for consecutive failures.
pub fn claude_rate_limit_delay(rate_limited: RateLimited, retry_count: u32) -> Duration {
    let stated = rate_limited
        .retry_after_secs
        .and_then(|secs| u64::try_from(secs).ok())
        .map(Duration::from_secs)
        .filter(|delay| *delay <= RETRY_AFTER_SANITY_LIMIT);
    match stated {
        Some(delay) => delay.max(CLAUDE_INTERVAL).min(CLAUDE_RETRY_AFTER_CAP),
        None => claude_rate_limit_ladder(retry_count),
    }
}

/// The Claude 429 wait when the upstream stated none: 5, 10, 20, then 30
/// minutes, by consecutive failure.
fn claude_rate_limit_ladder(retry_count: u32) -> Duration {
    let exp = retry_count.saturating_sub(1).min(6);
    CLAUDE_RATE_LIMIT_INITIAL_BACKOFF
        .saturating_mul(1u32 << exp)
        .min(CLAUDE_RATE_LIMIT_MAX_BACKOFF)
}

fn healthy_entry(
    provider_name: &str,
    observation: Option<&AccountObservation>,
    source: Option<String>,
    usage: crate::model::Usage,
    account_info: Option<AccountInfo>,
    saved_resets: Option<SavedResets>,
    pools: Option<Vec<crate::model::Pool>>,
) -> ProviderUsage {
    ProviderUsage {
        provider: provider_name.to_string(),
        api_provider: None,
        credential_ref: None,
        account: observation.and_then(|value| value.account_id.clone()),
        person_id: observation.and_then(|value| value.person_id.clone()),
        source,
        account_info: account_info.filter(|info| !info.is_empty()),
        fetched_at: None,
        saved_resets,
        usage: Some(usage),
        // Absent says this producer has nothing to report about pools, which is
        // not the same as an account having no credit. A provider that fetches
        // pools and finds none sends an empty list instead.
        spend: pools,
        error: None,
        // A healthy entry has no failure to classify. Absent rather than an
        // "ok" sentinel: the field answers why an entry is degraded, and a
        // healthy entry is not.
        error_class: None,
        // Set at READ time, not here. This entry is built from a successful
        // fetch, and whether it is later served through a failure is a property
        // of the slot at the moment it is read -- storing it now would freeze
        // one tick's answer into a value re-served for as long as the failure
        // lasts.
        stale: None,
    }
}

/// Whether two observations describe different accounts.
///
/// EXTRACTED SO THERE IS ONE PRODUCER. The slot computation needs this to decide
/// whether stale-serving may cross an identity, and the quota-drop detector needs
/// it to refuse a comparison between two different accounts. A second hand-written
/// copy is a second chance to answer differently, and the two answers would
/// disagree exactly when it matters -- during a credential swap.
pub fn observations_differ(
    before: Option<&AccountObservation>,
    after: Option<&AccountObservation>,
) -> bool {
    match (before, after) {
        (Some(old), Some(new)) => {
            if old.account_id.is_some() || new.account_id.is_some() {
                old.account_id != new.account_id || old.person_id != new.person_id
            } else {
                // Neither observation carries an account id, so a change of
                // account cannot be seen directly. Some credential records are
                // unlabeled by contract, yet the same durable handle can be
                // repointed at a different account, and the record version is the
                // only evidence of that: it identifies the served record and
                // always advances when the record is replaced.
                //
                // Treating a version change as a possible identity change can
                // discard a still-valid entry when a record is re-versioned
                // without changing account. That costs one refresh cycle. The
                // alternative is serving one account's usage under another
                // account's credential for as long as fetches keep failing, which
                // a consumer cannot detect and would act on.
                //
                // Local sources leave the version absent and re-resolve every
                // fetch, so absent-vs-absent compares equal and they are
                // unaffected.
                old.record_version != new.record_version
            }
        }
        _ => false,
    }
}

/// Whether two readings of one account are known to describe two allowances. A
/// side that names none says nothing about a change.
pub(crate) fn allowances_differ(before: Option<&str>, after: Option<&str>) -> bool {
    matches!((before, after), (Some(before), Some(after)) if before != after)
}

/// Name the vault record that a fetch read, when its provider didn't.
///
/// Without the version a replaced key looks unchanged, so a failing fetch would
/// keep serving the previous key's reading under the new key.
///
/// An attempt that couldn't verify its credential stays as it is. So does one
/// that says nothing about the account of a record whose account is already
/// known: the record is the same, and its silence is not a second account.
pub(crate) fn note_record_version(attempt: &mut FetchAttempt, prev: &ProviderSlot, version: u64) {
    if attempt.credential_resolution == CredentialResolution::Unverified {
        return;
    }
    if let Some(observed) = attempt.observed.as_mut() {
        observed.record_version = observed.record_version.or(Some(version));
        return;
    }
    let account_known = prev
        .observation
        .as_ref()
        .is_some_and(|held| held.account_id.is_some() && held.record_version == Some(version));
    if !account_known {
        attempt.observed = Some(AccountObservation::new(None, Some(version)));
    }
}

/// Whether the account still waits for the reading after a used saved reset,
/// now that a fetch is done. `read` says whether that fetch brought a reading.
///
/// A poll that was on its way during the use may show what was before it, so
/// another one follows at once. That one starts later, so there is only one. A
/// failed fetch keeps its backoff.
pub(crate) fn await_reading_after_reset(
    prev: &ProviderSlot,
    next: &mut ProviderSlot,
    read: bool,
    attempt_start: Instant,
    completed: Instant,
) {
    let Some(used) = prev.reset_used_at.filter(|_| read) else {
        return;
    };
    if attempt_start < used {
        next.next_due_at = completed;
    } else if next.status == SlotStatus::Fresh && !next.label_in_flux {
        next.reset_used_at = None;
    }
}

/// The fetch failed because the vault itself couldn't be read, so the slot is
/// tried again soon. What the slot shows meanwhile stays as decided.
pub(crate) fn retry_unread_vault(prev: &ProviderSlot, next: &mut ProviderSlot, completed: Instant) {
    let count = prev.unread_vault_count.saturating_add(1);
    next.unread_vault_count = count;
    // The provider wasn't asked, so the slow pace of a balance still counts from
    // the last time that it was.
    next.last_poll_completed_at = prev.last_poll_completed_at;
    if count <= UNREAD_VAULT_RETRIES {
        let delay = UNREAD_VAULT_FIRST_RETRY.saturating_mul(1 << (count - 1));
        next.next_due_at = completed + delay.min(BASE_INTERVAL);
    }
}

/// A failed fetch that reads its sign-in on this computer, not from the vault,
/// found none. A person can sign in at any moment, so look again after a minute.
/// The look costs a variable, a small file or a few pages of a local database,
/// and no request.
///
/// JetBrains keeps the long wait: to find out, it reads up to 4 MiB from the log
/// of each JetBrains program on the computer.
pub(crate) fn look_again_for_local_sign_in(
    provider: &str,
    handle: &CredentialHandle,
    next: &mut ProviderSlot,
    completed: Instant,
) {
    if handle.is_local()
        && next.error_class == Some("credential_absent")
        && provider != crate::jetbrains::PROVIDER_NAME
    {
        next.next_due_at = completed + BASE_INTERVAL;
    }
}

/// Compute the whole next slot from one completed attempt.
///
/// A newly observed account invalidates all data belonging to the previous
/// account. If that same attempt fails, the slot remains unavailable and its
/// retry sequence restarts; transient stale-serving must never cross identities.
pub fn next_slot_after_attempt(
    prev: &ProviderSlot,
    provider_name: &str,
    attempt: FetchAttempt,
    attempt_start: Instant,
    completed: Instant,
) -> ProviderSlot {
    // A reading without an account claims nobody's identity, so it stays while the
    // vault can't be read for a moment. If its record was replaced meanwhile, the
    // version says so at the next read.
    let keeps_unlabelled = prev.account_id().is_none()
        && attempt
            .usage
            .as_ref()
            .is_err_and(|error| classify(error) == FetchClass::Transient);
    let identity_unverified =
        attempt.credential_resolution == CredentialResolution::Unverified && !keeps_unlabelled;
    next_slot_after_attempt_inner(
        prev,
        provider_name,
        attempt,
        attempt_start,
        completed,
        identity_unverified,
    )
}

/// Fail closed when a fetch ends without a credential observation and the
/// scheduler cannot verify that the credential is unchanged. A timeout on a
/// vault handle can use the ordinary transient path instead when the vault's
/// last good listing shows the same sign-in.
pub fn next_slot_after_unverified_failure(
    prev: &ProviderSlot,
    provider_name: &str,
    error: FetchError,
    attempt_start: Instant,
    completed: Instant,
) -> ProviderSlot {
    next_slot_after_attempt_inner(
        prev,
        provider_name,
        FetchAttempt::failure(None, None, error),
        attempt_start,
        completed,
        true,
    )
}

/// Whether a completed attempt makes a slot ENTER stale-serving rather than
/// continue it.
///
/// An episode is a slot entering `StaleTransient` from any other status. A slot
/// that stays stale across many refresh turns is one episode, not one per turn:
/// the counter this feeds measures failure incidence, not refresh cadence, and a
/// single dead provider must not dominate it. The previous status is what
/// distinguishes an entry from a continuation -- a slot already stale is not
/// entering again.
///
/// This is an observation of the decision made in
/// [`next_slot_after_attempt_inner`], not a second decision: the caller holds
/// the store lock and increments a counter when this returns true, so the
/// transition is counted exactly where it is decided.
pub(crate) fn enters_stale_transient(prev: &ProviderSlot, next: &ProviderSlot) -> bool {
    next.status == SlotStatus::StaleTransient && prev.status != SlotStatus::StaleTransient
}

fn next_slot_after_attempt_inner(
    prev: &ProviderSlot,
    provider_name: &str,
    attempt: FetchAttempt,
    attempt_start: Instant,
    completed: Instant,
    identity_unverified: bool,
) -> ProviderSlot {
    // A successful reading that doesn't say whose it is can't be published beside
    // an identity seen before: the credential behind the handle may have been
    // replaced, and then this is another account's usage under the old name.
    // `completeProviders` lets consumers replace a provider's accounts by these
    // names, so a wrong one is worse than a missing row.
    //
    // A provider without account names isn't caught here: it never stated an
    // observation, or it states one without a name, or the scheduler notes the
    // version of the vault record that it read. One that reads its record past
    // `get_vault_credential` gets no such note and can vanish here.
    let cannot_confirm_this_reading = prev.label_in_flux || prev.observation.is_some();
    if cannot_confirm_this_reading && attempt.observed.is_none() && attempt.usage.is_ok() {
        return ProviderSlot {
            // This attempt neither succeeded nor failed for our purposes -- the
            // usage came back but could not be attributed -- so whatever run of
            // failures was in progress is neither started nor ended by it.
            failing_since: prev.failing_since,
            failing_since_wall: prev.failing_since_wall,
            incarnation: prev.incarnation,
            attempt_sequence: prev.attempt_sequence,
            entry: None,
            // Suppressed rather than failed: there is no failure to classify.
            error_class: None,
            last_failure_message: None,
            reported_failure: None,
            observation: prev.observation.clone(),
            last_accelerated_listed_version: prev.last_accelerated_listed_version,
            label_in_flux: true,
            relax_eligible: false,
            last_success_at: None,
            last_success_wall: None,
            value_expires_at: None,
            last_attempt_at: Some(attempt_start),
            last_poll_completed_at: Some(completed),
            poll_window_used_percent: [None; 2],
            last_call_observation_at: prev.last_call_observation_at,
            window_replied_at: [None; 2],
            reset_used_at: prev.reset_used_at,
            full_reply: FullReply::Unseen,
            status: prev.status,
            next_due_at: completed + poll_interval(provider_name),
            rate_limited_until: None,
            retry_count: prev.retry_count,
            unread_vault_count: 0,
            last_failure_class: prev.last_failure_class,
            last_status_poll_at: None,
            allowance: None,
        };
    }

    let observed_account_changed =
        observations_differ(prev.observation.as_ref(), attempt.observed.as_ref());
    let identity_may_have_changed = identity_unverified && prev.observation.is_some();
    let account_changed = observed_account_changed || identity_may_have_changed;
    let allowance_changed =
        allowances_differ(prev.allowance.as_deref(), attempt.allowance.as_deref());
    let observation = attempt
        .observed
        .clone()
        .or_else(|| prev.observation.clone());
    let value_observed_at = attempt.value_observed_at;

    // A READING OLDER THAN THE ONE ALREADY SERVED IS NOT AN UPDATE.
    //
    // One slot can read several lanes across consecutive fetches -- antigravity's
    // plugin handle tries the local editor probe, then the plugin's on-disk cache,
    // then the cloud, and ALL THREE stamp the same `source` label. The cache
    // publishes its own file timestamp (up to an hour old) while the cloud
    // publishes now, so alternating between them walks `fetchedAt` backwards and
    // forwards with the values following it.
    //
    // Witnessed on a reporter's host (insula#17) in a cold window: `fetchedAt`
    // 06:53:09 -> 06:46:59, back 370s, `source` constant, `gemini-5h` 5.47 ->
    // 3.31. After a restart the cache file still holds a pre-restart timestamp,
    // which is why a cold start is where this shows.
    //
    // The fix is the dedup's rule one level down: VALUE AGE DECIDES. A fetch that
    // succeeds but describes an EARLIER moment than the reading already held is
    // discarded rather than published, so a slot's value time is monotonic and a
    // consumer cannot see quota move backwards without a reset behind it.
    //
    // Scoped to the same account: an identity change legitimately resets the wall
    // time to None, and a new account's first reading has nothing to be older
    // than.
    let supersedes = account_changed
        || allowance_changed
        || value_time_supersedes(value_observed_at, prev.last_success_wall, false);
    if attempt.usage.is_ok() && !supersedes {
        // DISCLOSED, because the consumer-facing situation is the one `stale`
        // already describes: the reading served was not obtained by the latest
        // fetch. That the fetch SUCCEEDED and was rejected as older is an internal
        // detail -- from outside it is indistinguishable from serving through a
        // failure, and `fetchedAt` stops advancing either way.
        //
        // Without this the row freezes SILENTLY. Reported on insula#17 by the
        // filer, who read the path rather than observing it: `fetchedAt` is
        // `last_success_wall` and `staleness_disclosure` fires only on
        // `StaleTransient`, so a slot discarding older readings publishes a frozen
        // timestamp with nothing saying why.
        //
        // Not disclosed when a model reply reported newer usage while this poll
        // ran: then the windows that it named are the newest there are. It can
        // state no more than the two usage windows and may name only one, so
        // everything else comes from the poll. The next one can be 15 minutes
        // away while replies arrive.
        let overtaken = prev.status == SlotStatus::Fresh
            && prev
                .last_call_observation_at
                .is_some_and(|at| at >= attempt_start);
        if overtaken {
            let mut entry = prev.entry.clone();
            let mut poll_window_used_percent = prev.poll_window_used_percent;
            let mut window_replied_at = prev.window_replied_at;
            if let (Some(entry), Ok(polled)) = (entry.as_mut(), attempt.usage) {
                if let Some(usage) = entry.usage.as_mut() {
                    let held = std::mem::replace(usage, polled);
                    (poll_window_used_percent, window_replied_at) =
                        crate::call_observations::lay_newer_replies_over(
                            usage,
                            value_observed_at,
                            &held,
                            prev.window_replied_at,
                            provider_name,
                        );
                }
                entry.account_info = attempt.account_info;
                entry.saved_resets = attempt.saved_resets;
                entry.spend = attempt.pools;
            }
            return ProviderSlot {
                entry,
                // Either one can take it back: the reply because the account is
                // full, the poll because its saved reset is gone.
                relax_eligible: prev.relax_eligible && attempt.relax_eligible,
                observation,
                last_success_at: Some(completed),
                last_attempt_at: Some(attempt_start),
                last_poll_completed_at: Some(completed),
                full_reply: prev
                    .full_reply
                    .after_poll(prev.poll_window_used_percent, poll_window_used_percent),
                poll_window_used_percent,
                window_replied_at,
                next_due_at: completed + poll_interval(provider_name),
                unread_vault_count: 0,
                // The poll worked, so an earlier poll's failure is over. A reply
                // leaves these as they are, so they can still be set here.
                error_class: None,
                last_failure_message: None,
                last_failure_class: None,
                rate_limited_until: None,
                retry_count: 0,
                ..prev.clone()
            };
        }
        // BOUNDED, WHICH IS WHY THIS IS AN HOUR OF SILENCE RATHER THAN FOREVER:
        // the antigravity cache lane withholds past `CACHED_QUOTA_MAX_AGE`, and a
        // paid row then fails with `local_source_unavailable`, which discloses on
        // its own. An hour of a row that has stopped moving with no disclosure is
        // still the shape a consumer meets as "quota stopped and nothing said why".
        //
        // `class` is absent here and that is correct: there is no error. The wire
        // type already makes it optional, so "preserved since X, no failure" is
        // representable without a new variant.
        return ProviderSlot {
            // Same account, but the record it was read with can be a newer one.
            observation,
            last_success_at: Some(completed),
            last_attempt_at: Some(attempt_start),
            last_poll_completed_at: Some(completed),
            last_call_observation_at: prev.last_call_observation_at,
            full_reply: prev
                .full_reply
                .after_poll(prev.poll_window_used_percent, prev.poll_window_used_percent),
            next_due_at: completed + poll_interval(provider_name),
            rate_limited_until: None,
            retry_count: 0,
            unread_vault_count: 0,
            status: SlotStatus::StaleTransient,
            // Set only if a preserved-serving run is not already open, so the
            // disclosure dates the run rather than its most recent tick.
            failing_since: prev.failing_since.or(Some(attempt_start)),
            failing_since_wall: prev.failing_since_wall.or_else(|| Some(Utc::now())),
            // No failure occurred, so nothing here may look like one: an error
            // class would name a fault that did not happen, and a failure class
            // would put the slot into a backoff it has not earned.
            error_class: None,
            last_failure_class: None,
            // BUT THE REASON IS STILL OWED. This is the one stale-serving path
            // with no error behind it, and leaving the message empty rendered the
            // health metric as `<no class> [<no message>]` -- seen live on
            // antigravity within hours of shipping it. An operator reading that
            // learns only that something happened, which is what the metric exists
            // to improve on.
            //
            // The reason is exact and knowable here, unlike a failure message that
            // has to be quoted from an upstream: the fetch SUCCEEDED and its
            // reading described an earlier moment than the one already held, so it
            // was discarded. That is a lane serving a value it does not poll --
            // antigravity reading the editor plugin's cache -- rather than any
            // kind of fault, and saying so distinguishes it from the failures that
            // share this status.
            last_failure_message: Some(
                "a successful fetch returned a reading older than the one held, so it was \
                 discarded: the lane also serves readings it does not poll"
                    .to_string(),
            ),
            ..prev.clone()
        };
    }

    let polled = attempt.usage.as_ref().map_or([None; 2], |usage| {
        [usage.primary.as_ref(), usage.secondary.as_ref()]
            .map(|window| window.map(|window| window.used_percent))
    });
    match attempt.usage {
        Ok(usage) => ProviderSlot {
            // A success ends the run, so the next failure starts a new one.
            failing_since: None,
            failing_since_wall: None,
            incarnation: prev.incarnation,
            attempt_sequence: prev.attempt_sequence,
            error_class: None,
            last_failure_message: None,
            reported_failure: None,
            poll_window_used_percent: polled,
            entry: Some(healthy_entry(
                provider_name,
                observation.as_ref(),
                attempt.source,
                usage,
                attempt.account_info,
                attempt.saved_resets,
                attempt.pools,
            )),
            observation,
            last_accelerated_listed_version: prev.last_accelerated_listed_version,
            label_in_flux: false,
            relax_eligible: attempt.relax_eligible,
            // Scheduling records this fetch's completion even when the value
            // came from an upstream-owned cache observed at an earlier wall time.
            last_success_at: Some(completed),
            // Read now rather than derived, so a suspend cannot shift it. Only
            // the published wall timestamp may inherit the source's value-time.
            last_success_wall: Some(value_observed_at.unwrap_or_else(Utc::now)),
            value_expires_at: attempt.value_expires_at,
            last_attempt_at: Some(attempt_start),
            last_poll_completed_at: Some(completed),
            last_call_observation_at: if account_changed {
                None
            } else {
                prev.last_call_observation_at
            },
            window_replied_at: [None; 2],
            reset_used_at: prev.reset_used_at,
            full_reply: if account_changed {
                FullReply::Unseen
            } else {
                prev.full_reply
                    .after_poll(prev.poll_window_used_percent, polled)
            },
            status: SlotStatus::Fresh,
            next_due_at: completed + poll_interval(provider_name),
            rate_limited_until: None,
            retry_count: 0,
            unread_vault_count: 0,
            last_failure_class: None,
            last_status_poll_at: None,
            allowance: attempt.allowance,
        },
        Err(error) => {
            // Another allowance of the same account ends the held reading as a new
            // account does, but the name stays: it is still the same account. So
            // does an attempt that withdraws it. Without figures there is nothing
            // to withdraw, and the run of failures goes on.
            let withdrawn = attempt.withdraws_held
                && prev
                    .entry
                    .as_ref()
                    .is_some_and(|entry| entry.usage.is_some());
            let retry_base = if account_changed || allowance_changed || withdrawn {
                ProviderSlot::due_now(completed, prev.incarnation)
            } else {
                prev.clone()
            };
            let class = classify(&error);
            let retry_count = retry_base.retry_count.saturating_add(1);
            let source_deadline = attempt
                .retry_after
                .and_then(|delay| completed.checked_add(delay));
            let next_due_at = source_deadline.unwrap_or_else(|| {
                completed + failure_delay(provider_name, class, retry_count, attempt.rate_limited)
            });
            let prev_is_healthy = retry_base
                .entry
                .as_ref()
                .is_some_and(|entry| entry.error.is_none() && entry.usage.is_some());
            let (entry, status) = match class {
                FetchClass::Transient if prev_is_healthy => {
                    (retry_base.entry.clone(), SlotStatus::StaleTransient)
                }
                _ => (
                    // The class travels with the entry, not just on the slot.
                    // The message beside it is prose with no stability promise,
                    // so without this a consumer separating "nobody configured
                    // this provider" from "it is configured and broken" has only
                    // the text to match on -- and that coupling breaks silently
                    // whenever the wording is improved.
                    Some(ProviderUsage::degraded_with_class(
                        provider_name,
                        &error,
                        error.error_class(),
                    )),
                    SlotStatus::Degraded,
                ),
            };
            let label_in_flux = account_changed || prev.label_in_flux;
            ProviderSlot {
                // The FIRST failure of this run, not the latest. Preserved
                // across retries so an hour-long outage reports an hour rather
                // than the seconds since the last attempt.
                //
                // An account change resets it with the rest of the slot's
                // history: the new credential has its own failure run, and
                // inheriting the old one would date it to a failure that
                // happened to a different account.
                failing_since: if account_changed {
                    Some(attempt_start)
                } else {
                    retry_base.failing_since.or(Some(attempt_start))
                },
                // The wall twin moves with it, in the same expression, so the two
                // cannot describe different failures.
                failing_since_wall: if account_changed {
                    Some(Utc::now())
                } else {
                    retry_base.failing_since_wall.or_else(|| Some(Utc::now()))
                },
                incarnation: prev.incarnation,
                attempt_sequence: prev.attempt_sequence,
                // Suppressed only when the entry CARRIES USAGE. The fence exists
                // to stop one account's readings being served under another
                // account's credential while identity is unverified -- and a
                // degraded entry has nothing to mis-attribute: `ProviderUsage::
                // degraded` sets `account`, `account_info` and `usage` all to
                // None, so it is provider + error + class and no identity at all.
                //
                // Blanket suppression cost a measured 285 seconds of a dead
                // credential presenting as NOT YET FETCHED, plus the same shape
                // again for the whole recovery window (insula#8, two independent
                // recorders). This module's own contract rules those apart: a
                // degraded entry is a VERDICT, an absent one is UNFINISHED, and
                // turning the first into the second gives a latched credential the
                // calmest possible presentation.
                entry: if label_in_flux && entry.as_ref().is_some_and(|e| e.usage.is_some()) {
                    None
                } else {
                    entry
                },
                // The class of THIS attempt, even when a prior healthy window is
                // still being served: a caller asking why a provider is failing
                // wants the current cause, not the one that produced the entry.
                error_class: Some(error.error_class()),
                // Bounded harder than the wire's 1 KiB: this rides a health
                // metric an operator reads at a glance, not a diagnosis surface.
                //
                // COLLAPSED TO ONE LINE FIRST, because upstreams pretty-print.
                // The first organic episode to carry a message was Anthropic's
                // 429, whose body arrives as indented JSON with embedded
                // newlines, so the metric became multi-line and every
                // line-oriented reader -- a log tail, a grep, a dashboard cell --
                // saw `HTTP 429: {` and stopped. The useful half, `rate_limit_error`,
                // was on line three.
                //
                // Collapsing before bounding also buys back the budget: the
                // indentation was roughly a fifth of the 160 characters, spent on
                // whitespace that carries nothing at a glance.
                //
                // Only here, not in `FetchError::Display`: the wire's `error`
                // string is a diagnosis surface where a consumer renders the
                // body, and reshaping an upstream's own words there would be
                // editing evidence rather than formatting a gauge.
                last_failure_message: Some(crate::text::truncate_for_wire(
                    &crate::text::collapse_whitespace(&error.to_string()),
                    STALE_MESSAGE_CHARS,
                )),
                reported_failure: None,
                observation,
                label_in_flux,
                relax_eligible: false,
                last_success_at: if account_changed {
                    None
                } else {
                    retry_base.last_success_at
                },
                last_success_wall: if account_changed {
                    None
                } else {
                    retry_base.last_success_wall
                },
                value_expires_at: retry_base.value_expires_at,
                last_attempt_at: Some(attempt_start),
                last_poll_completed_at: Some(completed),
                poll_window_used_percent: if status == SlotStatus::StaleTransient {
                    retry_base.poll_window_used_percent
                } else {
                    [None; 2]
                },
                window_replied_at: if status == SlotStatus::StaleTransient {
                    retry_base.window_replied_at
                } else {
                    [None; 2]
                },
                last_call_observation_at: if account_changed {
                    None
                } else {
                    prev.last_call_observation_at
                },
                reset_used_at: prev.reset_used_at,
                full_reply: if account_changed {
                    FullReply::Unseen
                } else {
                    prev.full_reply
                },
                status,
                next_due_at,
                rate_limited_until: source_deadline
                    .or_else(|| attempt.rate_limited.map(|_| next_due_at)),
                retry_count,
                unread_vault_count: 0,
                last_failure_class: Some(class),
                last_status_poll_at: None,
                allowance: if account_changed {
                    attempt.allowance
                } else {
                    attempt.allowance.or_else(|| prev.allowance.clone())
                },
                last_accelerated_listed_version: prev.last_accelerated_listed_version,
            }
        }
    }
}

/// A vault row seen by the turn's credential listing that should make its slot
/// due now.
#[derive(Debug, PartialEq, Eq)]
pub struct ReplacedRecordAcceleration {
    /// The row was reactivated.
    pub reactivated: bool,
    /// A listed version that independently triggered acceleration.
    pub replacement_version: Option<u64>,
    /// How much backoff was cut short. `None` when the slot was not in backoff
    /// (its last fetch succeeded) or was already due.
    pub discarded_backoff: Option<Duration>,
}

/// Whether a vault row seen by the turn's listing makes its slot due now.
///
/// A repaired credential is re-sealed at a higher `record_version`; fetching it
/// at once instead of waiting out a backoff is what lets a repair show within
/// one turn. Reactivation clears `needs_reauth` without a new version, so it
/// accelerates on its own signal.
///
/// THE VERSION COMPARISON NEEDS A VERSION TO COMPARE. A slot whose observation
/// carries no `record_version` -- one for which the vault has never served a
/// record -- has no basis to call the row "replaced". Treating that absence as a
/// mismatch made such a slot due on EVERY turn, so a dead credential in
/// non-transient backoff was fetched every minute instead of every five. Absence
/// of a basis waits out the backoff.
/// When there is an observed version, use the higher of it and the last listed
/// version that accelerated a fetch: the listing must not clear backoff again
/// just because the accelerated fetch failed before observing the credential.
///
/// A HEALTHY SLOT IS NOT IN BACKOFF, even though it is not due yet. Its next
/// fetch sits up to one base interval ahead, and a routine vault refresh
/// (a new `record_version` on a working credential) pulls it forward. Pulling
/// it forward is right; calling the skipped interval "discarded backoff" is
/// not, because the line exists to be the local record that a FAILURE was
/// recovered from. So `in_backoff` -- the slot's last fetch failed -- gates the
/// report, not the timing. Caught on a reporter's host within minutes of the
/// line shipping (insula#20): every refresh of a healthy Claude credential
/// printed "backoff cleared" with 0-60s "discarded", and the magnitude cannot
/// tell the cases apart because a repair late in a real backoff also discards
/// under 60s.
pub fn replaced_record_acceleration(
    replacement_basis: Option<u64>,
    row_version: u64,
    row_state: &str,
    reactivated: bool,
    in_backoff: bool,
    next_due_at: Instant,
    turn_start: Instant,
) -> Option<ReplacedRecordAcceleration> {
    if row_state == "needs_reauth" {
        return None;
    }
    // Only a HIGHER listed version is a replacement. The listing is re-read only
    // when the vault reports a set change, not on every token refresh, while
    // each fetch observes the record's current version. So after any refresh a
    // fetch triggers, the listed row is older than what the slot observed.
    // Treating that difference as "replaced" made the slot due on every turn:
    // measured 2026-10-21, an Antigravity handle fetched about 14 times a minute,
    // and a Claude account in 429 backoff had 891 s of that backoff discarded.
    let replacement_version = replacement_basis
        .filter(|&basis| row_version > basis)
        .map(|_| row_version);
    if !reactivated && replacement_version.is_none() {
        return None;
    }
    Some(ReplacedRecordAcceleration {
        reactivated,
        replacement_version,
        discarded_backoff: (in_backoff && next_due_at > turn_start)
            .then(|| next_due_at - turn_start),
    })
}

/// Whether this slot should ask the vault for `credential.status` on this turn.
///
/// Only a vault-backed slot in non-transient backoff, and only once per
/// [`BASE_INTERVAL`]. Healthy lanes and local-lane slots issue no extra calls.
/// Once the 300s backstop is due, the ordinary fetch runs instead -- the poll
/// accelerates a retry, it does not replace it.
pub fn should_poll_credential_status(
    slot: &ProviderSlot,
    handle: &CredentialHandle,
    now: Instant,
) -> bool {
    if !handle.is_vault() {
        return false;
    }
    if slot.last_failure_class != Some(FetchClass::NonTransient) {
        return false;
    }
    if now >= slot.next_due_at {
        return false;
    }
    let origin = slot
        .last_status_poll_at
        .or(slot.last_attempt_at)
        .unwrap_or(now);
    now.saturating_duration_since(origin) >= BASE_INTERVAL
}

/// Apply a successful status reading to a slot in non-transient backoff.
///
/// Clears the backoff only when the vault record has been REPLACED: a monotonic
/// version advance past the last observation, or `ready` when neither side has a
/// version. An unchanged, backwards, or absent version leaves the 300s floor in
/// place. A slot that has never observed a credential has no basis for "advanced
/// past" and waits the full backoff.
pub fn apply_credential_status(
    slot: &ProviderSlot,
    status: &CredentialStatus,
    now: Instant,
) -> ProviderSlot {
    let mut next = slot.clone();
    next.last_status_poll_at = Some(now);
    if credential_was_replaced(slot, status) {
        next.next_due_at = now;
    }
    next
}

/// A status poll that failed must not condemn, accelerate, or change serving state.
///
/// The poll timestamp is still stamped so a vault that cannot answer is not
/// asked every tick. That is cadence bookkeeping, not a verdict about the
/// credential.
pub fn slot_after_status_error(slot: &ProviderSlot, now: Instant) -> ProviderSlot {
    let mut next = slot.clone();
    next.last_status_poll_at = Some(now);
    next
}

fn credential_was_replaced(slot: &ProviderSlot, status: &CredentialStatus) -> bool {
    let Some(observed) = slot.observation.as_ref() else {
        return false;
    };
    match (observed.record_version, status.record_version) {
        // ONE REPAIR PATH IS NOT COVERED BY THIS, AND IT CANNOT BE. The vault's
        // `reactivate` clears a `needs_reauth` verdict WITHOUT re-sealing the
        // record, and deliberately does not bump the version: the repair for a
        // verdict that was WRONG must not claim the material changed. Every other
        // write -- create, overwrite, refresh commit, set_identity -- bumps
        // unconditionally, byte-identical material included (verified with CKCRED
        // at their store.rs, 2026-09-18).
        //
        // So a credential repaired that way waits the full 300s floor, which is
        // the pre-acceleration baseline rather than a regression.
        //
        // NOT FIXED HERE, and the reason is that the signal does not exist on this
        // surface. `ready` is the only field that moves, and the arm below explains
        // at length why `ready` cannot mean "replaced" -- it says the vault can
        // serve the record, never that the upstream accepts it. A LEVEL check would
        // hammer a dead credential forever; a TRANSITION check would need this slot
        // to persist the last polled `ready`, which is new state for one rare path.
        //
        // The real fix arrives without polling at all: the credential store's
        // forthcoming enumeration carries `state` on every row, so a transition to
        // `active` is observable in the same read that lists the credential, and
        // covers reactivate along with every other repair. Build it there.
        (Some(previous), Some(current)) => current > previous,
        // NO VERSION IS NO BASIS, and `ready` is not a substitute for one.
        //
        // This arm returned `status.ready` on the strength of an instruction I
        // wrote, which contradicted the rule three paragraphs above it in the same
        // brief: a slot with no prior observation gets no acceleration, because
        // inventing a basis means hammering a record that has produced nothing.
        // `ready` with no version to compare IS an invented basis.
        //
        // The failure it caused is the one the backoff exists to prevent. `ready`
        // means the vault can serve the record, NOT that the upstream accepts it --
        // a key that is intact in custody and revoked at the provider is ready and
        // rejected at the same time. So a permanently dead credential would poll
        // ready every BASE_INTERVAL, accelerate every BASE_INTERVAL, and retry at
        // 60s instead of 300s forever: a fivefold increase in 401s against a
        // credential already convicted, arriving as an optimisation.
        //
        // Reachable rather than theoretical: `record_version` is `Option` on the
        // wire, so any record type that omits it lands here. Nothing pinned this
        // arm, which is its own signal -- it was never exercised in either
        // direction.
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn openai_platform_poll_floor_survives_failures_and_reactivation() {
        use super::*;
        let now = Instant::now();
        assert_eq!(poll_interval("openai-platform"), Duration::from_secs(900));
        let mut slot = ProviderSlot::due_now(now, Incarnation::from_counter(1));
        assert_eq!(slot.poll_due_at("openai-platform", now, false), now);
        slot.last_poll_completed_at = Some(now);
        for failure in [
            None,
            Some(FetchClass::Transient),
            Some(FetchClass::NonTransient),
        ] {
            slot.last_failure_class = failure;
            slot.next_due_at = now;
            assert_eq!(
                slot.poll_due_at("openai-platform", now, false),
                now + Duration::from_secs(900)
            );
        }
        slot.next_due_at = now + Duration::from_secs(1200);
        assert_eq!(
            slot.poll_due_at("openai-platform", now, false),
            slot.next_due_at
        );
    }

    /// A fetch describing an EARLIER moment than the reading already held is
    /// discarded, so a slot's value time never walks backwards.
    ///
    /// insula#17, cold window on a reporter's host: `fetchedAt` went 06:53:09 ->
    /// 06:46:59, back 370 seconds, with `source` CONSTANT and `gemini-5h` 5.47 ->
    /// 3.31. Not the dedup -- one slot, alternating between lanes that share a
    /// source label. antigravity's plugin handle reads the local editor probe, the
    /// plugin's on-disk cache and the cloud, all stamped "oauth"; the cache
    /// publishes its own file timestamp while the cloud publishes now.
    ///
    /// Both arms, because each survives the other's mutation. Refusing everything
    /// would freeze a lane at its first reading; refusing nothing restores the
    /// A stale episode's message is one line, whatever the upstream sent.
    ///
    /// The first organic episode to carry a message was Anthropic's 429, whose
    /// body is indented JSON. The metric became multi-line, so a log tail or a
    /// grep read `HTTP 429: {` and stopped -- the `rate_limit_error` that made it
    /// actionable was on line three, and the indentation spent about a fifth of
    /// the 160-character budget carrying nothing.
    ///
    /// Asserts the CONTENT survives as well as the shape: collapsing that dropped
    /// the body would pass a newline check while destroying the reason the field
    /// exists.
    #[test]
    fn a_stale_episode_message_is_a_single_line() {
        let body = "provider returned HTTP 429: {\n  \"error\": {\n    \"type\": \
                    \"rate_limit_error\"\n  }\n}";
        // THROUGH THE SLOT, NOT THE HELPER. Asserting `collapse_whitespace`
        // directly tests the helper and says nothing about whether the capture
        // site calls it -- proved by mutation: removing the call reddened nothing
        // while the helper's own assertions stayed green.
        let now = Instant::now();
        let prev = ProviderSlot::due_now(now, Incarnation::from_counter(1));
        let slot = next_slot_after_attempt(
            &prev,
            "claude",
            FetchAttempt::failure(
                Some(AccountObservation::new(Some("acct".into()), Some(1))),
                Some("vault".to_string()),
                FetchError::ProviderStatus(429, body.to_string()),
            ),
            now,
            now + Duration::from_secs(1),
        );
        let collapsed = slot
            .last_failure_message
            .expect("a failure records what the upstream said");

        assert!(
            !collapsed.contains('\n'),
            "a metric read at a glance must not be multi-line: {collapsed:?}"
        );
        assert!(
            collapsed.contains("rate_limit_error"),
            "and the part that makes it actionable must survive: {collapsed:?}"
        );
        assert!(
            collapsed.contains("429"),
            "the status still leads: {collapsed:?}"
        );
        assert!(
            collapsed.len() <= STALE_MESSAGE_CHARS,
            "and it still respects the glance budget: {collapsed:?}"
        );
    }

    /// regression.
    #[test]
    fn a_reading_older_than_the_one_held_is_not_an_update() {
        let now = Instant::now();
        let held_at = Utc::now();
        let older = held_at - chrono::Duration::seconds(370);
        let newer = held_at + chrono::Duration::seconds(370);

        let mut prev = ProviderSlot::due_now(now, Incarnation::from_counter(1));
        prev.last_success_wall = Some(held_at);
        prev.observation = Some(AccountObservation::new(Some("A".into()), Some(1)));
        prev.entry = Some(ProviderUsage::healthy(
            "antigravity",
            None,
            "oauth",
            Usage::default(),
        ));

        let attempt_with = |wall: chrono::DateTime<Utc>| {
            FetchAttempt::success(
                Some(AccountObservation::new(Some("A".into()), Some(1))),
                "oauth",
                Usage::default(),
            )
            .with_value_observed_at(wall)
        };

        let stale = next_slot_after_attempt(
            &prev,
            "antigravity",
            attempt_with(older),
            now,
            now + Duration::from_secs(1),
        );
        assert_eq!(
            stale.last_success_wall,
            Some(held_at),
            "a reading 370s older than the one held must not replace it: that is \
             the insula#17 backwards step"
        );
        assert!(
            stale.next_due_at > now,
            "scheduling still advances -- the fetch happened, only the reading was \
             not an update"
        );

        let fresh = next_slot_after_attempt(
            &prev,
            "antigravity",
            attempt_with(newer),
            now,
            now + Duration::from_secs(1),
        );
        assert_eq!(
            fresh.last_success_wall,
            Some(newer),
            "a NEWER reading must still publish, or the lane freezes at its first \
             value"
        );

        // THE DISCARD DISCLOSES ITSELF. Reported on insula#17: `fetchedAt` is
        // `last_success_wall` and `staleness_disclosure` fires only on
        // `StaleTransient`, so a slot discarding older readings published a frozen
        // timestamp with nothing saying why -- and the paid antigravity row is a
        // lane whose cloud arm is refused by design, so no newer reading arrives to
        // clear it until the cache ages past its hour bound.
        assert_eq!(
            stale.status,
            SlotStatus::StaleTransient,
            "a preserved reading must disclose: from outside, a discarded fetch is \
         indistinguishable from serving through a failure"
        );
        assert!(
            stale.failing_since_wall.is_some(),
            "the disclosure needs a `since`, or it publishes nothing a consumer reads"
        );
        assert!(
            stale.error_class.is_none() && stale.last_failure_class.is_none(),
            "no failure occurred: an error class names a fault that did not happen, \
         and a failure class earns a backoff this slot has not"
        );
        assert_eq!(
            fresh.status,
            SlotStatus::Fresh,
            "the control: a lane taking newer readings is not stale-serving"
        );
    }

    /// The clock was ahead when the held reading was dated, and was corrected. The
    /// next reading replaces it. A held time just ahead of the clock still counts.
    #[test]
    fn a_reading_dated_before_the_clock_was_set_back_is_replaced() {
        let now = Instant::now();
        let read = |percent: f64, at| {
            let usage = serde_json::json!({"primary": {"usedPercent": percent}});
            let usage = serde_json::from_value(usage).unwrap();
            let observed = Some(AccountObservation::new(Some("A".into()), Some(1)));
            FetchAttempt::success(observed, "vault", usage).with_value_observed_at(at)
        };
        for (ahead_secs, shown, status) in [
            (7_200, 60.0, SlotStatus::Fresh),
            (30, 40.0, SlotStatus::StaleTransient),
        ] {
            let ahead = Utc::now() + chrono::Duration::seconds(ahead_secs);
            let cold = ProviderSlot::due_now(now, Incarnation::from_counter(1));
            let held = next_slot_after_attempt(&cold, "codex", read(40.0, ahead), now, now);
            let next = next_slot_after_attempt(&held, "codex", read(60.0, Utc::now()), now, now);
            let usage = next.entry.unwrap().usage.unwrap();
            assert_eq!(usage.primary.unwrap().used_percent, shown, "{ahead_secs}");
            assert_eq!(next.status, status, "{ahead_secs}");
        }
        // A model reply's reading is taken for the same reason.
        let ahead = Utc::now() + chrono::Duration::hours(2);
        assert!(value_time_supersedes(Some(Utc::now()), Some(ahead), true));
    }

    /// A reply that named one window overtook the poll. That window and the
    /// reply's time stay, and everything else is the poll's.
    #[test]
    fn a_poll_overtaken_by_a_reply_still_brings_what_the_reply_lacks() {
        let start = Instant::now();
        let end = start + Duration::from_secs(1);
        let read = |percent: f64, count: u32, at| {
            let usage = serde_json::json!({
                "primary": {"usedPercent": percent, "windowMinutes": 300},
                "secondary": {"usedPercent": percent, "windowMinutes": 10080},
                "tertiary": {"usedPercent": percent},
                "extraRateWindows": [{"id": "model", "title": "Model",
                    "window": {"usedPercent": percent}}]});
            let usage = serde_json::from_value(usage).unwrap();
            let observed = Some(AccountObservation::new(Some("A".into()), Some(1)));
            let resets = SavedResets {
                available_count: count,
                ..SavedResets::default()
            };
            let info = AccountInfo {
                email: Some(format!("{count}@example.com")),
                ..AccountInfo::default()
            };
            let mut attempt = FetchAttempt::success(observed, "vault", usage)
                .with_value_observed_at(at)
                .with_saved_resets(Some(resets))
                .with_account_info(Some(info))
                .with_relax_eligible(count == 2);
            let pool = serde_json::json!([{"id": count.to_string(), "label": "Credits",
                "funding": "purchased", "basis": "reported"}]);
            attempt.pools = serde_json::from_value(pool).unwrap();
            attempt
        };
        let polled_at = Utc::now() - chrono::Duration::seconds(60);
        let replied_at = polled_at + chrono::Duration::seconds(50);
        let cold = ProviderSlot::due_now(start, incarnation());
        let mut held =
            next_slot_after_attempt(&cold, "codex", read(40.0, 2, polled_at), start, start);
        // The reply came while the next poll ran.
        let usage = held.entry.as_mut().unwrap().usage.as_mut().unwrap();
        usage.primary.as_mut().unwrap().used_percent = 60.0;
        held.last_success_wall = Some(replied_at);
        held.last_call_observation_at = Some(end);
        held.window_replied_at = [Some(replied_at), None];

        let usage_read_at = replied_at - chrono::Duration::seconds(1);
        let poll = read(45.0, 1, usage_read_at);
        let next = next_slot_after_attempt(&held, "codex", poll, start, end);
        assert_eq!(next.status, SlotStatus::Fresh);
        assert_eq!(next.last_success_wall, Some(replied_at));
        assert!(held.relax_eligible);
        assert!(!next.relax_eligible, "the poll found no reset to count on");
        assert_eq!(next.poll_window_used_percent, [Some(45.0); 2]);
        assert_eq!(next.window_replied_at, [Some(replied_at), None]);
        let entry = next.entry.unwrap();
        assert_eq!(entry.saved_resets.unwrap().available_count, 1);
        assert_eq!(entry.spend.unwrap()[0].id, "1");
        assert_eq!(
            entry.account_info.unwrap().email.as_deref(),
            Some("1@example.com")
        );
        let usage = entry.usage.unwrap();
        assert_eq!(usage.primary.unwrap().used_percent, 60.0);
        assert_eq!(usage.secondary.unwrap().used_percent, 45.0);
        assert_eq!(usage.tertiary.unwrap().used_percent, 45.0);
        let extra = usage.extra_rate_windows.unwrap().remove(0);
        assert_eq!(extra.window.unwrap().used_percent, 45.0);
    }

    /// A reply shows an account as serving again but leaves the failure of the
    /// poll before it. The next poll that works ends that failure, also when
    /// another reply overtakes it. Otherwise replies would never again put a poll
    /// off, and a later failure would wait as if this one had gone on.
    #[test]
    fn a_poll_overtaken_by_a_reply_ends_an_earlier_failure() {
        let start = Instant::now();
        let end = start + Duration::from_secs(1);
        let read = |at| {
            let observed = Some(AccountObservation::new(Some("A".into()), Some(1)));
            FetchAttempt::success(observed, "vault", Usage::default()).with_value_observed_at(at)
        };
        let polled_at = Utc::now() - chrono::Duration::seconds(60);
        let cold = ProviderSlot::due_now(start, incarnation());
        let healthy = next_slot_after_attempt(&cold, "codex", read(polled_at), start, start);
        let error = FetchError::Upstream("no connection".into());
        let failure = FetchAttempt::failure(healthy.observation.clone(), None, error);
        let mut held = next_slot_after_attempt(&healthy, "codex", failure, start, start);
        // What an accepted reply changes, here while the next poll runs.
        held.status = SlotStatus::Fresh;
        held.failing_since = None;
        held.failing_since_wall = None;
        held.last_success_wall = Some(polled_at + chrono::Duration::seconds(50));
        held.last_call_observation_at = Some(end);
        assert_eq!(held.last_failure_class, Some(FetchClass::Transient));

        let poll = read(polled_at + chrono::Duration::seconds(49));
        let mut next = next_slot_after_attempt(&held, "codex", poll, start, end);
        assert_eq!(next.last_success_wall, held.last_success_wall);
        assert_eq!(next.last_failure_class, None);
        assert_eq!((next.error_class, next.retry_count), (None, 0));
        let last_reply = end + Duration::from_secs(30);
        next.last_call_observation_at = Some(last_reply);
        assert_eq!(
            next.poll_due_at("codex", last_reply, false),
            last_reply + BASE_INTERVAL,
            "replies put the poll off again"
        );
    }

    /// The discard path names its reason, because no error will.
    ///
    /// Every other route into stale-serving carries a failure whose message says
    /// what went wrong. This one is a SUCCESS that was discarded, so the fields a
    /// reader would consult are legitimately empty -- and the health metric
    /// rendered `<no class> [<no message>]` on a live antigravity lane within
    /// hours of shipping it, which tells an operator only that something happened.
    ///
    /// Asserts the CLASS STAYS ABSENT as well: inventing one here would name a
    /// fault that did not occur and would put the slot into a backoff it has not
    /// earned. The reason belongs in the message, not in the taxonomy.
    #[test]
    fn a_discarded_reading_records_why_it_was_discarded() {
        let now = Instant::now();
        let earlier = Utc::now() - chrono::Duration::hours(1);
        let held = Utc::now();

        let mut prev = ProviderSlot::due_now(now, Incarnation::from_counter(1));
        prev.last_success_wall = Some(held);
        prev.entry = Some(ProviderUsage::healthy(
            "antigravity",
            None,
            "oauth",
            Usage::default(),
        ));

        let slot = next_slot_after_attempt(
            &prev,
            "antigravity",
            FetchAttempt::success(None, "oauth", Usage::default()).with_value_observed_at(earlier),
            now,
            now + Duration::from_secs(1),
        );

        assert_eq!(slot.status, SlotStatus::StaleTransient);
        assert_eq!(
            slot.last_failure_class, None,
            "no failure occurred, so no class may be invented"
        );
        let message = slot
            .last_failure_message
            .expect("the one stale path with no error still owes a reason");
        assert!(
            message.contains("older than the one held"),
            "the reason must name what happened: {message}"
        );
        assert!(
            message.contains("does not poll"),
            "and why it is not a fault: {message}"
        );
    }

    use super::*;
    use crate::credential_source::{CredentialStatus, VaultGetError};
    use crate::model::Usage;

    fn incarnation() -> Incarnation {
        Incarnation::from_counter(1)
    }

    fn attempt(account: Option<&str>, usage: Result<Usage, FetchError>) -> FetchAttempt {
        FetchAttempt {
            observed: Some(AccountObservation::new(
                account.map(ToString::to_string),
                None,
            )),
            source: Some("test".to_string()),
            usage,
            value_observed_at: None,
            value_expires_at: None,
            account_info: None,
            saved_resets: None,
            pools: None,
            relax_eligible: false,
            credential_resolution: CredentialResolution::Verified,
            rate_limited: None,
            retry_after: None,
            limit_reading: None,
            sign_in_rejected: false,
            allowance: None,
            withdraws_held: false,
        }
    }

    #[test]
    fn classify_splits_transient_from_non_transient() {
        assert_eq!(
            classify(&FetchError::Upstream("503".into())),
            FetchClass::Transient
        );
        assert_eq!(
            classify(&FetchError::NoSession("no file".into())),
            FetchClass::NonTransient
        );
        assert_eq!(
            classify(&FetchError::Unauthorized("401".into())),
            FetchClass::NonTransient
        );
        assert_eq!(
            classify(&FetchError::Decode("bad json".into())),
            FetchClass::NonTransient
        );
        assert_eq!(
            classify(&FetchError::ProviderStatus(401, String::new())),
            FetchClass::NonTransient
        );
        assert_eq!(
            classify(&FetchError::ProviderStatus(503, String::new())),
            FetchClass::Transient
        );
    }

    #[test]
    fn transient_backoff_is_exponential_and_capped() {
        assert_eq!(backoff(FetchClass::Transient, 1), Duration::from_secs(60));
        assert_eq!(backoff(FetchClass::Transient, 2), Duration::from_secs(120));
        assert_eq!(backoff(FetchClass::Transient, 3), Duration::from_secs(240));
        assert_eq!(backoff(FetchClass::Transient, 4), Duration::from_secs(300));
        assert_eq!(backoff(FetchClass::Transient, 7), Duration::from_secs(300));
        assert_eq!(backoff(FetchClass::Transient, 50), Duration::from_secs(300));
    }

    #[test]
    fn non_transient_backoff_is_fixed() {
        assert_eq!(backoff(FetchClass::NonTransient, 1), NON_TRANSIENT_BACKOFF);
        assert_eq!(backoff(FetchClass::NonTransient, 9), NON_TRANSIENT_BACKOFF);
    }

    /// A slot that served one healthy Claude reading, then one failed attempt.
    /// Returns the slot after the failure and the instant the failure completed.
    fn after_one_failure(
        provider: &str,
        error: FetchError,
        rate_limited: Option<RateLimited>,
    ) -> (ProviderSlot, Instant) {
        let t0 = Instant::now();
        let cold = ProviderSlot::due_now(t0, incarnation());
        let good = next_slot_after_attempt(
            &cold,
            provider,
            attempt(Some("A"), Ok(Usage::default())),
            t0,
            t0,
        );
        let t1 = t0 + Duration::from_secs(200);
        let done = t1 + Duration::from_secs(1);
        let failed = next_slot_after_attempt(
            &good,
            provider,
            attempt(Some("A"), Err(error)).with_rate_limited(rate_limited),
            t1,
            done,
        );
        (failed, done)
    }

    fn rate_limited(retry_after_secs: Option<i64>) -> Option<RateLimited> {
        Some(RateLimited { retry_after_secs })
    }

    fn claude_429() -> FetchError {
        FetchError::ProviderStatus(429, "rate_limit_error".to_string())
    }

    #[test]
    fn a_claude_429_with_retry_after_waits_as_long_as_asked() {
        let (slot, done) = after_one_failure("claude", claude_429(), rate_limited(Some(600)));
        assert_eq!(
            slot.next_due_at,
            done + Duration::from_secs(600),
            "a believable retry-after must set the next attempt, not the generic ladder"
        );
        // Waiting longer does not drop the reading: the last good one keeps
        // serving, marked stale, exactly as for any other transient failure.
        assert_eq!(slot.status, SlotStatus::StaleTransient);
        assert!(slot
            .entry
            .as_ref()
            .is_some_and(|entry| entry.usage.is_some()));
    }

    #[test]
    fn a_claude_retry_after_never_shortens_the_poll_interval_and_is_capped_at_an_hour() {
        let (short, done) = after_one_failure("claude", claude_429(), rate_limited(Some(30)));
        assert_eq!(short.next_due_at, done + CLAUDE_INTERVAL);
        let (long, done) = after_one_failure("claude", claude_429(), rate_limited(Some(7_200)));
        assert_eq!(long.next_due_at, done + CLAUDE_RETRY_AFTER_CAP);
    }

    #[test]
    fn a_claude_429_without_retry_after_backs_off_from_five_minutes_to_thirty() {
        let t0 = Instant::now();
        let mut slot = ProviderSlot::due_now(t0, incarnation());
        let mut now = t0;
        let mut delays = Vec::new();
        for _ in 0..5 {
            let done = now + Duration::from_secs(1);
            slot = next_slot_after_attempt(
                &slot,
                "claude",
                attempt(Some("A"), Err(claude_429())).with_rate_limited(rate_limited(None)),
                now,
                done,
            );
            delays.push(slot.next_due_at.saturating_duration_since(done).as_secs() / 60);
            now = slot.next_due_at;
        }
        assert_eq!(
            delays,
            vec![5, 10, 20, 30, 30],
            "a Claude 429 with no retry-after must back off from five minutes to a thirty-minute cap"
        );
    }

    #[test]
    fn an_absurd_retry_after_falls_back_to_the_claude_429_ladder() {
        for absurd in [-5, -86_400, 86_401, i64::MAX] {
            let (slot, done) =
                after_one_failure("claude", claude_429(), rate_limited(Some(absurd)));
            assert_eq!(
                slot.next_due_at,
                done + CLAUDE_RATE_LIMIT_INITIAL_BACKOFF,
                "retry-after {absurd} must be treated as absent"
            );
        }
        // The edge of believable is still honoured, capped.
        let (slot, done) = after_one_failure("claude", claude_429(), rate_limited(Some(86_400)));
        assert_eq!(slot.next_due_at, done + CLAUDE_RETRY_AFTER_CAP);
    }

    #[test]
    fn a_codex_429_keeps_the_generic_backoff() {
        // Even carrying a retry-after, another provider's 429 is not reshaped:
        // nothing has been measured about its limits.
        let (slot, done) = after_one_failure(
            "codex",
            FetchError::ProviderStatus(429, String::new()),
            rate_limited(Some(600)),
        );
        assert_eq!(slot.next_due_at, done + Duration::from_secs(60));
        // And a Claude failure that is not a rate limit keeps it too.
        let (slot, done) = after_one_failure(
            "claude",
            FetchError::ProviderStatus(503, String::new()),
            None,
        );
        assert_eq!(slot.next_due_at, done + Duration::from_secs(60));
    }

    #[test]
    fn freshness_is_computed_from_last_success() {
        let now = Instant::now();
        let mut slot = ProviderSlot::due_now(now, incarnation());
        assert!(!slot.is_fresh(now));
        slot.last_success_at = Some(now);
        assert!(slot.is_fresh(now + Duration::from_secs(119)));
        assert!(!slot.is_fresh(now + Duration::from_secs(121)));
    }

    /// A healthy slot must stay `fresh` for the whole cycle between one success
    /// and the next, including the time the next fetch spends running.
    ///
    /// Three constants are set independently and are correct only together. A
    /// unit becomes due one base interval after its last success, and the fetch
    /// then admitted may run until the fetch deadline; freshness is measured
    /// from the last *success*, so the served window keeps ageing throughout.
    /// The oldest it can be while everything is working is therefore
    /// `BASE_INTERVAL + FETCH_DEADLINE`, and the horizon has to exceed that.
    ///
    /// Otherwise a provider ages out of `fresh` between its own successful
    /// fetches -- current data, nothing failing, reported stale anyway -- and
    /// the consequences run in opposite directions. Health would report the
    /// whole registry as `stale`, understating what is being served; the
    /// banked-reset relaxation, gated on the same freshness, would stop applying
    /// for most of each cycle and publish the raw percent where consumers pace
    /// on the effective one.
    ///
    /// This bounds the healthy case only. A unit whose fetches keep *failing*
    /// serves its last window indefinitely by design, which is why staleness has
    /// no upper bound in general.
    #[test]
    fn a_healthy_slot_stays_fresh_across_its_whole_refresh_cycle() {
        let now = Instant::now();
        let slot = ProviderSlot {
            last_success_at: Some(now),
            ..ProviderSlot::due_now(now, incarnation())
        };

        // At the moment the next fetch becomes due, the previous success has
        // aged by exactly one base interval.
        let due = now + BASE_INTERVAL;
        assert!(
            slot.is_fresh(due),
            "aged out of fresh before its own next refresh: horizon {FRESH_HORIZON:?} \
             vs interval {BASE_INTERVAL:?}"
        );

        // And at the latest moment that fetch can still complete. This bound is
        // the fetch deadline itself rather than a chosen margin: a margin picked
        // by eye can be smaller than the real one, which leaves the case it was
        // meant to cover untested while looking like it is guarded.
        assert!(
            slot.is_fresh(due + FETCH_DEADLINE),
            "aged out of fresh while its own refresh was still running: horizon \
             {FRESH_HORIZON:?} vs interval {BASE_INTERVAL:?} + deadline {FETCH_DEADLINE:?}"
        );

        // Not vacuous: the horizon does expire, so this cannot pass by freshness
        // being unbounded.
        assert!(!slot.is_fresh(now + FRESH_HORIZON + Duration::from_secs(1)));
    }

    /// A refresher doing its job must not be reported as stalled.
    ///
    /// The same shape as the freshness relationship above, on the liveness
    /// signal. The heartbeat is stamped at the *start* of a turn, so the turn's
    /// own duration counts against the stall horizon: stamp, run the fetches
    /// (each bounded by [`FETCH_DEADLINE`]), sleep at most [`MAX_TICK_SLEEP`],
    /// stamp again. The widest gap a healthy loop produces is that sum.
    ///
    /// If the horizon does not clear it, a working refresher reports `stalled`,
    /// the module's health goes `degraded`, and the daemon acts on that. The
    /// failure runs the wrong way too: the slower the fetches, the more surely a
    /// working module is called unhealthy.
    #[test]
    fn a_healthy_refresher_is_not_reported_stalled_between_its_own_turns() {
        let widest_healthy_gap = FETCH_DEADLINE + MAX_TICK_SLEEP;

        assert!(
            widest_healthy_gap < STALL_HORIZON,
            "a healthy turn can outlast the stall horizon: deadline {FETCH_DEADLINE:?} \
             + idle sleep {MAX_TICK_SLEEP:?} = {widest_healthy_gap:?}, horizon {STALL_HORIZON:?}"
        );

        // Not vacuous: the horizon is finite, so this cannot pass by the stall
        // check being unreachable. A genuinely stopped loop still trips it.
        assert!(STALL_HORIZON < Duration::from_secs(3600));
    }

    #[test]
    fn success_is_fresh_and_scheduled_from_completion() {
        let start = Instant::now();
        let done = start + Duration::from_secs(2);
        let cold = ProviderSlot::due_now(start, incarnation());
        let slot = next_slot_after_attempt(
            &cold,
            "codex",
            attempt(Some("A"), Ok(Usage::default())),
            start,
            done,
        );
        assert_eq!(slot.status, SlotStatus::Fresh);
        assert_eq!(slot.retry_count, 0);
        assert_eq!(slot.last_success_at, Some(done));
        assert_eq!(slot.next_due_at, done + BASE_INTERVAL);
        assert_eq!(slot.account_id(), Some("A"));
    }

    #[test]
    fn a_source_value_time_overrides_only_the_published_wall_timestamp() {
        let start = Instant::now();
        let done = start + Duration::from_secs(2);
        let value_time = Utc::now() - chrono::Duration::minutes(5);
        let cold = ProviderSlot::due_now(start, incarnation());
        let slot = next_slot_after_attempt(
            &cold,
            "antigravity",
            attempt(Some("A"), Ok(Usage::default())).with_value_observed_at(value_time),
            start,
            done,
        );

        assert_eq!(slot.last_success_wall, Some(value_time));
        assert_eq!(slot.last_success_at, Some(done));
        assert_eq!(slot.next_due_at, done + BASE_INTERVAL);
    }

    #[test]
    fn transient_failure_keeps_a_prior_healthy_entry() {
        let t0 = Instant::now();
        let cold = ProviderSlot::due_now(t0, incarnation());
        let good = next_slot_after_attempt(
            &cold,
            "codex",
            attempt(Some("A"), Ok(Usage::default())),
            t0,
            t0,
        );
        let t1 = t0 + BASE_INTERVAL;
        let next = next_slot_after_attempt(
            &good,
            "codex",
            attempt(Some("A"), Err(FetchError::Upstream("503".into()))),
            t1,
            t1,
        );
        assert_eq!(next.status, SlotStatus::StaleTransient);
        assert_eq!(next.entry, good.entry);
        assert_eq!(next.retry_count, 1);
        assert_eq!(next.last_success_at, good.last_success_at);
    }

    /// A transient failure stale-serves only when there is something to serve.
    /// On a slot that has never succeeded there is no prior window, so the
    /// transient class degrades like any other -- which is what a consumer sees
    /// first from a provider whose opening fetch times out. The resulting entry
    /// carries a transient cause and no success timestamp, so it is a verdict
    /// about the attempt rather than about the credential.
    #[test]
    fn a_transient_failure_with_no_prior_success_degrades() {
        let t0 = Instant::now();
        let cold = ProviderSlot::due_now(t0, incarnation());
        assert!(cold.entry.is_none(), "precondition: nothing to stale-serve");

        let next = next_slot_after_attempt(
            &cold,
            "codex",
            attempt(
                Some("A"),
                Err(FetchError::Upstream("connect timeout".into())),
            ),
            t0,
            t0,
        );

        // Pin the reason for the degradation below. The error is Transient --
        // the class that stale-serves -- so the slot degrades for lack of a
        // prior window, not because the failure was classified non-transient.
        assert_eq!(
            classify(&FetchError::Upstream("connect timeout".into())),
            FetchClass::Transient,
        );
        assert_eq!(next.status, SlotStatus::Degraded);
        let entry = next.entry.as_ref().expect("a degraded entry is emitted");
        assert!(entry.error.is_some(), "it carries the transient cause");
        assert!(entry.usage.is_none());
        // No success has ever happened, so the entry dates nothing: a consumer
        // has nothing to retain or hard-age here.
        assert!(next.last_success_at.is_none());
    }

    #[test]
    fn non_transient_failure_replaces_a_prior_healthy_entry() {
        let t0 = Instant::now();
        let cold = ProviderSlot::due_now(t0, incarnation());
        let good = next_slot_after_attempt(
            &cold,
            "codex",
            attempt(Some("A"), Ok(Usage::default())),
            t0,
            t0,
        );
        let next = next_slot_after_attempt(
            &good,
            "codex",
            attempt(Some("A"), Err(FetchError::Unauthorized("401".into()))),
            t0,
            t0,
        );
        assert_eq!(next.status, SlotStatus::Degraded);
        assert!(next
            .entry
            .as_ref()
            .is_some_and(|entry| entry.error.is_some()));
    }

    #[test]
    fn observed_account_change_on_failure_clears_data_and_restarts_backoff() {
        let t0 = Instant::now();
        let cold = ProviderSlot::due_now(t0, incarnation());
        let mut good = next_slot_after_attempt(
            &cold,
            "codex",
            attempt(Some("A"), Ok(Usage::default())),
            t0,
            t0,
        );
        good.retry_count = 5;
        let t1 = t0 + BASE_INTERVAL;
        let next = next_slot_after_attempt(
            &good,
            "codex",
            attempt(Some("B"), Err(FetchError::Upstream("timeout".into()))),
            t1,
            t1,
        );
        let entry = next.entry.as_ref().expect("the verdict stays visible");
        assert!(
            entry.usage.is_none(),
            "the prior account's window must not survive"
        );
        assert!(entry.account.is_none(), "and it attributes nothing");
        assert!(entry.error.is_some(), "the failure is stated, not implied");
        assert!(next.last_success_at.is_none());
        assert!(next.label_in_flux);
        assert_eq!(next.account_id(), Some("B"));
        assert_eq!(next.retry_count, 1);
        assert_eq!(next.next_due_at, t1 + BASE_INTERVAL);
    }

    /// A SUCCESS that resolves no identity must not inherit the previous one.
    ///
    /// `observations_differ(Some(A), None)` is false -- "no change" -- so a
    /// successful fetch carrying no observation used to inherit A's id AND set
    /// `label_in_flux: false`, publishing this reading under A's label with full
    /// confidence. If the credential behind the handle was replaced in place by
    /// one that resolves no identity, that is B's usage wearing A's name.
    ///
    /// Reachable exactly where today's antigravity defect lived: a vault record
    /// whose email is present on some fetches and absent on others, which is the
    /// live condition `handlesWithoutAccount` was added to surface.
    ///
    /// The consequence is worse than a wrong number, because `completeProviders`
    /// authorises a consumer to REPLACE a provider's account set from these
    /// labels. Attribution is the one field a consumer is told to trust.
    ///
    /// Correct-or-quiet: an unattributable success is suppressed, not relabelled.
    #[test]
    fn a_success_that_resolves_no_identity_does_not_inherit_the_previous_one() {
        let t0 = Instant::now();
        let cold = ProviderSlot::due_now(t0, incarnation());
        let labelled = next_slot_after_attempt(
            &cold,
            "antigravity",
            attempt(Some("account-A"), Ok(Usage::default())),
            t0,
            t0,
        );
        assert_eq!(labelled.account_id(), Some("account-A"));

        // The next fetch succeeds having made NO OBSERVATION AT ALL.
        //
        // Built by hand rather than through `attempt(None, ..)`, because that
        // helper wraps every case in `Some(AccountObservation)` -- "an
        // observation was made and carried no id", which is a DIFFERENT state
        // and is already fenced: `observations_differ` sees `Some(A)` against a
        // null id, reports a change, and fails closed. The unguarded state is
        // the absent observation, and a helper that cannot build it is why no
        // test reached this.
        let mut unattributed = attempt(None, Ok(Usage::default()));
        unattributed.observed = None;
        let next = next_slot_after_attempt(
            &labelled,
            "antigravity",
            unattributed,
            t0 + BASE_INTERVAL,
            t0 + BASE_INTERVAL,
        );

        let attributed = next
            .entry
            .as_ref()
            .is_some_and(|entry| entry.usage.is_some() && entry.account.is_some());
        assert!(
            !attributed,
            "usage from an unidentified fetch must not be published under the \
                 previously observed account"
        );
        assert!(
            next.label_in_flux,
            "and the slot must know its label is unconfirmed"
        );
    }

    #[test]
    fn a_vault_failure_that_no_listing_vouches_for_keeps_no_account() {
        let t0 = Instant::now();
        let cold = ProviderSlot::due_now(t0, incarnation());
        let good = next_slot_after_attempt(
            &cold,
            "codex",
            attempt(Some("old-account"), Ok(Usage::default())),
            t0,
            t0,
        );
        let next = next_slot_after_attempt(
            &good,
            "codex",
            FetchAttempt::unverified_vault_failure(VaultGetError::Transient),
            t0 + BASE_INTERVAL,
            t0 + BASE_INTERVAL,
        );

        let entry = next.entry.as_ref().expect("the verdict stays visible");
        assert!(entry.usage.is_none(), "old account window was stale-served");
        assert!(entry.account.is_none(), "and it attributes nothing");
        assert!(entry.error.is_some(), "the failure is stated, not implied");
        assert!(next.label_in_flux);
        assert!(next.last_success_at.is_none());
        assert_eq!(next.retry_count, 1);
    }

    /// A key's balance names no account. It stays through a moment in which the
    /// vault can't be read, and a verdict on the key itself still ends it.
    #[test]
    fn an_unlabelled_reading_outlives_an_unreadable_vault_but_not_a_verdict() {
        let t0 = Instant::now();
        let cold = ProviderSlot::due_now(t0, incarnation());
        let mut read = attempt(None, Ok(Usage::default()));
        read.observed = Some(AccountObservation::new(None, Some(1)));
        let good = next_slot_after_attempt(&cold, "deepseek", read, t0, t0);
        let after = |error| {
            let failed = FetchAttempt::unverified_vault_failure(error);
            next_slot_after_attempt(&good, "deepseek", failed, t0, t0)
        };
        let kept = after(VaultGetError::Transient);
        assert_eq!(kept.status, SlotStatus::StaleTransient);
        assert!(kept.entry.unwrap().usage.is_some());
        let ended = after(VaultGetError::AuthRequired);
        assert_eq!(ended.status, SlotStatus::Degraded);
        assert!(ended.entry.unwrap().usage.is_none());
        assert!(ended.last_success_wall.is_none());
    }

    #[test]
    fn transient_failure_after_degradation_stays_degraded() {
        let t0 = Instant::now();
        let cold = ProviderSlot::due_now(t0, incarnation());
        let degraded = next_slot_after_attempt(
            &cold,
            "codex",
            attempt(None, Err(FetchError::Unauthorized("no credentials".into()))),
            t0,
            t0,
        );
        let next = next_slot_after_attempt(
            &degraded,
            "codex",
            attempt(None, Err(FetchError::Upstream("503".into()))),
            t0,
            t0,
        );
        assert_eq!(next.status, SlotStatus::Degraded);
        assert!(next
            .entry
            .as_ref()
            .is_some_and(|entry| entry.error.is_some()));
    }

    #[test]
    fn an_unlabeled_record_repointed_to_another_account_fails_closed() {
        // Some vault records carry no account id by contract, yet the same durable
        // handle can be repointed to a different account. In that case a changed
        // record version is the only available signal that the handle now refers to
        // a different account. If a usage fetch then fails transiently, keeping the
        // cached entry would serve the previous account's usage under the new
        // account's credential, and repeated failures could extend that
        // indefinitely.
        let t0 = Instant::now();
        let healthy = next_slot_after_attempt(
            &ProviderSlot::due_now(t0, incarnation()),
            "gemini",
            FetchAttempt::success(
                Some(AccountObservation::new(None, Some(116))),
                "vault",
                Usage::default(),
            ),
            t0,
            t0,
        );
        assert!(
            healthy.entry.is_some(),
            "precondition: a healthy window exists"
        );

        let after = next_slot_after_attempt(
            &healthy,
            "gemini",
            FetchAttempt::failure(
                Some(AccountObservation::new(None, Some(117))),
                None,
                FetchError::Upstream("429".to_string()),
            ),
            t0,
            t0,
        );

        // The WINDOW must not survive, which is what this test is named for. The
        // entry does, as a verdict with no account and no usage -- the assertion
        // used to be `entry.is_none()`, which was stricter than the property and
        // could not tell "the window is gone" from "everything is gone". The
        // second of those publishes the absent shape for a reached verdict.
        let entry = after.entry.as_ref().expect("the verdict stays visible");
        assert!(
            entry.usage.is_none(),
            "the previous account's window must not survive a record replacement"
        );
        assert!(entry.account.is_none(), "and it attributes nothing");
        assert!(entry.error.is_some(), "the failure is stated, not implied");
        assert!(
            after.label_in_flux,
            "identity is unconfirmed until a fetch succeeds"
        );
        assert_eq!(
            after.last_success_at, None,
            "backoff restarts from the change"
        );
    }

    /// A usage-bearing entry is still withheld while identity is unverified.
    ///
    /// CURRENTLY UNREACHABLE BY CONSTRUCTION, and stated so rather than left to
    /// look load-bearing: `label_in_flux` is only ever set on the failure path,
    /// success clears it, and the failure path stores a degraded entry -- so a
    /// flux slot holds no usage to withhold. The state is built directly here
    /// because the guard encodes the invariant that matters if that ever changes,
    /// and an untested guard on a safety property is one refactor from silently
    /// inverting.
    ///
    /// Found by mutation: deleting the guard reddened nothing, which is a fact
    /// about reachability rather than about the guard.
    #[test]
    fn a_usage_bearing_entry_is_withheld_while_identity_is_unverified() {
        let t0 = Instant::now();
        use crate::model::RateWindow;
        let mut prior = ProviderSlot::due_now(t0, Incarnation::from_counter(1));
        prior.entry = Some(ProviderUsage::healthy(
            "codex",
            None,
            "oauth",
            Usage {
                unmetered_pools: None,
                primary: Some(RateWindow {
                    window_kind: None,
                    used_percent: 21.0,
                    raw_used_percent: None,
                    resets_at: None,
                    window_minutes: None,
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: None,
                }),
                secondary: None,
                tertiary: None,
                extra_rate_windows: None,
            },
        ));
        prior.label_in_flux = true;
        prior.last_success_at = Some(t0);
        prior.observation = Some(AccountObservation::new(Some("A".to_string()), None));

        let next = next_slot_after_attempt(
            &prior,
            "codex",
            FetchAttempt::failure(
                Some(AccountObservation::new(Some("A".to_string()), None)),
                None,
                FetchError::Upstream("503".to_string()),
            ),
            t0,
            t0,
        );

        // The guard's only output here is withholding the whole entry: the
        // slot's entry still carries the earlier window, and nothing builds a
        // usage-less copy on this path. Any entry that survives would be that
        // window served under an unverified identity. The reachable path, where
        // the entry survives as a usage-less verdict, is the record-replacement
        // test above.
        assert!(
            next.entry.is_none(),
            "a window must not be served under an unverified identity: {:?}",
            next.entry
        );
    }

    #[test]
    fn an_unchanged_unlabeled_record_still_stale_serves_through_a_flap() {
        // The boundary that keeps the rule above from over-reacting: same record,
        // same version, ordinary transient failure. This is the common case, and
        // discarding the window here would throw away good data on every flap.
        let t0 = Instant::now();
        let healthy = next_slot_after_attempt(
            &ProviderSlot::due_now(t0, incarnation()),
            "gemini",
            FetchAttempt::success(
                Some(AccountObservation::new(None, Some(116))),
                "vault",
                Usage::default(),
            ),
            t0,
            t0,
        );
        let after = next_slot_after_attempt(
            &healthy,
            "gemini",
            FetchAttempt::failure(
                Some(AccountObservation::new(None, Some(116))),
                None,
                FetchError::Upstream("429".to_string()),
            ),
            t0,
            t0,
        );

        assert!(
            after.entry.is_some(),
            "an unchanged record keeps serving stale"
        );
        assert_eq!(after.status, SlotStatus::StaleTransient);
        assert!(!after.label_in_flux);
    }

    #[test]
    fn a_local_source_without_versions_is_unaffected() {
        // Local sources leave the record version absent and re-resolve identity on
        // every fetch, so absent-vs-absent must compare equal rather than reading
        // as a change on every single attempt.
        let t0 = Instant::now();
        let healthy = next_slot_after_attempt(
            &ProviderSlot::due_now(t0, incarnation()),
            "local",
            FetchAttempt::success(
                Some(AccountObservation::new(None, None)),
                "local",
                Usage::default(),
            ),
            t0,
            t0,
        );
        let after = next_slot_after_attempt(
            &healthy,
            "local",
            FetchAttempt::failure(
                Some(AccountObservation::new(None, None)),
                None,
                FetchError::Upstream("timeout".to_string()),
            ),
            t0,
            t0,
        );

        assert!(
            after.entry.is_some(),
            "an unversioned local slot keeps serving stale"
        );
        assert!(!after.label_in_flux);
    }

    fn vault_handle() -> CredentialHandle {
        CredentialHandle::scoped("oauth:codex", "oauth")
    }

    fn local_handle() -> CredentialHandle {
        CredentialHandle::implicit()
    }

    fn vault_status(ready: bool, version: Option<u64>) -> CredentialStatus {
        CredentialStatus {
            ready,
            record_version: version,
            stale_pending: None,
        }
    }

    fn non_transient_slot(now: Instant, version: Option<u64>) -> ProviderSlot {
        let cold = ProviderSlot::due_now(now, incarnation());
        let good = next_slot_after_attempt(
            &cold,
            "codex",
            FetchAttempt::success(
                Some(AccountObservation::new(Some("A".to_string()), version)),
                "vault",
                Usage::default(),
            ),
            now,
            now,
        );
        next_slot_after_attempt(
            &good,
            "codex",
            FetchAttempt::failure(
                Some(AccountObservation::new(Some("A".to_string()), version)),
                None,
                FetchError::ProviderStatus(401, String::new()),
            ),
            now,
            now,
        )
    }

    /// A vault record whose version advanced past the one this slot last served
    /// has been replaced. Clear the 300s backoff so the next turn fetches it.
    #[test]
    fn an_advanced_record_version_clears_non_transient_backoff() {
        let t0 = Instant::now();
        let slot = non_transient_slot(t0, Some(7));
        assert_eq!(slot.next_due_at, t0 + NON_TRANSIENT_BACKOFF);
        assert_eq!(slot.last_failure_class, Some(FetchClass::NonTransient));

        let t1 = t0 + BASE_INTERVAL;
        assert!(
            should_poll_credential_status(&slot, &vault_handle(), t1),
            "a vault slot in non-transient backoff is due to poll at BASE_INTERVAL"
        );
        let next = apply_credential_status(&slot, &vault_status(true, Some(8)), t1);
        assert_eq!(
            next.next_due_at, t1,
            "an advanced version must make the slot due now"
        );
        assert_eq!(
            next.status,
            SlotStatus::Degraded,
            "clearing backoff is not a fetch: the slot stays degraded until one runs"
        );
        assert_eq!(next.observation, slot.observation);
        assert_eq!(next.error_class, slot.error_class);
    }

    /// The 300s floor exists for a record that has not changed. An identical
    /// version is that case, even if `ready` flipped true between two polls.
    #[test]
    fn an_unchanged_record_version_leaves_the_backoff_in_place() {
        let t0 = Instant::now();
        let slot = non_transient_slot(t0, Some(7));
        let t1 = t0 + BASE_INTERVAL;
        let next = apply_credential_status(&slot, &vault_status(true, Some(7)), t1);
        assert_eq!(next.next_due_at, slot.next_due_at);
        assert_eq!(next.status, slot.status);
    }

    /// A version that went backwards, or a status that carries none, is not a
    /// replacement. Do not invent an acceleration from either.
    #[test]
    fn a_backwards_or_absent_version_does_not_accelerate() {
        let t0 = Instant::now();
        let slot = non_transient_slot(t0, Some(7));
        let t1 = t0 + BASE_INTERVAL;

        let backwards = apply_credential_status(&slot, &vault_status(true, Some(6)), t1);
        assert_eq!(backwards.next_due_at, slot.next_due_at);

        let absent = apply_credential_status(&slot, &vault_status(true, None), t1);
        assert_eq!(absent.next_due_at, slot.next_due_at);
    }

    /// A ready record with NO version on either side still does not accelerate.
    ///
    /// This pins the arm that shipped as `status.ready` and was wrong. `ready`
    /// says the vault can serve the record, not that the upstream accepts it --
    /// those disagree for exactly the credential this backoff is about, one
    /// intact in custody and revoked at the provider. Accelerating on it would
    /// retry a convicted credential every BASE_INTERVAL instead of every 300s,
    /// forever, as a fivefold increase in 401s wearing the shape of an
    /// optimisation.
    ///
    /// Reachable rather than theoretical: `record_version` is optional on the
    /// wire, so a record type that omits it lands here.
    #[test]
    fn a_ready_record_with_no_version_on_either_side_does_not_accelerate() {
        let t0 = Instant::now();
        let mut slot = non_transient_slot(t0, None);
        // Both sides versionless: the slot observed a record that reported no
        // version, and status reports none either.
        assert!(
            slot.observation.is_some(),
            "the basis under test is the version, not the observation"
        );
        slot.observation = Some(AccountObservation::new(None, None));
        let t1 = t0 + BASE_INTERVAL;

        let after = apply_credential_status(&slot, &vault_status(true, None), t1);
        assert_eq!(
            after.next_due_at, slot.next_due_at,
            "ready is not a basis for replacement; only an advanced version is"
        );
        assert_eq!(
            after.last_status_poll_at,
            Some(t1),
            "the poll still happened, so it must not be retried before the next interval"
        );
    }

    /// A slot that has never succeeded holds no observation, so it has no basis
    /// for "advanced past". The backoff exists precisely for a credential that
    /// may never have worked; accelerating it would hammer a record that has
    /// produced nothing.
    #[test]
    fn no_prior_observation_does_not_accelerate() {
        let t0 = Instant::now();
        let mut slot = non_transient_slot(t0, Some(7));
        slot.observation = None;
        let t1 = t0 + BASE_INTERVAL;
        let next = apply_credential_status(&slot, &vault_status(true, Some(99)), t1);
        assert_eq!(
            next.next_due_at, slot.next_due_at,
            "whatever status says, a never-succeeded slot waits the full backoff"
        );
    }

    /// A status call that errors must not condemn the credential or clear the
    /// backoff. The poll is an accelerator; an accelerator that can make things
    /// worse is a defect.
    #[test]
    fn a_status_error_leaves_the_slot_unaccelerated() {
        let t0 = Instant::now();
        let slot = non_transient_slot(t0, Some(7));
        let t1 = t0 + BASE_INTERVAL;
        let next = slot_after_status_error(&slot, t1);

        assert_eq!(next.next_due_at, slot.next_due_at);
        assert_eq!(next.status, slot.status);
        assert_eq!(next.error_class, slot.error_class);
        assert_eq!(next.entry, slot.entry);
        assert_eq!(next.observation, slot.observation);
        assert_eq!(next.last_failure_class, slot.last_failure_class);
        assert_eq!(
            next.last_status_poll_at,
            Some(t1),
            "cadence is still stamped so a mute vault is not asked every tick"
        );
    }

    /// Healthy lanes and local-lane slots issue no status calls at all.
    ///
    /// The positive control is load-bearing: without a vault slot in
    /// non-transient backoff that DOES poll, a predicate that never returned
    /// true would satisfy the absences and look correct.
    #[test]
    fn healthy_and_local_slots_are_not_polled() {
        let t0 = Instant::now();
        let t1 = t0 + BASE_INTERVAL;
        let handle = vault_handle();

        let mut healthy = next_slot_after_attempt(
            &ProviderSlot::due_now(t0, incarnation()),
            "codex",
            FetchAttempt::success(
                Some(AccountObservation::new(Some("A".to_string()), Some(7))),
                "vault",
                Usage::default(),
            ),
            t0,
            t0,
        );
        // Keep it inside the poll window so the only reason not to ask is that
        // the last fetch succeeded. A healthy slot's natural next due is also
        // BASE_INTERVAL, which would refuse the poll for a different reason and
        // leave the failure-class guard untested.
        healthy.next_due_at = t1 + Duration::from_secs(1);
        assert!(
            !should_poll_credential_status(&healthy, &handle, t1),
            "a healthy vault slot must issue no status call"
        );

        let local = non_transient_slot(t0, Some(7));
        assert!(
            !should_poll_credential_status(&local, &local_handle(), t1),
            "a local-lane slot has no vault address and must not be polled"
        );

        assert!(
            should_poll_credential_status(&local, &handle, t1),
            "control: the same non-transient slot IS polled when it is vault-backed"
        );
        assert!(
            !should_poll_credential_status(&local, &handle, t0 + Duration::from_secs(59)),
            "control: the poll waits a full BASE_INTERVAL, not every tick"
        );
    }
}
