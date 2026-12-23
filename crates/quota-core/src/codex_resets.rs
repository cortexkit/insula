//! Codex banked-reset credits, trigger policy, and crash-safe redemption journal.
//!
//! Mutation is fenced by a pending journal record written before every POST. The
//! file lives at `$XDG_STATE_HOME/cortexkit/ck-quota/redemptions.json` (default
//! `~/.local/state/cortexkit/ck-quota/redemptions.json`). Tests and supervised
//! deployments may override the containing directory with `CK_QUOTA_STATE_DIR`.
//! The journal is host-local, so only one host should arm a given account.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::credential_source::CredentialSource;
use crate::http::{Header, JsonRequest};
use crate::model::{CreditExpiry, SavedResets, Usage};
use crate::provider::{CredentialHandle, FetchError};
use crate::LOG_TAG;

pub const CREDITS_PATH: &str = "/wham/rate-limit-reset-credits";
pub const CONSUME_PATH: &str = "/wham/rate-limit-reset-credits/consume";
pub const CREDITS_TIMEOUT: Duration = Duration::from_secs(8);
pub const CONSUME_TIMEOUT: Duration = Duration::from_secs(8);
pub const PRE_POST_CUTOFF: Duration = Duration::from_secs(20);
pub const PENDING_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// How old a sibling's reading may be and still count as proof of headroom.
///
/// Long enough to survive a sibling missing a tick or two (the base poll is one
/// minute and a transient failure backs off), short enough that an account
/// burning quota fast cannot be treated as roomy on a reading from an hour ago.
/// Past this the sibling simply stops counting, and the exhaustion trigger
/// behaves exactly as it did before siblings were considered.
pub const SIBLING_HEADROOM_HORIZON: Duration = Duration::from_secs(10 * 60);
pub const CREDIT_SAFETY_MARGIN_SECS: i64 = 60;
/// A window used by less than this is not worth a saved reset.
pub(crate) const USED_FLOOR_PERCENT: f64 = 1.0;
pub const PENDING_OLD_AFTER_SECS: i64 = 24 * 60 * 60;
pub const SPEND_BOUND_SECS: i64 = 30 * 60;
pub const RESOLVED_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;

/// How long one account's redemption holds back every OTHER account's
/// exhaustion redemption, unless the redeemed account is read again first.
///
/// The same half hour as the per-account spend bound, on purpose. Both answer
/// "how long may a redemption go unconfirmed before this module acts again",
/// and the window this one covers is short in practice: the redeemed account
/// is normally read again within a minute, and that fresh reading (showing its
/// room) releases the fence early. The bound only matters when that reading
/// never arrives -- a restart, or the account failing to read -- and then a
/// shorter value would let a second account spend a credit on the strength of
/// no evidence at all, while a longer one would only delay a sibling that is
/// walled for days anyway.
pub const CROSS_ACCOUNT_BOUND_SECS: i64 = SPEND_BOUND_SECS;

/// At most one banked-reset redemption per this many seconds across ALL codex
/// accounts on this host, whatever triggered it.
///
/// A DELIBERATE SECOND FENCE, NOT THE RULE. The rule that decides which account
/// redeems lives in the trigger, the candidate choice and the cross-account
/// bound. This floor exists so that a bug in any of those still cannot spend
/// two accounts' credits back to back: it is enforced in
/// [`RedemptionJournal::reserve`], which every redemption passes before its
/// POST, and it reads the durable journal, so it survives a restart.
///
/// It also spaces EXPIRY redemptions, which nothing else does across accounts.
/// Two credits on different accounts expiring close together are still both
/// redeemed, ten minutes apart, as long as the expiry trigger opens early
/// enough: with the trigger window `auto_use_resets` seconds before expiry and
/// credits expiring `gap` seconds apart, the second one needs
/// `auto_use_resets > PROVIDER_REDEMPTION_FLOOR_SECS + CREDIT_SAFETY_MARGIN_SECS - gap`
/// (plus a poll interval). With the usual window of an hour or more that holds
/// comfortably; with a window of a few minutes the second credit can lapse.
pub const PROVIDER_REDEMPTION_FLOOR_SECS: i64 = 10 * 60;

/// The used percent at or above which a window is too close to its limit for
/// its published figure to be relaxed to zero.
///
/// NOT the wall. An account is at its wall only when the upstream reports its
/// limit reached (see [`UsageFacts::from_usage`]); a percent never spends a
/// banked reset. This ceiling guards only the read-time relaxation, where the
/// cautious direction is the opposite one: publishing the real figure for an
/// account at 99% costs nothing, while publishing zero for it tells a consumer
/// that an account with almost nothing left is idle.
const RELAX_CEILING_PERCENT: f64 = 99.0;

/// One verifiably available reset credit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetCredit {
    pub id: String,
    pub expires_at: DateTime<Utc>,
}

/// Normalized credit inventory from the dedicated credits endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditsSnapshot {
    pub available: Vec<ResetCredit>,
    pub reported_available_count: u64,
    /// Expiries from every available response item, including entries without an
    /// id that are unsafe to redeem but still useful for display.
    pub available_expiries: Vec<DateTime<Utc>>,
}

impl CreditsSnapshot {
    /// The soonest expiry among all available credits, including ones too close
    /// to expiry to redeem safely.
    ///
    /// For diagnostics only -- it answers "what does the account hold", not
    /// "what could be spent". Use [`Self::earliest_usable_credit`] for any
    /// decision about redeeming, or a credit inside the safety margin will be
    /// treated as spendable.
    pub fn earliest_available_expiry(&self) -> Option<DateTime<Utc>> {
        self.available.iter().map(|credit| credit.expires_at).min()
    }

    /// The credit with the earliest expiry that can still be safely redeemed.
    ///
    /// Credits within [`CREDIT_SAFETY_MARGIN_SECS`] of expiring are excluded: a
    /// redemption is not instantaneous, and one raced against its own expiry can
    /// be consumed without resetting anything -- spending an irreplaceable credit
    /// for nothing.
    ///
    /// This is the one to reach for when the answer feeds an action. Its
    /// unfiltered twin above looks equivalent and reads more simply, which is
    /// exactly how a credit inside the margin gets spent for nothing.
    pub fn earliest_usable_credit(&self, now: DateTime<Utc>) -> Option<&ResetCredit> {
        let safety_cutoff = now + chrono::Duration::seconds(CREDIT_SAFETY_MARGIN_SECS);
        self.available
            .iter()
            .filter(|credit| credit.expires_at > safety_cutoff)
            .min_by_key(|credit| credit.expires_at)
    }

    pub fn earliest_usable_expiry(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.earliest_usable_credit(now)
            .map(|credit| credit.expires_at)
    }

    /// The read-only credit inventory as it goes on the wire.
    ///
    /// Timestamps use the canonical formatter rather than `to_rfc3339`, which
    /// picks its precision from the value and so gives one instant several
    /// spellings. An expiry landing on a whole second would print with no
    /// fractional part at all beside siblings carrying nine digits.
    pub fn saved_resets(&self) -> SavedResets {
        SavedResets {
            available_count: self.reported_available_count.min(u32::MAX as u64) as u32,
            soonest_expires_at: self
                .available_expiries
                .iter()
                .min()
                .copied()
                .map(crate::rfc3339_canonical),
            credits: self
                .available_expiries
                .iter()
                .map(|expires_at| CreditExpiry {
                    expires_at: crate::rfc3339_canonical(*expires_at),
                })
                .collect(),
            // Codex states no kind for its credits.
            kinds: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawCreditsResponse {
    #[serde(default)]
    credits: Vec<RawCredit>,
    #[serde(default)]
    available_count: u64,
}

#[derive(Debug, Deserialize)]
struct RawCredit {
    id: Option<String>,
    status: Option<String>,
    expires_at: Option<String>,
}

/// Normalize the live credits response. Available entries without a trustworthy
/// id are excluded from mutation inventory, while valid expiries remain displayable.
/// Entries without an RFC3339 expiry are discarded because neither path can use them.
pub fn normalize_credits(body: &[u8]) -> Result<CreditsSnapshot, FetchError> {
    let response: RawCreditsResponse = serde_json::from_slice(body)
        .map_err(|error| FetchError::Decode(format!("credits response not decodable: {error}")))?;
    let mut available = Vec::new();
    let mut available_expiries = Vec::new();
    for credit in response
        .credits
        .into_iter()
        .filter(|credit| credit.status.as_deref() == Some("available"))
    {
        let Some(expires_at) = credit
            .expires_at
            .as_deref()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.with_timezone(&Utc))
        else {
            continue;
        };
        available_expiries.push(expires_at);
        if let Some(id) = credit.id.filter(|id| !id.is_empty()) {
            available.push(ResetCredit { id, expires_at });
        }
    }
    Ok(CreditsSnapshot {
        available,
        reported_available_count: response.available_count,
        available_expiries,
    })
}

/// Prefer the upstream HTTP `Date` header to hedge gross local clock skew.
pub fn response_now(date_header: Option<&str>, local_now: DateTime<Utc>) -> DateTime<Utc> {
    date_header
        .and_then(|value| {
            DateTime::parse_from_rfc2822(value)
                .map(|parsed| parsed.with_timezone(&Utc))
                .ok()
                .or_else(|| {
                    NaiveDateTime::parse_from_str(value, "%a, %d %b %Y %H:%M:%S GMT")
                        .map(|parsed| parsed.and_utc())
                        .ok()
                })
        })
        .unwrap_or(local_now)
}

/// Window facts used by both trigger and honest-reporting gates.
#[derive(Debug, Clone, PartialEq)]
pub struct UsageFacts {
    pub raw_percents: Vec<f64>,
    pub any_used_floor: bool,
    /// The upstream reports this account's limit as reached. Nothing else puts
    /// an account at its wall -- see [`UsageFacts::from_usage`].
    pub at_wall: bool,
    /// The upstream affirmed the limit is NOT reached (`limit_reached: false`).
    /// Distinct from `!at_wall`, which also covers a response that said nothing.
    pub wall_clear: bool,
    /// A limited window has no parseable reset time. For diagnostics only;
    /// trigger evaluation and account selection use their existing lift inputs.
    pub limit_window_without_reset: bool,
    /// When the account's wall lifts on its own: the latest stated reset among
    /// its windows. `None` when the account is not at its wall or no window
    /// states a reset, which callers must treat as "unknown", not "soon".
    pub wall_lifts_at: Option<DateTime<Utc>>,
}

impl UsageFacts {
    pub fn from_usage(usage: &Usage, limit_reached: Option<bool>) -> Self {
        // Enumerated through the shared helper so a slot added to the wire type
        // cannot be missed here. These percents decide the used floor, the
        // relaxation ceiling and the lift time, and a missed slot reads as
        // *lower* usage than the account really has.
        let raw_percents: Vec<f64> = crate::model::windows(usage)
            .map(|window| window.used_percent)
            .collect();
        // THE WALL IS THE UPSTREAM'S OWN STATEMENT AND NOTHING ELSE. Codex sends
        // `rate_limit.limit_reached` on `/wham/usage`, decoded as an optional
        // bool (`crate::codex::RateLimit`). Only an explicit `true` is the wall.
        //
        // A percent near 100 is not: the upstream reports whole percentages, so
        // "99" can be anything up to 99.99, and spending a banked reset there
        // threw away up to 1% of a weekly window (owner's decision, 2026-10-10,
        // after a reset fired on an account at 99% whose limit was not reported
        // as reached).
        //
        // An ABSENT field is not the wall either. That is the safe direction:
        // an account wrongly read as having room keeps its credit (and the
        // expiry trigger still spends one about to lapse), while an account
        // wrongly read as walled spends a credit that cannot be got back.
        let at_wall = limit_reached == Some(true);
        // When the wall lifts: the latest reset among ALL the windows, not just
        // the limited one. This only orders walled accounts against each other
        // (see `redeems_first`) and never permits a spend, so the simplest rule
        // that is right for the live shape wins: Codex now sends one weekly
        // window, and there it is exactly that window's reset. With several
        // windows it can name a later reset than the limited window's, which
        // at worst picks the wrong one of two walled accounts to redeem.
        //
        // The response does carry a top-level `rate_limit_reached_type`, which
        // may say which window is limited, but its values have never been
        // captured here (it is logged only as an unread key name), so reading
        // it would mean guessing its vocabulary.
        //
        // A reset that does not parse is treated as unstated rather than guessed.
        let mut limit_window_without_reset = false;
        let wall_lifts_at = crate::model::windows(usage)
            .filter(|_| at_wall)
            .filter_map(|window| {
                let reset = window
                    .resets_at
                    .as_deref()
                    .and_then(|resets_at| DateTime::parse_from_rfc3339(resets_at).ok());
                limit_window_without_reset |= window.used_percent >= 100.0 && reset.is_none();
                reset.map(|resets_at| resets_at.with_timezone(&Utc))
            })
            .max();
        Self {
            any_used_floor: raw_percents
                .iter()
                .any(|percent| *percent >= USED_FLOOR_PERCENT),
            at_wall,
            wall_clear: limit_reached == Some(false),
            limit_window_without_reset,
            raw_percents,
            wall_lifts_at,
        }
    }

    pub(crate) fn at_wall_or_full(&self) -> bool {
        self.at_wall || self.raw_percents.iter().any(|percent| *percent >= 100.0)
    }

    /// Clear of the wall by a margin: the upstream affirmed the limit is not
    /// reached AND every window is below [`RELAX_CEILING_PERCENT`].
    ///
    /// Used only to decide whether output may be relaxed, never whether a
    /// banked reset is spent. The percent stays in here on purpose: relaxing
    /// publishes zero, and `limit_reached: false` beside a window at 99% is an
    /// account a consumer should see as nearly spent, not idle.
    pub fn below_wall(&self) -> bool {
        self.wall_clear
            && !self.at_wall
            && self
                .raw_percents
                .iter()
                .all(|percent| *percent < RELAX_CEILING_PERCENT)
    }
}

/// Only limited windows hold up a natural reset. If one has no usable reset
/// time, a later reset on another window cannot prove how long the wall lasts.
pub(crate) fn account_wall_redemption_lift(
    usage: &Usage,
    reported_saved_resets: u64,
) -> Option<DateTime<Utc>> {
    if reported_saved_resets == 0 {
        return None;
    }
    let mut latest = None;
    for window in crate::model::windows(usage).filter(|window| window.used_percent >= 100.0) {
        let reset = DateTime::parse_from_rfc3339(window.resets_at.as_deref()?)
            .ok()?
            .with_timezone(&Utc);
        latest = latest.max(Some(reset));
    }
    latest
}

fn qualifying_account_wall_lift(
    lift: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    min_reset_secs: u64,
) -> Option<DateTime<Utc>> {
    lift.filter(|lift| {
        min_reset_secs > 0
            && u64::try_from(lift.signed_duration_since(now).num_seconds())
                .is_ok_and(|secs| secs >= min_reset_secs)
    })
}

/// Inputs to the pure reset-trigger truth table.
#[derive(Debug, Clone)]
pub struct TriggerInput {
    pub armed: bool,
    pub now: DateTime<Utc>,
    pub earliest_expiry: Option<DateTime<Utc>>,
    pub auto_use_resets_secs: u64,
    pub any_used_floor: bool,
    pub at_wall: bool,
    pub pending: bool,
    pub spend_bound_allows: bool,
    pub before_post_cutoff: bool,
    /// A sibling has room or lacks a fresh reading proving it is walled.
    pub sibling_has_headroom: bool,
    /// The opt-in policy allows this account to redeem even if a sibling may
    /// have room: it reports a saved reset and its own wall lasts long enough.
    pub account_wall_redemption_allowed: bool,
    /// Another walled account redeems instead: either it is the chosen
    /// candidate (its wall lifts later), or it redeemed recently and has not
    /// been read since. Suppresses the exhaustion trigger only.
    pub exhaustion_deferred: bool,
}

/// Individual trigger reasons and the fully fenced fire decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggerDecision {
    pub expiry_trigger: bool,
    pub exhaustion_trigger: bool,
    pub fire: bool,
}

pub fn evaluate_trigger(input: &TriggerInput) -> TriggerDecision {
    let expiry_trigger = input.any_used_floor
        && input.earliest_expiry.is_some_and(|expiry| {
            expiry.signed_duration_since(input.now).num_seconds()
                <= input.auto_use_resets_secs.min(i64::MAX as u64) as i64
        });
    // AN EXHAUSTED ACCOUNT IS NOT AN EXHAUSTED OPERATOR. Hitting the wall on one
    // account while another still has room means work can continue on the other;
    // spending a banked reset then buys capacity nobody needed yet, and the credit
    // is gone. Observed 2026-09-20: one account at 100% with three days to its
    // natural reset, the other near 40%, and a credit that landed on the walled
    // account was consumed within one tick.
    //
    // THE EXPIRY TRIGGER IS DELIBERATELY NOT GATED. A credit about to lapse is
    // lost whether or not anyone needs capacity, so use-it-or-lose-it stands on
    // its own.
    //
    // By default exhaustion requires fresh usage readings showing every enumerated sibling
    // at its quota limit, by the same definition as this account's own wall:
    // the upstream reports the limit reached. A sibling at 99% that is not
    // reported as reached still has room, and so does one whose reading says
    // nothing either way. An unreadable sibling may have room too. The opt-in
    // account-wall policy lets a host that needs capacity on every account
    // spend instead of waiting for an account's own distant reset.
    //
    // ONE ACCOUNT AT A TIME, AND THE RIGHT ONE. When several accounts are walled
    // together, `exhaustion_deferred` holds back all but the account whose wall
    // lifts latest, and holds everyone back for a while after any account
    // redeems -- see `ResetCoordinator::process_tick_with_timeout`. The expiry
    // trigger ignores that too, for the same use-it-or-lose-it reason.
    let exhaustion_trigger = input.at_wall
        && (!input.sibling_has_headroom || input.account_wall_redemption_allowed)
        && !input.exhaustion_deferred;
    let fire = input.armed
        && (expiry_trigger || exhaustion_trigger)
        && !input.pending
        && input.spend_bound_allows
        && input.before_post_cutoff;
    TriggerDecision {
        expiry_trigger,
        exhaustion_trigger,
        fire,
    }
}

/// Only a fresh, below-wall, mutation-free, journal-clean tick may relax output.
pub fn reporting_eligible(
    armed: bool,
    facts: &UsageFacts,
    consume_attempted: bool,
    pending: bool,
    journal_ok: bool,
) -> bool {
    armed && facts.below_wall() && !consume_attempted && !pending && journal_ok
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsumeOutcome {
    Reset,
    NothingToReset,
    NoCredit,
    AlreadyRedeemed,
}

impl ConsumeOutcome {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::NothingToReset => "nothing_to_reset",
            Self::NoCredit => "no_credit",
            Self::AlreadyRedeemed => "already_redeemed",
        }
    }
}

#[derive(Debug, Deserialize)]
struct ConsumeResponse {
    code: String,
}

pub fn normalize_consume_response(body: &[u8]) -> Result<ConsumeOutcome, FetchError> {
    let response: ConsumeResponse = serde_json::from_slice(body)
        .map_err(|error| FetchError::Decode(format!("consume response not decodable: {error}")))?;
    match response.code.as_str() {
        "reset" => Ok(ConsumeOutcome::Reset),
        "nothing_to_reset" => Ok(ConsumeOutcome::NothingToReset),
        "no_credit" => Ok(ConsumeOutcome::NoCredit),
        "already_redeemed" => Ok(ConsumeOutcome::AlreadyRedeemed),
        code => Err(FetchError::Decode(format!(
            "consume response has unknown code {code:?}"
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalStatus {
    Pending,
    Resolved,
    Abandoned,
}

/// Durable record for one logical redemption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedemptionRecord {
    pub account_id: String,
    /// The person within `account_id` this Codex redemption was for, when the
    /// account is a ChatGPT workspace split into seats. Absent in records
    /// written before seats existed and for a merged workspace; such a record
    /// is the merged form of its account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_id: Option<String>,
    pub redeem_request_id: String,
    pub created_at: String,
    #[serde(default)]
    pub last_attempt_at: Option<String>,
    #[serde(default)]
    pub attempt_count: u32,
    pub status: JournalStatus,
    pub outcome: Option<ConsumeOutcome>,
    /// The first decision time; absent in older journals and pending records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    /// Client ids must remain replayable after the automatic retention horizon.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub manual: bool,
    /// The provider whose saved reset this redemption spends. Records written
    /// before Claude redemptions existed carry none and are Codex's, and a
    /// Codex record still omits it, so a journal holding only Codex records
    /// keeps its bytes and an older module reads it as before.
    #[serde(default = "codex_provider", skip_serializing_if = "is_codex_provider")]
    pub provider: String,
    /// The selector of the pending Codex request, if it named a credit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    codex_credit_id: Option<String>,
    /// Needed only while a Claude POST may have landed without a reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claude_grant_id: Option<ClaudeGrantId>,
    /// Claude decided against the latest attempt, so it spent nothing. A new
    /// attempt clears this, because its reply can be lost again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    claude_declined: bool,
    /// Later presses that resumed this request instead of starting a spend.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    reply_request_ids: Vec<String>,
    /// Why insula made this use itself, as [`crate::saved_resets::Why`] spells
    /// it. Absent for a manual use and for one of the older settings. An older
    /// insula ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    automatic: Option<String>,
}

mod automatic;
pub(crate) use automatic::SendError;

const CODEX_PROVIDER: &str = "codex";
const CLAUDE_PROVIDER: &str = crate::anthropic::PROVIDER_NAME;

/// Separates a validated Codex account from its person in a coordinator key.
/// Neither identifier can contain the space that starts the separator.
const SEAT_PERSON_SEPARATOR: &str = " person=";

/// The key the reset coordinator and the redemption journal use for one Codex
/// seat: the account alone for a merged workspace (exactly the key used before
/// seats existed), or the account and the person for one seat of a split
/// workspace. Every per-account rule (the spend bound, sibling headroom, the
/// cross-account fence, request-id replay) keys on this.
pub fn seat_key(account_id: &str, person_id: Option<&str>) -> String {
    match person_id {
        Some(person) => format!("{account_id}{SEAT_PERSON_SEPARATOR}{person}"),
        None => account_id.to_string(),
    }
}

/// The account and person a [`seat_key`] was built from.
fn split_seat_key(key: &str) -> (&str, Option<&str>) {
    match key.rsplit_once(SEAT_PERSON_SEPARATOR) {
        Some((account, person)) if !person.is_empty() && !person.contains(' ') => {
            (account, Some(person))
        }
        _ => (key, None),
    }
}

/// The account and person a new Codex journal record is written with.
/// Another provider's accounts are never seats, so their key is stored whole.
fn record_identity(provider: &str, key: &str) -> (String, Option<String>) {
    if is_codex_provider(provider) {
        let (account, person) = split_seat_key(key);
        (account.to_owned(), person.map(str::to_owned))
    } else {
        (key.to_owned(), None)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClaudeGrantId(String);

impl std::fmt::Debug for ClaudeGrantId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

fn codex_provider() -> String {
    CODEX_PROVIDER.to_string()
}

fn is_codex_provider(provider: &str) -> bool {
    provider == CODEX_PROVIDER
}

impl RedemptionRecord {
    /// The automatic Codex policy (pending ids, the cross-account fence and the
    /// provider-wide floor) reads Codex records only: another provider's
    /// redemption says nothing about Codex accounts.
    fn is_codex(&self) -> bool {
        is_codex_provider(&self.provider)
    }

    fn is_for(&self, provider: &str, key: &str) -> bool {
        if self.provider != provider || self.has_ambiguous_codex_account() {
            return false;
        }
        let (account, person) = if self.is_codex() {
            split_seat_key(key)
        } else {
            (key, None)
        };
        self.account_id == account && self.person_id.as_deref() == person
    }

    fn has_ambiguous_codex_account(&self) -> bool {
        self.is_codex() && crate::codex::account_id_has_ascii_whitespace(&self.account_id)
    }

    /// The coordinator key this record belongs to (see [`seat_key`]).
    fn seat_key(&self) -> String {
        seat_key(&self.account_id, self.person_id.as_deref())
    }

    /// Whether this record holds back a spend for `key` under the 30-minute
    /// spend bound.
    ///
    /// A merged-row request may have used any seat's sign-in, so it counts
    /// against every seat of its account. A seat's request also counts against
    /// the merged row. Both apply even if the request is still pending: the
    /// provider may already have accepted it. Only [`Self::is_for`] may match
    /// a record for request-id reuse.
    ///
    /// The vault names a Claude login by its account alone or by
    /// `<account>:<organization>`, and can change from one to the other. A name
    /// without the organization counts for every organization of the account.
    fn spend_bound_covers(&self, provider: &str, key: &str) -> bool {
        if self.provider != provider {
            return false;
        }
        if provider == CLAUDE_PROVIDER {
            let parts = |id| str::split_once(id, ':').map_or((id, None), |(a, o)| (a, Some(o)));
            let ((recorded, recorded_in), (requested, requested_in)) =
                (parts(self.account_id.as_str()), parts(key));
            return recorded == requested
                && (recorded_in.is_none()
                    || requested_in.is_none()
                    || recorded_in == requested_in);
        }
        if !is_codex_provider(provider) {
            return self.account_id == key;
        }
        let (account, person) = split_seat_key(key);
        // A malformed legacy account never replays, but still binds its whole
        // stored account. Do not reinterpret it as a different account's seat.
        self.account_id == account
            && (self.has_ambiguous_codex_account()
                || match (self.person_id.as_deref(), person) {
                    (Some(recorded), Some(requested)) => recorded == requested,
                    _ => true,
                })
    }

    fn answers(&self, request_id: &str) -> bool {
        self.request_ids().any(|id| id == request_id)
    }

    /// The id that was sent, and those of later presses that it answers.
    fn request_ids(&self) -> impl Iterator<Item = &str> {
        std::iter::once(&self.redeem_request_id)
            .chain(&self.reply_request_ids)
            .map(String::as_str)
    }

    fn outcome(&self) -> Result<(ConsumeOutcome, DateTime<Utc>), JournalError> {
        Ok((
            self.outcome
                .ok_or_else(|| JournalError::new("resolved redemption has no outcome"))?,
            parse_record_resolved_time(self)?,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManualReservation {
    Pending {
        request_id: String,
        grant: Option<ClaudeGrantId>,
        credit_id: Option<String>,
    },
    Resolved(ConsumeOutcome, DateTime<Utc>),
    RecentlyReset(DateTime<Utc>),
    NothingToReset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SavedResetError {
    UnsupportedProvider,
    UnknownAccount,
    /// The account is a workspace published one row per person, and the
    /// request didn't say which person's saved reset to spend.
    PersonRequired,
    RecentlyReset(DateTime<Utc>),
    ProviderRefused(String),
    ProviderUnavailable(String),
    /// The request named something this provider cannot spend, such as a
    /// missing or unknown saved-reset kind.
    InvalidRequest(String),
    /// The provider refused because the account redeemed recently, and said
    /// until when if it said so.
    ProviderCooldown(Option<DateTime<Utc>>),
    /// The provider answered with a decided refusal: its result word and, if
    /// it gave one, its reason code. Both are bounded vocabulary words.
    ProviderDeclined {
        result: String,
        reason: Option<String>,
    },
}

#[derive(Debug)]
pub struct SavedResetResult {
    /// Success carries the outcome and its original decision time.
    pub result: Result<(ConsumeOutcome, DateTime<Utc>), SavedResetError>,
    pub consume_attempted: bool,
}

impl SavedResetResult {
    pub fn before_post(error: SavedResetError) -> Self {
        Self {
            result: Err(error),
            consume_attempted: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalError(String);

impl JournalError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for JournalError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountJournalState {
    pub pending_id: Option<String>,
    pub spend_bound_allows: bool,
    /// Redemptions by OTHER accounts, pending or resolved, inside
    /// [`CROSS_ACCOUNT_BOUND_SECS`], newest first.
    pub recent_elsewhere: Vec<RecentRedemption>,
}

/// One account's redemption as the journal last recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentRedemption {
    pub account_id: String,
    /// The record's latest time: its last attempt, or its creation.
    pub at: DateTime<Utc>,
    /// Resolved, and for an account whose later reading can be trusted to
    /// release the cross-account fence.
    pub resolved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reservation {
    New(String),
    ExistingPending(String),
    SpendBound,
    /// Refused by [`PROVIDER_REDEMPTION_FLOOR_SECS`]: some account redeemed
    /// too recently. Carries that redemption so the refusal can name it.
    ProviderFloor(RecentRedemption),
    NoAction,
}

/// What the journal allows an automatic Claude use to send; see
/// [`ResetCoordinator::claude_spend_fence`].
pub(crate) enum ClaudeSpendFence {
    /// A request for this use may be sent, under this id.
    Open { request_id: String },
    /// Inside the 30-minute bound of an earlier request.
    Recent,
    /// Inside the bound of a request for this same use that Claude answered
    /// with `not_limited`.
    LimitNotReached,
    /// This use already has its final answer.
    Answered,
    /// An earlier request is not finished: Claude has not decided it, or it
    /// declined this same grant. Only that request may be sent, under its own
    /// id.
    Unfinished {
        request_id: String,
        grant_id: String,
    },
}

/// Filesystem-local redemption journal. Callers serialize load/modify/save
/// operations; each save itself is atomic temp-file + rename.
#[derive(Debug, Clone)]
pub struct RedemptionJournal {
    path: PathBuf,
    #[cfg(any(test, feature = "test-hooks"))]
    resolution_time: Option<DateTime<Utc>>,
}

impl RedemptionJournal {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            #[cfg(any(test, feature = "test-hooks"))]
            resolution_time: None,
        }
    }

    /// Pin the resolution clock for deterministic journal and served-byte tests.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn with_resolution_time(mut self, at: DateTime<Utc>) -> Self {
        self.resolution_time = Some(at);
        self
    }

    /// The journal at its environment-resolved location, migrating if needed.
    ///
    /// THE MIGRATION LIVES HERE AND NOWHERE ELSE, and that placement is the
    /// whole safety property rather than a detail. It was briefly in
    /// `probe_atomic_write`, which every coordinator runs -- including the ones
    /// tests build over temporary directories. A test journal is empty, the
    /// legacy path resolves from the real environment whatever the journal's own
    /// path is, and the adoption is defined as "current empty, legacy populated":
    /// so `cargo test` adopted this developer's real redemption records into a
    /// scratch file and deleted the original. Observed 2026-08-20, and the
    /// records happened to be resolved and past retention, so nothing was owed.
    /// On a host with a pending record it would have destroyed a live fence
    /// against spending real money twice.
    ///
    /// Only a journal that ASKED THE ENVIRONMENT where to live has any business
    /// reading the environment's previous answer.
    pub fn from_env() -> Result<Self, JournalError> {
        Self::from_env_source(&cortexkit_paths::SystemEnv, cfg!(windows))
    }

    fn from_env_source(
        env: &impl cortexkit_paths::EnvSource,
        windows: bool,
    ) -> Result<Self, JournalError> {
        let journal = Self::new(journal_path_from(env, windows)?);
        for legacy in legacy_journal_paths(env, windows)? {
            journal.adopt_from(&legacy).map_err(|error| {
                eprintln!(
                    "{LOG_TAG} codex reset journal: adoption from {} into {} refused: {error}",
                    legacy.display(),
                    journal.path.display()
                );
                error
            })?;
        }
        Ok(journal)
    }

    #[cfg(test)]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub fn records(&self) -> Result<Vec<RedemptionRecord>, JournalError> {
        self.load()
    }

    /// Prove, when the coordinator is built (on the first refresher turn that
    /// finds resets armed), that this journal can be written, and say where it
    /// is.
    ///
    /// The path is announced because a relocated journal is otherwise
    /// indistinguishable from a fresh one: a missing file reads as an empty
    /// history, so the module starts clean and looks healthy while every
    /// pending record at the previous location is unfenced. `CK_QUOTA_STATE_DIR`
    /// moves this directory ahead of both XDG_STATE_HOME and the default, so
    /// the difference between "no redemptions yet" and "the history is
    /// somewhere else" is invisible in every other surface -- the wire, health,
    /// and the journal's own contents all look identical.
    ///
    /// One line when the journal is first used rather than a check, because
    /// there is nothing to check against: a first run on a new host is
    /// legitimately empty, and no stored marker can distinguish it from a moved
    /// directory without becoming the state it is trying to verify. Printing
    /// the resolved path lets an operator compare it against the one they
    /// expect, which is the only comparison that can be made from outside.
    /// Take over a journal left at the pre-rename location.
    ///
    /// Does nothing unless the current path holds NO records while the legacy
    /// path holds some. That condition is the whole safety argument: it cannot
    /// overwrite a live journal, and re-running after a successful adoption is a
    /// no-op because the legacy file is gone.
    ///
    /// VERIFIED BY CONTENTS, NOT BY EXISTENCE. The legacy file is removed only
    /// after the new one has been read back and found to hold the same records.
    /// A move that "succeeds" while writing nothing is exactly the failure this
    /// migration exists to avoid, and existence cannot tell the two apart.
    ///
    /// On any failure the legacy file is LEFT IN PLACE and the error announced:
    /// losing a pending record costs real money, a stale copy costs a confused
    /// reader, and the next startup retries.
    ///
    /// Takes the legacy path explicitly so it can be driven with real files
    /// rather than by mutating process env, which races every other test in the
    /// binary. Its only caller is `from_env`.
    fn adopt_from(&self, legacy: &Path) -> Result<(), JournalError> {
        if legacy == self.path || !legacy.exists() {
            return Ok(());
        }
        // AN UNREADABLE CURRENT JOURNAL MUST NOT READ AS AN EMPTY ONE. This was
        // `self.load().unwrap_or_default()`, so a corrupt or unreadable file at
        // the new path became an empty record set -- which falls through to the
        // adoption below and OVERWRITES it with the legacy contents via `save`.
        // A failed reading is not evidence that there is nothing to lose, and
        // this is the double-spend fence for irreversible credit redemptions:
        // pending records are what stop a reused request id being spent twice.
        //
        // Same defect CEREBELLUM found in their session reader, where a failed
        // lookup filled an OS error code with 0: a reading that was never taken
        // must not become a value that authorises an action.
        let current = self.load().map_err(|error| {
            JournalError::new(format!(
                "{} exists and {} could not be read ({error}), so adoption was refused \
                 rather than risk overwriting records that may still be pending",
                legacy.display(),
                self.path.display()
            ))
        })?;
        if !current.is_empty() {
            // The current journal is authoritative. Leave the legacy file rather
            // than deleting it: this is the downgrade-then-upgrade case, and its
            // records may not all be in the new file.
            eprintln!(
                "{LOG_TAG} codex reset journal: {} also exists and was NOT adopted, because {} already holds records",
                legacy.display(),
                self.path.display()
            );
            return Ok(());
        }

        let carried = Self::new(legacy.to_path_buf()).load()?;
        if carried.is_empty() {
            // Nothing to carry. Remove the husk so the next reader is not sent
            // to a second location for no reason.
            let _ = std::fs::remove_file(legacy);
            return Ok(());
        }

        self.save(&carried)?;
        self.verify_adoption(legacy, &carried)?;
        std::fs::remove_file(legacy).map_err(|error| {
            JournalError::new(format!(
                "adopted {} record(s) into {} but could not remove the legacy journal: {error}",
                carried.len(),
                self.path.display()
            ))
        })?;
        eprintln!(
            "{LOG_TAG} codex reset journal: adopted {} record(s) from {}",
            carried.len(),
            legacy.display()
        );
        Ok(())
    }

    /// Removing the source is safe only after every record survived readback.
    fn verify_adoption(
        &self,
        legacy: &Path,
        carried: &[RedemptionRecord],
    ) -> Result<(), JournalError> {
        let verified = self.load().and_then(|readback| {
            if readback == carried {
                Ok(())
            } else {
                Err(JournalError::new(
                    "journal readback differs from the source records",
                ))
            }
        });
        verified.map_err(|error| {
            let message = format!(
                "adopting {} into {} refused: {error}; both journals are left in place",
                legacy.display(),
                self.path.display()
            );
            eprintln!("{LOG_TAG} codex reset journal: {message}");
            JournalError::new(message)
        })
    }

    fn probe_atomic_write(&self) -> Result<(), JournalError> {
        let records = self.load()?;
        eprintln!(
            "{LOG_TAG} codex reset journal: {} ({} record(s))",
            self.path.display(),
            records.len()
        );
        self.save(&records)
    }

    /// Report the spend bound and the exact seat's pending id. Pending ids are
    /// never abandoned automatically: even an old record remains the only id
    /// for its logical redemption until the server supplies a resolvable outcome.
    pub fn inspect_account(
        &self,
        account_id: &str,
        now: DateTime<Utc>,
    ) -> Result<AccountJournalState, JournalError> {
        let mut records = self.load()?;
        if prune_records(&mut records, now)? > 0 {
            self.save(&records)?;
        }
        let pending = records.iter().find(|record| {
            record.is_for(CODEX_PROVIDER, account_id) && record.status == JournalStatus::Pending
        });
        if let Some(record) = pending {
            let latest = parse_record_latest_time(record)?;
            if now.signed_duration_since(latest).num_seconds() > PENDING_OLD_AFTER_SECS {
                eprintln!(
                    "{LOG_TAG} codex reset journal pending-old account_id={} redeem_request_id={} attempt_count={}",
                    account_id, record.redeem_request_id, record.attempt_count
                );
            }
        }
        let pending_id = pending.map(|record| record.redeem_request_id.clone());
        // OUTCOME-BLIND ON PURPOSE. Any resolved redemption starts the cooldown,
        // including `nothing_to_reset` and `no_credit`, which burn no credit at
        // all. That reads like a bug -- why should a no-op block a real spend? --
        // and the "fix" would remove the only rate limit on a mutation endpoint.
        //
        // The cooldown is a SPEND-RATE fence, not a credit ledger. Its job is to
        // bound how fast this module can hit consume when something upstream of
        // it is wrong, and a trigger misfiring in a loop produces exactly the
        // no-op outcomes that an outcome-aware version would stop counting. The
        // failure it prevents is hammering, which needs no credit to be spent.
        //
        // The cost of keeping it blind is small and self-limiting: a no-op means
        // the server just said nothing needed resetting, so an account that
        // becomes genuinely walled inside the next half hour waits at most that
        // long. The cost of the tidy version is unbounded.
        let spend_bound_allows =
            recent_spend_bound_at(&records, CODEX_PROVIDER, account_id, now)?.is_none();
        // The cross-account fence. Any record counts, pending or resolved and
        // whatever its outcome, for the reason the spend bound above is
        // outcome-blind; and a record dated in the future counts too, so a
        // clock step backwards cannot open it.
        let mut recent_elsewhere = Vec::new();
        for record in records
            .iter()
            .filter(|record| record.is_codex() && !record.is_for(CODEX_PROVIDER, account_id))
        {
            let at = parse_record_latest_time(record)?;
            if now.signed_duration_since(at).num_seconds() < CROSS_ACCOUNT_BOUND_SECS {
                recent_elsewhere.push(RecentRedemption {
                    account_id: record.seat_key(),
                    at,
                    // A malformed legacy account can spell another account's
                    // seat key, so a reading under that key is no proof about
                    // the account that redeemed. It fences for the whole bound.
                    resolved: record.status == JournalStatus::Resolved
                        && !record.has_ambiguous_codex_account(),
                });
            }
        }
        recent_elsewhere.sort_by_key(|redemption| std::cmp::Reverse(redemption.at));
        Ok(AccountJournalState {
            pending_id,
            spend_bound_allows,
            recent_elsewhere,
        })
    }

    /// Reserve a request id durably before network mutation. An existing pending
    /// id can only be reused after the account's spend bound permits a POST.
    pub fn reserve(
        &self,
        account_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Reservation, JournalError> {
        self.reserve_with_credit(account_id, now, None)
    }

    fn reserve_with_credit(
        &self,
        account_id: &str,
        now: DateTime<Utc>,
        credit_id: Option<&str>,
    ) -> Result<Reservation, JournalError> {
        let state = self.inspect_account(account_id, now)?;
        if !state.spend_bound_allows {
            return Ok(Reservation::SpendBound);
        }
        if let Some(id) = state.pending_id {
            return Ok(Reservation::ExistingPending(id));
        }

        let mut records = self.load()?;
        // THE AUTOMATION'S PROVIDER-WIDE FLOOR, checked here because every
        // automatic redemption passes this point before its POST, whatever the
        // trigger policy decided. Manual reservations bypass this floor but
        // still count in the records below. Written against the raw records
        // rather than reusing `recent_elsewhere` or anything else the policy
        // reads: a bug shared with the cross-account fence would open both at
        // once, and this exists to hold when that fence does not.
        //
        // Every account counts, pending or resolved. Checked after the pending
        // case above on purpose: retrying a pending id is the SAME redemption
        // (the server is idempotent on it), and refusing it would leave the
        // record unresolved. Refused before anything is written, so a refusal
        // leaves no pending record behind.
        let mut last_redemption: Option<RecentRedemption> = None;
        for record in records.iter().filter(|record| record.is_codex()) {
            let at = parse_record_latest_time(record)?;
            let inside_floor =
                now.signed_duration_since(at).num_seconds() < PROVIDER_REDEMPTION_FLOOR_SECS;
            if inside_floor && last_redemption.as_ref().is_none_or(|last| at > last.at) {
                last_redemption = Some(RecentRedemption {
                    account_id: record.seat_key(),
                    at,
                    resolved: record.status == JournalStatus::Resolved,
                });
            }
        }
        if let Some(last) = last_redemption {
            return Ok(Reservation::ProviderFloor(last));
        }

        let id = Uuid::new_v4().to_string();
        let (record_account, record_person) = record_identity(CODEX_PROVIDER, account_id);
        records.push(RedemptionRecord {
            account_id: record_account,
            person_id: record_person,
            redeem_request_id: id.clone(),
            created_at: now.to_rfc3339(),
            last_attempt_at: None,
            attempt_count: 0,
            status: JournalStatus::Pending,
            outcome: None,
            resolved_at: None,
            manual: false,
            provider: codex_provider(),
            codex_credit_id: credit_id.filter(|id| !id.is_empty()).map(str::to_owned),
            claude_grant_id: None,
            claude_declined: false,
            reply_request_ids: Vec::new(),
            automatic: None,
        });
        self.save(&records)?;
        eprintln!(
            "{LOG_TAG} codex reset journal reserve account_id={account_id} redeem_request_id={id}"
        );
        Ok(Reservation::New(id))
    }

    /// Manual intent bypasses automation's sibling-headroom policy and
    /// provider-wide ten-minute floor, but still obeys the account's durable
    /// thirty-minute spend bound and reuses the supplied request id on retry.
    pub fn reserve_manual(
        &self,
        account_id: &str,
        request_id: &str,
        now: DateTime<Utc>,
    ) -> Result<ManualReservation, JournalError> {
        self.reserve_manual_for(CODEX_PROVIDER, account_id, request_id, now)
    }

    /// [`Self::reserve_manual`] for `provider`'s account. The spend bound and
    /// the request-id replay are per provider and account: a Claude account and
    /// a Codex account never share either.
    pub fn reserve_manual_for(
        &self,
        provider: &str,
        account_id: &str,
        request_id: &str,
        now: DateTime<Utc>,
    ) -> Result<ManualReservation, JournalError> {
        self.reserve_manual_with_grant(provider, account_id, request_id, now, None)
    }

    pub(crate) fn reserve_manual_with_grant(
        &self,
        provider: &str,
        account_id: &str,
        request_id: &str,
        now: DateTime<Utc>,
        grant: Option<&str>,
    ) -> Result<ManualReservation, JournalError> {
        let mut records = self.load()?;
        loop {
            let matching = records.iter().position(|record| {
                record.is_for(provider, account_id) && record.answers(request_id)
            });
            if let Some(index) = matching {
                let record = &mut records[index];
                if record.status == JournalStatus::Resolved {
                    let (outcome, at) = record.outcome()?;
                    if !record.manual {
                        record.manual = true;
                        self.save(&records)?;
                    }
                    return Ok(ManualReservation::Resolved(outcome, at));
                }
                if record.status == JournalStatus::Abandoned {
                    return Err(JournalError::new(
                        "the original Claude grant is unavailable",
                    ));
                }
            }
            if let Some(at) = recent_spend_bound_at(&records, provider, account_id, now)? {
                return Ok(ManualReservation::RecentlyReset(at));
            }
            let pending = matching.or_else(|| {
                records.iter().position(|record| {
                    record.is_for(provider, account_id) && record.status == JournalStatus::Pending
                })
            });
            let Some(index) = pending else { break };
            let record = &mut records[index];
            let at = parse_record_latest_time(record)?;
            let recent = inside_spend_bound(at, now);
            if provider == CLAUDE_PROVIDER && record.claude_grant_id.is_none() {
                // An older journal cannot tell which grant was on the POST. Do
                // not attach the id to a different grant, even after the bound.
                if recent {
                    return Err(JournalError::new(
                        "the original Claude grant is unavailable",
                    ));
                }
                record.status = JournalStatus::Abandoned;
                let old_id = record.redeem_request_id.clone();
                self.save(&records)?;
                eprintln!("{LOG_TAG} {provider} reset journal abandoned account_id={account_id} redeem_request_id={old_id}: original grant unavailable");
                if matching.is_some() {
                    return Err(JournalError::new(
                        "the original Claude grant is unavailable",
                    ));
                }
                continue;
            }
            if matching.is_none() && recent {
                return Ok(ManualReservation::RecentlyReset(at));
            }
            // A declined request has nothing left to finish. Resuming it would
            // send its old grant for every later press, and a grant that has
            // ended would keep the account from ever spending another one.
            if matching.is_none()
                && record.claude_declined
                && record.claude_grant_id.as_ref().map(|id| id.0.as_str()) != grant
            {
                record.status = JournalStatus::Abandoned;
                record.claude_grant_id = None;
                let old_id = record.redeem_request_id.clone();
                self.save(&records)?;
                eprintln!("{LOG_TAG} {provider} reset journal abandoned account_id={account_id} redeem_request_id={old_id}: declined by the provider");
                continue;
            }
            // A fresh press can finish an older pending request, but it never
            // sends a second provider id. Persist the link before the POST so
            // either client id can replay the first answer after a restart.
            // The original id also keeps its original credit or grant selector.
            if matching.is_none() {
                record.reply_request_ids.push(request_id.to_owned());
            }
            record.manual = true;
            let reservation = ManualReservation::Pending {
                request_id: record.redeem_request_id.clone(),
                grant: record.claude_grant_id.clone(),
                credit_id: record.codex_credit_id.clone(),
            };
            self.save(&records)?;
            return Ok(reservation);
        }
        let claude_grant_id = if provider == CLAUDE_PROVIDER {
            let Some(grant) = grant else {
                return Ok(ManualReservation::NothingToReset);
            };
            Some(ClaudeGrantId(grant.to_owned()))
        } else {
            None
        };
        let (record_account, record_person) = record_identity(provider, account_id);
        records.push(RedemptionRecord {
            account_id: record_account,
            person_id: record_person,
            redeem_request_id: request_id.to_owned(),
            created_at: now.to_rfc3339(),
            last_attempt_at: None,
            attempt_count: 0,
            status: JournalStatus::Pending,
            outcome: None,
            resolved_at: None,
            manual: true,
            provider: provider.to_owned(),
            codex_credit_id: None,
            claude_grant_id: claude_grant_id.clone(),
            claude_declined: false,
            reply_request_ids: Vec::new(),
            automatic: None,
        });
        self.save(&records)?;
        Ok(ManualReservation::Pending {
            request_id: request_id.to_owned(),
            grant: claude_grant_id,
            credit_id: None,
        })
    }

    /// Persist attempt metadata immediately before sending a consume POST.
    pub fn record_attempt(
        &self,
        account_id: &str,
        redeem_request_id: &str,
        attempted_at: DateTime<Utc>,
    ) -> Result<(), JournalError> {
        self.record_attempt_for(CODEX_PROVIDER, account_id, redeem_request_id, attempted_at)
    }

    /// [`Self::record_attempt`] for `provider`'s account.
    pub fn record_attempt_for(
        &self,
        provider: &str,
        account_id: &str,
        redeem_request_id: &str,
        attempted_at: DateTime<Utc>,
    ) -> Result<(), JournalError> {
        self.record_attempt_returning_credit_id(
            provider,
            account_id,
            redeem_request_id,
            attempted_at,
        )
        .map(|_| ())
    }

    fn record_attempt_returning_credit_id(
        &self,
        provider: &str,
        account_id: &str,
        redeem_request_id: &str,
        attempted_at: DateTime<Utc>,
    ) -> Result<Option<String>, JournalError> {
        let mut records = self.load()?;
        if recent_resolved_at(&records, provider, account_id, attempted_at)?.is_some() {
            return Err(JournalError::new(
                "account is inside the saved-reset spend bound",
            ));
        }
        let record = records
            .iter_mut()
            .find(|record| {
                record.is_for(provider, account_id)
                    && record.redeem_request_id == redeem_request_id
                    && record.status == JournalStatus::Pending
            })
            .ok_or_else(|| {
                JournalError::new(format!(
                    "pending redemption not found for account {account_id} id {redeem_request_id}"
                ))
            })?;
        record.last_attempt_at = Some(attempted_at.to_rfc3339());
        record.attempt_count = record.attempt_count.saturating_add(1);
        record.claude_declined = false;
        let attempt_count = record.attempt_count;
        let credit_id = record.codex_credit_id.clone();
        self.save(&records)?;
        eprintln!(
            "{LOG_TAG} {provider} reset journal attempt account_id={account_id} redeem_request_id={redeem_request_id} attempt_count={attempt_count}"
        );
        Ok(credit_id)
    }

    /// Note that the provider decided against the latest attempt of a pending
    /// request, so a later press for another grant need not resume it.
    fn mark_declined(
        &self,
        provider: &str,
        account_id: &str,
        redeem_request_id: &str,
    ) -> Result<(), JournalError> {
        let mut records = self.load()?;
        let Some(record) = records.iter_mut().find(|record| {
            record.is_for(provider, account_id)
                && record.redeem_request_id == redeem_request_id
                && record.status == JournalStatus::Pending
        }) else {
            return Ok(());
        };
        record.claude_declined = true;
        self.save(&records)
    }

    pub fn resolve(
        &self,
        account_id: &str,
        redeem_request_id: &str,
        outcome: ConsumeOutcome,
    ) -> Result<(), JournalError> {
        self.resolve_for(CODEX_PROVIDER, account_id, redeem_request_id, outcome)
            .map(|_| ())
    }

    /// [`Self::resolve`] for `provider`'s account.
    pub fn resolve_for(
        &self,
        provider: &str,
        account_id: &str,
        redeem_request_id: &str,
        outcome: ConsumeOutcome,
    ) -> Result<DateTime<Utc>, JournalError> {
        let mut records = self.load()?;
        let record = records
            .iter_mut()
            .find(|record| {
                record.is_for(provider, account_id)
                    && record.redeem_request_id == redeem_request_id
                    && record.status == JournalStatus::Pending
            })
            .ok_or_else(|| {
                JournalError::new(format!(
                    "pending redemption not found for account {account_id} id {redeem_request_id}"
                ))
            })?;
        record.status = JournalStatus::Resolved;
        record.outcome = Some(outcome);
        record.codex_credit_id = None;
        record.claude_grant_id = None;
        let resolved_at = Utc::now();
        #[cfg(any(test, feature = "test-hooks"))]
        let resolved_at = self.resolution_time.unwrap_or(resolved_at);
        record.resolved_at = Some(resolved_at.to_rfc3339());
        self.save(&records)?;
        eprintln!(
            "{LOG_TAG} {provider} reset journal resolve account_id={account_id} redeem_request_id={redeem_request_id} outcome={}",
            outcome.as_code()
        );
        Ok(resolved_at)
    }

    fn load(&self) -> Result<Vec<RedemptionRecord>, JournalError> {
        let body = match fs::read(&self.path) {
            Ok(body) => body,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(JournalError::new(format!(
                    "reading {}: {error}",
                    self.path.display()
                )))
            }
        };
        let records: Vec<RedemptionRecord> = serde_json::from_slice(&body).map_err(|error| {
            JournalError::new(format!("decoding {}: {error}", self.path.display()))
        })?;
        static WARNED_ABOUT_AMBIGUOUS_ACCOUNT: std::sync::Once = std::sync::Once::new();
        for record in &records {
            parse_record_latest_time(record)?;
            if record.has_ambiguous_codex_account() {
                WARNED_ABOUT_AMBIGUOUS_ACCOUNT.call_once(|| {
                    eprintln!("{LOG_TAG} codex reset journal has an account id with ASCII whitespace; keeping it for cooldowns only");
                });
            }
            if record.provider != CLAUDE_PROVIDER && record.claude_grant_id.is_some() {
                return Err(JournalError::new(
                    "Claude grant stored for a different provider",
                ));
            }
        }
        Ok(records)
    }

    fn save(&self, records: &[RedemptionRecord]) -> Result<(), JournalError> {
        let parent = self.path.parent().ok_or_else(|| {
            JournalError::new(format!("{} has no parent directory", self.path.display()))
        })?;
        fs::create_dir_all(parent).map_err(|error| {
            JournalError::new(format!("creating {}: {error}", parent.display()))
        })?;
        let body = serde_json::to_vec_pretty(records)
            .map_err(|error| JournalError::new(format!("encoding journal: {error}")))?;
        let temp_path = parent.join(format!(
            ".redemptions-{}.tmp",
            Uuid::new_v4().as_hyphenated()
        ));
        let write_result = (|| {
            let mut file = File::create(&temp_path).map_err(|error| {
                JournalError::new(format!("creating {}: {error}", temp_path.display()))
            })?;
            file.write_all(&body).map_err(|error| {
                JournalError::new(format!("writing {}: {error}", temp_path.display()))
            })?;
            drop(file);
            replace_journal(&temp_path, &self.path).map_err(|error| {
                JournalError::new(format!(
                    "durably replacing {} with {}: {error}",
                    self.path.display(),
                    temp_path.display()
                ))
            })?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        write_result
    }
}

fn replace_journal(temp: &Path, dest: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        // MoveFileExW in cortexkit-lease has no retry. Only sharing/access-denied
        // failures get four 250ms delays; never delete the existing money journal.
        for attempt in 0..5 {
            match cortexkit_lease::durable_replace(temp, dest) {
                Err(error) if attempt < 4 && matches!(error.raw_os_error(), Some(32) | Some(5)) => {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                result => return result,
            }
        }
        unreachable!("the final attempt returns")
    }
    #[cfg(not(windows))]
    {
        cortexkit_lease::durable_replace(temp, dest)?;
        // The shared Unix barrier tolerates EINVAL on unsupported filesystems.
        // This journal additionally syncs the parent and propagates every sync error.
        #[cfg(unix)]
        File::open(dest.parent().unwrap_or_else(|| Path::new(".")))?.sync_all()?;
        Ok(())
    }
}

fn parse_record_timestamp(
    record: &RedemptionRecord,
    field: &str,
    value: &str,
) -> Result<DateTime<Utc>, JournalError> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|error| {
            JournalError::new(format!(
                "invalid {field} for redemption {}: {error}",
                record.redeem_request_id
            ))
        })
}

fn parse_record_latest_time(record: &RedemptionRecord) -> Result<DateTime<Utc>, JournalError> {
    let created_at = parse_record_timestamp(record, "created_at", &record.created_at)?;
    let last_attempt_at = record
        .last_attempt_at
        .as_deref()
        .map(|value| parse_record_timestamp(record, "last_attempt_at", value))
        .transpose()?;
    Ok(last_attempt_at.map_or(created_at, |attempted_at| attempted_at.max(created_at)))
}

fn parse_record_resolved_time(record: &RedemptionRecord) -> Result<DateTime<Utc>, JournalError> {
    if let Some(value) = record.resolved_at.as_deref() {
        return parse_record_timestamp(record, "resolved_at", value);
    }
    // A manual (caller-requested) redemption resolves within one request of
    // its last attempt, so last_attempt_at is the closest recorded time in
    // older journals.
    let value = record
        .last_attempt_at
        .as_deref()
        .ok_or_else(|| JournalError::new("resolved redemption has no last_attempt_at"))?;
    parse_record_timestamp(record, "last_attempt_at", value)
}

fn inside_spend_bound(at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    now.signed_duration_since(at).num_seconds() < SPEND_BOUND_SECS
}

/// A pending request for the other form of a workspace may already have landed.
/// It blocks a POST just like a resolved request, but its id cannot be reused.
/// An exact pending match is handled separately by each caller so it can retry.
fn recent_spend_bound_at(
    records: &[RedemptionRecord],
    provider: &str,
    account_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, JournalError> {
    if let Some(at) = recent_resolved_at(records, provider, account_id, now)? {
        return Ok(Some(at));
    }
    for record in records.iter().filter(|record| {
        record.status == JournalStatus::Pending
            && record.spend_bound_covers(provider, account_id)
            && !record.is_for(provider, account_id)
    }) {
        let at = parse_record_latest_time(record)?;
        if inside_spend_bound(at, now) {
            return Ok(Some(at));
        }
    }
    Ok(None)
}

/// Count all outcomes, even when no credit was used: the bound limits the rate
/// of consume requests, not just the rate at which they spend credit.
fn recent_resolved_at(
    records: &[RedemptionRecord],
    provider: &str,
    account_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, JournalError> {
    let mut latest = None;
    // The bound overlaps across a workspace's merged row and its seats: an
    // unknown person may be any seat (see `spend_bound_covers`).
    for record in records.iter().filter(|record| {
        record.spend_bound_covers(provider, account_id) && record.status == JournalStatus::Resolved
    }) {
        let at = parse_record_latest_time(record)?;
        if inside_spend_bound(at, now) {
            latest = Some(latest.map_or(at, |previous: DateTime<Utc>| previous.max(at)));
        }
    }
    Ok(latest)
}

fn prune_records(
    records: &mut Vec<RedemptionRecord>,
    now: DateTime<Utc>,
) -> Result<usize, JournalError> {
    let before = records.len();
    let mut keep = Vec::with_capacity(before);
    for record in records.drain(..) {
        let latest = parse_record_latest_time(&record)?;
        let age = now.signed_duration_since(latest).num_seconds();
        if record.manual {
            keep.push(record);
            continue;
        }
        if record.status == JournalStatus::Resolved && age > RESOLVED_RETENTION_SECS {
            continue;
        }
        keep.push(record);
    }
    *records = keep;
    Ok(before - records.len())
}

/// The directory segment this journal lives under, and the one it used to.
///
/// The `ck-quota` name was retired when the binary became `ck-insula`. The
/// journal did NOT move with it, deliberately: a renamed segment does not fail,
/// it silently finds no file, creates an empty journal, and an empty journal is
/// indistinguishable from a correctly migrated one — while every pending
/// redemption it used to fence is unfenced and free to be spent a second time.
/// The cost is money and there is no symptom.
///
/// So the move is a migration rather than an edit, and `adopt_from`
/// is that migration: it verifies by CONTENTS, not by existence.
const STATE_SEGMENT: &str = "cortexkit/insula";
const LEGACY_STATE_SEGMENT: &str = "cortexkit/ck-quota";

/// Where the redemption journal lives.
///
/// This is where every redemption this host has ever reserved is recorded. The
/// `CK_QUOTA_STATE_DIR` override keeps its retired name on purpose: it is an
/// operator-facing knob that may be set in a live config, and renaming it would
/// silently relocate the journal for anyone who set it — the exact failure this
/// whole migration exists to avoid, arriving through the escape hatch.
fn journal_path_from(
    env: &impl cortexkit_paths::EnvSource,
    windows: bool,
) -> Result<PathBuf, JournalError> {
    if let Some(path) = env
        .var_os("CK_QUOTA_STATE_DIR")
        .filter(|value| !value.is_empty())
    {
        return Ok(PathBuf::from(path).join("redemptions.json"));
    }
    state_dir_from(env, windows).map(|state| state.join("insula").join("redemptions.json"))
}

/// The native path always comes from the shared resolver. The alternate-platform
/// branch lets fixtures exercise both ladders without touching the process environment.
fn state_dir_from(
    env: &impl cortexkit_paths::EnvSource,
    windows: bool,
) -> Result<PathBuf, JournalError> {
    if windows == cfg!(windows) {
        return cortexkit_paths::with_env(env)
            .cortexkit_state_dir()
            .map_err(|error| JournalError::new(error.to_string()));
    }
    let absolute = |key| cortexkit_paths::env_absolute_path(env, key).ok().flatten();
    let base = absolute("XDG_STATE_HOME").or_else(|| {
        if windows {
            absolute("LOCALAPPDATA")
                .or_else(|| absolute("USERPROFILE").map(|home| home.join("AppData").join("Local")))
        } else {
            absolute("HOME").map(|home| home.join(".local").join("state"))
        }
    });
    base.map(|base| base.join("cortexkit"))
        .ok_or_else(|| JournalError::new("cannot resolve an absolute state directory"))
}

fn legacy_journal_paths(
    env: &impl cortexkit_paths::EnvSource,
    windows: bool,
) -> Result<Vec<PathBuf>, JournalError> {
    if env
        .var_os("CK_QUOTA_STATE_DIR")
        .is_some_and(|value| !value.is_empty())
    {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    let xdg = env
        .var_os("XDG_STATE_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    if let Some(relative) = xdg.as_ref().filter(|path| path.is_relative()) {
        // Ignoring a relative XDG_STATE_HOME moves its journal, so carry the
        // old records before writing at the default location. When Insula's
        // macOS workstation deployment adopted cortexkit-paths, its supervised
        // daemon environment was measured with XDG_STATE_HOME unset; the shared
        // default therefore kept that live HOME/.local/state/cortexkit/insula journal.
        eprintln!(
            "{LOG_TAG} codex reset journal: ignoring relative XDG_STATE_HOME={}",
            relative.display()
        );
        let cwd = env.current_dir().map_err(|error| {
            JournalError::new(format!("resolving old relative journal: {error}"))
        })?;
        let old_base = cwd.join(relative);
        paths.push(old_base.join(STATE_SEGMENT).join("redemptions.json"));
        paths.push(old_base.join(LEGACY_STATE_SEGMENT).join("redemptions.json"));
    }
    if windows {
        let old_home = old_windows_home_from(env);
        let mut old_path = old_home.as_ref().map(|home| {
            home.join(".local/state")
                .join(STATE_SEGMENT)
                .join("redemptions.json")
        });
        if let Some(path) = old_path.as_mut().filter(|path| path.is_relative()) {
            *path = env
                .current_dir()
                .map_err(|error| {
                    JournalError::new(format!("resolving old Windows journal: {error}"))
                })?
                .join(&*path);
        }
        let profile = cortexkit_paths::env_absolute_path(env, "USERPROFILE")
            .ok()
            .flatten();
        let profile_path = profile.as_ref().map(|home| {
            home.join(".local/state")
                .join(STATE_SEGMENT)
                .join("redemptions.json")
        });
        if let (Some(old), Some(profile)) = (&old_path, &profile_path) {
            refuse_competing_legacy_journals(old, profile)?;
        }
        if let Some(old) = old_path {
            paths.push(old.clone());
            paths.push(
                old.parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("ck-quota/redemptions.json"),
            );
        }
        if let Some(profile) = profile {
            let old_base = profile.join(".local").join("state");
            paths.push(old_base.join(STATE_SEGMENT).join("redemptions.json"));
            paths.push(old_base.join(LEGACY_STATE_SEGMENT).join("redemptions.json"));
        }
    }
    paths.push(
        state_dir_from(env, windows)?
            .join("ck-quota")
            .join("redemptions.json"),
    );
    Ok(paths)
}

/// The pre-shared home ladder, retained verbatim only to locate Windows journals
/// written before native USERPROFILE took precedence over shell-specific HOME.
fn old_windows_home_from(env: &impl cortexkit_paths::EnvSource) -> Option<PathBuf> {
    let lookup = |key| env.var_os(key).filter(|value| !value.is_empty());
    if let Some(home) = lookup("HOME") {
        return Some(PathBuf::from(home));
    }
    if let Some(profile) = lookup("USERPROFILE") {
        return Some(PathBuf::from(profile));
    }
    match (lookup("HOMEDRIVE"), lookup("HOMEPATH")) {
        (Some(mut drive), Some(path)) => {
            drive.push(path);
            Some(PathBuf::from(drive))
        }
        _ => None,
    }
}

fn refuse_competing_legacy_journals(old: &Path, profile: &Path) -> Result<(), JournalError> {
    let checked = (|| -> std::io::Result<bool> {
        if old == profile || !old.try_exists()? || !profile.try_exists()? {
            return Ok(false);
        }
        Ok(fs::canonicalize(old)? != fs::canonicalize(profile)?)
    })();
    let reason = match checked {
        Ok(false) => return Ok(()),
        Ok(true) => {
            "both old Windows locations hold journals; neither can be chosen as authoritative"
                .to_string()
        }
        Err(error) => format!("old Windows journal locations could not be checked: {error}"),
    };
    let message = format!(
        "{reason}: {} and {}; adoption refused and both files left in place",
        old.display(),
        profile.display()
    );
    eprintln!("{LOG_TAG} codex reset journal: {message}");
    Err(JournalError::new(message))
}

/// CAS identity used to report a provider rejection of a vault-served token.
#[derive(Clone)]
pub struct AuthFailureContext {
    pub source: Arc<dyn CredentialSource>,
    pub handle: CredentialHandle,
    pub record_version: u64,
}

impl std::fmt::Debug for AuthFailureContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthFailureContext")
            .field("source", &"<credential-source>")
            .field("handle", &self.handle)
            .field("record_version", &self.record_version)
            .finish()
    }
}

/// Authentication and endpoint information shared by credits and consume calls.
#[derive(Clone)]
pub struct ResetRequest {
    pub base_url: String,
    pub bearer: String,
    pub account_id: String,
    pub auth_failure: Option<AuthFailureContext>,
}

impl ResetRequest {
    pub fn report_auth_failure(&self, error: &FetchError) {
        // This request carries its own reporting context, because a reset is
        // issued from the coordinator rather than from a provider holding a
        // credential source. Resolve it, then let the shared helper decide
        // whether the error is reportable -- the gate belongs in one place.
        let Some(context) = self.auth_failure.as_ref() else {
            return;
        };
        crate::credential_source::report_vault_auth_failure(
            Some(&context.source),
            &context.handle,
            context.record_version,
            error,
        );
    }
}

impl std::fmt::Debug for ResetRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResetRequest")
            .field("base_url", &self.base_url)
            .field("bearer", &"<redacted>")
            .field("account_id", &self.account_id)
            .field("auth_failure", &self.auth_failure)
            .finish()
    }
}

/// Credits response plus the server clock hedge carried in its `Date` header.
#[derive(Debug, Clone)]
pub struct CreditsHttpResponse {
    pub body: Vec<u8>,
    pub date_header: Option<String>,
}

#[async_trait]
pub trait ResetTransport: Send + Sync {
    async fn fetch_credits(
        &self,
        request: &ResetRequest,
    ) -> Result<CreditsHttpResponse, FetchError>;

    async fn consume(
        &self,
        request: &ResetRequest,
        redeem_request_id: &str,
        credit_id: Option<&str>,
    ) -> Result<Vec<u8>, FetchError>;

    /// Manual replies distinguish a provider refusal from a retryable 5xx.
    async fn consume_manual(
        &self,
        request: &ResetRequest,
        redeem_request_id: &str,
        credit_id: Option<&str>,
    ) -> Result<Vec<u8>, FetchError> {
        self.consume(request, redeem_request_id, credit_id).await
    }
}

/// Production reset endpoint transport.
pub struct ReqwestResetTransport {
    http: reqwest::Client,
}

impl ReqwestResetTransport {
    pub fn new(http: reqwest::Client) -> Self {
        Self { http }
    }

    async fn consume_request(
        &self,
        request: &ResetRequest,
        redeem_request_id: &str,
        credit_id: Option<&str>,
        preserve_status: bool,
    ) -> Result<Vec<u8>, FetchError> {
        let mut payload = serde_json::json!({"redeem_request_id": redeem_request_id});
        if let Some(credit_id) = credit_id.filter(|id| !id.is_empty()) {
            payload["credit_id"] = serde_json::json!(credit_id);
        }
        let body = serde_json::to_vec(&payload)
            .map_err(|error| FetchError::Decode(format!("encoding consume request: {error}")))?;
        let mut http_request =
            JsonRequest::post_json(endpoint(&request.base_url, CONSUME_PATH), body)
                .timeout(CONSUME_TIMEOUT)
                .bearer(&request.bearer);
        for header in reset_headers(request) {
            http_request = http_request.header(header);
        }
        if preserve_status {
            http_request
                .send_provider_status_first(&self.http, "codex")
                .await
                .map(|response| response.body)
        } else {
            http_request.send(&self.http).await
        }
    }
}

fn endpoint(base_url: &str, path: &str) -> String {
    format!("{}{}", base_url.trim_end_matches('/'), path)
}

fn reset_headers(request: &ResetRequest) -> [Header; 4] {
    [
        Header::new("User-Agent", "ai-provider-quota"),
        Header::new("ChatGPT-Account-Id", request.account_id.clone()),
        Header::new("OpenAI-Beta", "codex-1"),
        Header::new("originator", "Codex Desktop"),
    ]
}

#[async_trait]
impl ResetTransport for ReqwestResetTransport {
    async fn fetch_credits(
        &self,
        request: &ResetRequest,
    ) -> Result<CreditsHttpResponse, FetchError> {
        let mut http_request = JsonRequest::get(endpoint(&request.base_url, CREDITS_PATH))
            .timeout(CREDITS_TIMEOUT)
            .bearer(&request.bearer);
        for header in reset_headers(request) {
            http_request = http_request.header(header);
        }
        let response = if request.auth_failure.is_some() {
            http_request
                .send_provider_status_first(&self.http, "codex")
                .await?
        } else {
            http_request.send_full(&self.http).await?
        };
        Ok(CreditsHttpResponse {
            date_header: response.header("Date").map(ToString::to_string),
            body: response.body,
        })
    }

    async fn consume(
        &self,
        request: &ResetRequest,
        redeem_request_id: &str,
        credit_id: Option<&str>,
    ) -> Result<Vec<u8>, FetchError> {
        self.consume_request(
            request,
            redeem_request_id,
            credit_id,
            request.auth_failure.is_some(),
        )
        .await
    }

    async fn consume_manual(
        &self,
        request: &ResetRequest,
        redeem_request_id: &str,
        credit_id: Option<&str>,
    ) -> Result<Vec<u8>, FetchError> {
        self.consume_request(request, redeem_request_id, credit_id, true)
            .await
    }
}

/// Emits the reset heartbeat only when an account's rendered state changes.
///
/// The logger is process-local by design. A new process starts with no previous
/// state, so its first observation is emitted for readers opening a fresh log.
#[derive(Default)]
pub(crate) struct ResetTickLogger {
    previous_by_account: Mutex<HashMap<Option<String>, String>>,
}

impl ResetTickLogger {
    pub(crate) fn emit(
        &self,
        account_id: Option<&str>,
        facts: Option<&UsageFacts>,
        credits: Option<&CreditsSnapshot>,
        earliest_expiry: Option<DateTime<Utc>>,
        armed: bool,
        relax_eligible: bool,
    ) -> bool {
        let raw_percents = facts
            .map(|facts| format!("{:?}", facts.raw_percents))
            .unwrap_or_else(|| "unavailable".to_string());
        let credit_count = credits
            .map(|credits| credits.available.len().to_string())
            .unwrap_or_else(|| "unavailable".to_string());
        let earliest_expiry = earliest_expiry
            .map(|expiry| expiry.to_rfc3339())
            .unwrap_or_else(|| "none".to_string());
        let content = format!(
            "raw_percents={raw_percents} credit_count={credit_count} earliest_expiry={earliest_expiry} armed={armed} relax_eligible={relax_eligible}"
        );
        let key = account_id.map(str::to_owned);
        let mut previous_by_account = self
            .previous_by_account
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if previous_by_account
            .get(&key)
            .is_some_and(|previous| previous == &content)
        {
            return false;
        }

        eprintln!("{LOG_TAG} codex reset tick {content}");
        previous_by_account.insert(key, content);
        true
    }
}

#[derive(Debug, Clone)]
pub struct ResetTickInput {
    pub armed: bool,
    pub now: DateTime<Utc>,
    pub earliest_expiry: Option<DateTime<Utc>>,
    pub credit_id: Option<String>,
    pub auto_use_resets_secs: u64,
    pub account_wall_min_reset_secs: u64,
    /// Strict lift time for a reading with a saved reset, separate from the
    /// legacy ranking estimate in `facts`.
    pub account_wall_redemption_lift: Option<DateTime<Utc>>,
    pub facts: UsageFacts,
    pub elapsed_since_attempt_start: Duration,
}

impl ResetTickInput {
    fn should_announce_withholding(&self) -> bool {
        self.armed && self.earliest_expiry.is_some() && self.facts.at_wall_or_full()
    }
}

pub(crate) fn withheld_line(
    account_id: &str,
    reason: &str,
    detail: impl std::fmt::Display,
) -> String {
    format!("codex reset withheld for account_id={account_id} reason={reason}: {detail}")
}

#[derive(Debug, Clone)]
pub struct ResetTickResult {
    pub armed: bool,
    pub relax_eligible: bool,
    pub consume_attempted: bool,
    pub pending: bool,
    pub journal_ok: bool,
    pub outcome: Option<ConsumeOutcome>,
    pub trigger: TriggerDecision,
    /// Why a redemption this account would otherwise make was held back this
    /// tick, in the words of the log line announcing it. `None` when nothing
    /// was held back.
    pub withheld: Option<String>,
    /// The id and the reason of the automatic use that this tick finished.
    pub(crate) used: Option<(String, crate::saved_resets::Why)>,
}

impl ResetTickResult {
    fn disarmed(input: &ResetTickInput) -> Self {
        Self {
            armed: false,
            relax_eligible: false,
            consume_attempted: false,
            pending: false,
            journal_ok: false,
            outcome: None,
            trigger: evaluate_trigger(&TriggerInput {
                armed: false,
                now: input.now,
                earliest_expiry: input.earliest_expiry,
                auto_use_resets_secs: input.auto_use_resets_secs,
                any_used_floor: input.facts.any_used_floor,
                at_wall: input.facts.at_wall,
                pending: false,
                spend_bound_allows: false,
                before_post_cutoff: false,
                sibling_has_headroom: false,
                account_wall_redemption_allowed: false,
                exhaustion_deferred: false,
            }),
            withheld: None,
            used: None,
        }
    }
}

#[derive(Default)]
struct AccountMutationState {
    in_flight: bool,
    last_post_at: Option<Instant>,
}

/// The latest usage reading of one account, as the reset policy needs it.
#[derive(Debug, Clone)]
struct HeadroomReading {
    /// [`UsageFacts::at_wall`]: the upstream reported the limit reached. A
    /// fresh reading without it is a sibling with room.
    at_wall: bool,
    wall_lifts_at: Option<DateTime<Utc>>,
    account_wall_redemption_lift: Option<DateTime<Utc>>,
    redeemable_credit: bool,
    observed: Instant,
    /// The same moment on the wall clock, comparable with journal timestamps.
    observed_utc: DateTime<Utc>,
}

#[derive(Default)]
struct HandleReading {
    account_id: Option<String>,
    reading: Option<HeadroomReading>,
    failed: bool,
}

/// The account chosen to spend its banked reset instead of the one asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenCandidate {
    pub account_id: String,
    pub wall_lifts_at: Option<DateTime<Utc>>,
}

/// Which of two walled accounts should redeem first: `Less` means `left`.
///
/// The account whose wall lifts LATEST redeems; one that will reset soon on its
/// own should wait for that. An unknown lift time (`None`) is ordered as the
/// latest of all. That is a choice, not a fact: an account with no stated reset
/// could stay blocked longest, and spending on it is the cheaper mistake than
/// leaving it walled indefinitely. Ties go to the smaller account id, so the
/// choice is the same on every tick and every host.
fn redeems_first(
    left: (&str, Option<DateTime<Utc>>),
    right: (&str, Option<DateTime<Utc>>),
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let by_lift = match (left.1, right.1) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(left_lift), Some(right_lift)) => right_lift.cmp(&left_lift),
    };
    by_lift.then_with(|| left.0.cmp(right.0))
}

fn describe_lift(lift: Option<DateTime<Utc>>) -> String {
    lift.map(crate::rfc3339_canonical)
        .unwrap_or_else(|| "unknown".to_string())
}

#[derive(Default)]
struct AccountMutation {
    state: Mutex<AccountMutationState>,
}

struct InFlightReset {
    account: Arc<AccountMutation>,
}

impl Drop for InFlightReset {
    fn drop(&mut self) {
        self.account
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .in_flight = false;
    }
}

/// The one in-process lock for the journal at `path`.
///
/// Each provider that spends saved resets builds its own coordinator over the
/// same file, and every write is a whole-file load-modify-save. A lock per
/// coordinator would let two providers interleave those cycles and drop each
/// other's records, so the lock belongs to the path instead.
fn journal_io_lock(path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: std::sync::OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> =
        std::sync::OnceLock::new();
    LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry(path.to_path_buf())
        .or_default()
        .clone()
}

/// In-process mutation fence layered over the durable journal.
pub struct ResetCoordinator {
    journal: RedemptionJournal,
    /// Shared by every coordinator over the same journal file (see
    /// [`journal_io_lock`]): the Codex and Claude providers each hold one, and
    /// two unsynchronised load-modify-save cycles would lose a record.
    journal_io: Arc<Mutex<()>>,
    accounts: Mutex<HashMap<String, Arc<AccountMutation>>>,
    /// Latest reading per account, with when it was observed. Fed from EVERY
    /// codex fetch, including accounts that hold no credit and so never reach
    /// `process_tick` -- those are the siblings that matter most.
    headroom: Mutex<HashMap<String, HeadroomReading>>,
    handles: Mutex<HashMap<crate::provider::CredentialHandle, HandleReading>>,
    /// The withheld-redemption line last announced per account. Kept apart
    /// from `accounts`, whose entries are pruned after every tick for an
    /// account with no journal records, so a flag kept there would be lost and
    /// the line repeated every minute.
    announced: Mutex<HashMap<String, String>>,
    /// The reason and the number of attempts of each use that a tick started
    /// and that has no answer yet. Memory only: it's for the notice to the
    /// person, which a restart may lose.
    started: Mutex<HashMap<String, (crate::saved_resets::Why, u32)>>,
    /// How many redemptions came to the journal lock of their reservation.
    #[cfg(test)]
    reservations_reached: std::sync::atomic::AtomicUsize,
}

impl ResetCoordinator {
    pub fn new(journal: RedemptionJournal) -> Result<Self, JournalError> {
        let journal_io = journal_io_lock(&journal.path);
        {
            // The probe rewrites the file, so it must not interleave with
            // another coordinator's write to the same journal.
            let _guard = journal_io.lock().unwrap_or_else(|p| p.into_inner());
            journal.probe_atomic_write()?;
        }
        Ok(Self {
            journal,
            journal_io,
            accounts: Mutex::new(HashMap::new()),
            headroom: Mutex::new(HashMap::new()),
            handles: Mutex::new(HashMap::new()),
            announced: Mutex::new(HashMap::new()),
            started: Mutex::new(HashMap::new()),
            #[cfg(test)]
            reservations_reached: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    #[cfg(test)]
    pub(crate) fn hold_journal(&self) -> std::sync::MutexGuard<'_, ()> {
        self.journal_io.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn reservations_reached(&self) -> usize {
        self.reservations_reached
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn lock_for_reservation(&self) -> std::sync::MutexGuard<'_, ()> {
        #[cfg(test)]
        self.reservations_reached
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.journal_io.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Record `account_id`'s reading as of `at`: whether and until when it is
    /// walled (anything else is room), and whether it holds a
    /// banked reset this host could spend.
    ///
    /// Call this for every successful usage read, BEFORE deciding whether the
    /// account is eligible for a reset at all. An account with no banked credit
    /// returns early and never reaches `process_tick`, and it is exactly such an
    /// account whose room should stop a sibling from spending a credit.
    ///
    /// `redeemable_credit` must mean "this host would actually spend it": a
    /// usable credit on an account armed for resets. An account that can never
    /// redeem, if chosen as the one to redeem, would hold every other walled
    /// account back for nothing.
    pub fn observe_headroom(
        &self,
        account_id: &str,
        facts: &UsageFacts,
        redeemable_credit: bool,
        account_wall_redemption_lift: Option<DateTime<Utc>>,
        at: Instant,
    ) {
        let age = chrono::Duration::from_std(Instant::now().saturating_duration_since(at))
            .unwrap_or_default();
        self.headroom
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                account_id.to_string(),
                HeadroomReading {
                    at_wall: facts.at_wall,
                    wall_lifts_at: facts.wall_lifts_at,
                    account_wall_redemption_lift,
                    redeemable_credit,
                    observed: at,
                    observed_utc: Utc::now() - age,
                },
            );
    }

    /// Replace the served set before any fetch in the turn can redeem.
    pub fn register_handles(&self, served: &[crate::provider::CredentialHandle]) {
        let mut handles = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        handles.retain(|handle, _| served.contains(handle));
        for handle in served {
            handles.entry(handle.clone()).or_default();
        }
        self.rebuild_headroom(&handles);
    }

    fn rebuild_headroom(
        &self,
        handles: &HashMap<crate::provider::CredentialHandle, HandleReading>,
    ) {
        let mut table = self.headroom.lock().unwrap_or_else(|p| p.into_inner());
        table.clear();
        for state in handles.values() {
            if let (Some(id), Some(reading)) = (&state.account_id, &state.reading) {
                let entry = table.entry(id.clone()).or_insert_with(|| reading.clone());
                if reading.observed > entry.observed {
                    *entry = reading.clone();
                }
            }
        }
    }

    /// A credential can change accounts even when the subsequent usage read fails.
    pub fn observe_handle_identity(
        &self,
        handle: &crate::provider::CredentialHandle,
        account_id: Option<&str>,
    ) {
        let mut handles = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(state) = handles.get_mut(handle) {
            if state.account_id.as_deref() != account_id {
                state.account_id = account_id.map(str::to_string);
                state.reading = None;
                state.failed = false;
                self.rebuild_headroom(&handles);
            }
        }
    }

    /// Associate a successful usage reading with both its lane and its account.
    pub fn observe_handle(
        &self,
        handle: &crate::provider::CredentialHandle,
        account_id: &str,
        facts: &UsageFacts,
        redeemable_credit: bool,
        account_wall_redemption_lift: Option<DateTime<Utc>>,
        at: Instant,
    ) {
        self.observe_handle_identity(handle, Some(account_id));
        let mut handles = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        // An in-flight fetch for a removed lane must not re-enumerate it.
        let Some(state) = handles.get_mut(handle) else {
            return;
        };
        self.observe_headroom(
            account_id,
            facts,
            redeemable_credit,
            account_wall_redemption_lift,
            at,
        );
        state.account_id = Some(account_id.to_string());
        state.reading = self
            .headroom
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(account_id)
            .cloned();
        state.failed = false;
        self.rebuild_headroom(&handles);
    }

    /// Keep a still-fresh reading on failure; a different lane may also know the account.
    pub fn observe_handle_failure(&self, handle: &crate::provider::CredentialHandle) {
        if let Some(state) = self
            .handles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(handle)
        {
            state.failed = true;
        }
    }

    fn unknown_sibling(&self, account_id: &str, now: Instant) -> Option<String> {
        let handles = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        let mut unknown = Vec::new();
        for (handle, state) in handles.iter() {
            if state.account_id.as_deref() == Some(account_id) {
                continue;
            }
            // Until a handle yields an identity it could be a different account
            // with room. Never let an unrelated account's reading speak for it.
            let known = state.account_id.as_ref().is_some_and(|id| {
                handles.values().any(|other| {
                    other.account_id.as_ref() == Some(id)
                        && other.reading.as_ref().is_some_and(|r| {
                            r.at_wall
                                && now.saturating_duration_since(r.observed)
                                    <= SIBLING_HEADROOM_HORIZON
                        })
                })
            });
            if known {
                continue;
            }
            let reason = if state.failed {
                "last fetch failed".to_string()
            } else if let Some(reading) = &state.reading {
                if now.saturating_duration_since(reading.observed) > SIBLING_HEADROOM_HORIZON {
                    format!(
                        "stale since {}",
                        crate::rfc3339_canonical(reading.observed_utc)
                    )
                } else {
                    "not proven at its wall".to_string()
                }
            } else {
                "never read".to_string()
            };
            unknown.push(format!(
                "handle={} account_id={}: {reason}",
                handle.stable_id(),
                state.account_id.as_deref().unwrap_or("unknown")
            ));
        }
        unknown.sort();
        unknown.into_iter().next()
    }

    /// Another account with a fresh reading that does not report its limit
    /// reached, if any.
    ///
    /// Room is the exact complement of the wall in [`UsageFacts::from_usage`],
    /// so the two cannot disagree about an account: a sibling at 99% whose
    /// limit is not reported as reached has room, and so does one whose
    /// reading does not say (`limit_reached` absent). Both keep a walled
    /// account's banked reset. A sibling with no fresh reading at all is not
    /// judged here; `unknown_sibling` withholds for it.
    pub fn sibling_with_headroom(&self, account_id: &str, now: Instant) -> Option<String> {
        let table = self
            .headroom
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut roomy: Vec<&String> = table
            .iter()
            .filter(|(other, reading)| {
                other.as_str() != account_id
                    && !reading.at_wall
                    && now.saturating_duration_since(reading.observed) <= SIBLING_HEADROOM_HORIZON
            })
            .map(|(other, _)| other)
            .collect();
        // Sorted only so the log names the same sibling every time.
        roomy.sort();
        roomy.first().map(|other| (*other).clone())
    }

    /// The walled account that should spend its banked reset instead of
    /// `account_id`, if it is not `account_id` itself.
    ///
    /// The candidates are `account_id` (walled, with its wall lifting at
    /// `own_lift`) and every OTHER account freshly read at its wall and holding
    /// a credit it would spend. Only fresh readings count, as for sibling
    /// headroom: an account last seen walled an hour ago may have reset since,
    /// and withholding on its account would be acting on a guess.
    pub fn chosen_instead_of(
        &self,
        account_id: &str,
        own_lift: Option<DateTime<Utc>>,
        now: Instant,
    ) -> Option<ChosenCandidate> {
        self.choose_exhaustion_candidate(account_id, own_lift, now, |reading| {
            Some(reading.wall_lifts_at)
        })
    }

    fn choose_exhaustion_candidate(
        &self,
        account_id: &str,
        own_lift: Option<DateTime<Utc>>,
        now: Instant,
        eligible_lift: impl Fn(&HeadroomReading) -> Option<Option<DateTime<Utc>>>,
    ) -> Option<ChosenCandidate> {
        let table = self
            .headroom
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let chosen = table
            .iter()
            .filter(|(other, reading)| {
                other.as_str() != account_id
                    && reading.at_wall
                    && reading.redeemable_credit
                    && now.saturating_duration_since(reading.observed) <= SIBLING_HEADROOM_HORIZON
            })
            .filter_map(|(other, reading)| Some((other.as_str(), eligible_lift(reading)?)))
            .chain(std::iter::once((account_id, own_lift)))
            .min_by(|left, right| redeems_first(*left, *right))?;
        (chosen.0 != account_id).then(|| ChosenCandidate {
            account_id: chosen.0.to_string(),
            wall_lifts_at: chosen.1,
        })
    }

    /// The first of `recent` (another account's recent redemption) that still
    /// holds this account's exhaustion redemption back.
    ///
    /// A redemption stops holding back once its account has been read AFTER it
    /// resolved: that reading shows the account's room again, and the sibling
    /// rule takes over. Until then the journal is the only evidence, which is
    /// the point -- after a restart the in-memory `headroom` readings are empty,
    /// so nothing releases early and the journal record alone fences for the
    /// whole bound. A pending
    /// record never releases early: its outcome is unknown, and a reading taken
    /// while its POST is in flight shows the account as it was before.
    fn unreleased_redemption<'a>(
        &self,
        recent: &'a [RecentRedemption],
        now: Instant,
    ) -> Option<&'a RecentRedemption> {
        let table = self
            .headroom
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        recent.iter().find(|redemption| {
            let read_since = redemption.resolved
                && table.get(&redemption.account_id).is_some_and(|reading| {
                    reading.observed_utc > redemption.at
                        && now.saturating_duration_since(reading.observed)
                            <= SIBLING_HEADROOM_HORIZON
                });
            !read_since
        })
    }

    /// Log `reason` for `account_id` if it differs from the last line logged
    /// for that account, and forget it when `reason` is `None`. Returns whether
    /// it logged. A walled account stays walled for days, so a line every tick
    /// would bury the one transition that matters.
    pub(crate) fn announce_withheld(&self, account_id: &str, reason: Option<&str>) -> bool {
        let mut announced = self
            .announced
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(reason) = reason else {
            announced.remove(account_id);
            return false;
        };
        if announced.get(account_id).is_some_and(|last| last == reason) {
            return false;
        }
        eprintln!("{LOG_TAG} {reason}");
        announced.insert(account_id.to_string(), reason.to_string());
        true
    }

    pub fn from_env() -> Result<Self, JournalError> {
        Self::new(RedemptionJournal::from_env()?)
    }

    pub fn journal(&self) -> &RedemptionJournal {
        &self.journal
    }

    /// A completed retry needs no live credential or provider availability.
    pub fn saved_reset_outcome(
        &self,
        account_id: &str,
        request_id: &str,
    ) -> Result<Option<(ConsumeOutcome, DateTime<Utc>)>, JournalError> {
        self.saved_reset_outcome_for(CODEX_PROVIDER, account_id, request_id)
    }

    /// [`Self::saved_reset_outcome`] for `provider`'s account.
    pub fn saved_reset_outcome_for(
        &self,
        provider: &str,
        account_id: &str,
        request_id: &str,
    ) -> Result<Option<(ConsumeOutcome, DateTime<Utc>)>, JournalError> {
        let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
        let mut records = self.journal.records()?;
        let Some(record) = records
            .iter_mut()
            .find(|record| record.is_for(provider, account_id) && record.answers(request_id))
        else {
            return Ok(None);
        };
        match record.status {
            JournalStatus::Resolved => {
                let outcome = record.outcome()?;
                if !record.manual {
                    record.manual = true;
                    self.journal.save(&records)?;
                }
                Ok(Some(outcome))
            }
            JournalStatus::Pending => Ok(None),
            JournalStatus::Abandoned => Err(JournalError::new(
                "the original Claude grant is unavailable",
            )),
        }
    }

    pub(crate) fn has_pending_saved_reset_for(
        &self,
        provider: &str,
        account_id: &str,
    ) -> Result<bool, JournalError> {
        let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self.journal.records()?.iter().any(|record| {
            record.is_for(provider, account_id) && record.status == JournalStatus::Pending
        }))
    }

    /// Whether an automatic use of the Claude grant `grant_id` may be sent now,
    /// and under which id. `first_id` is the id of the first request for it.
    ///
    /// After `not_limited`, which used nothing, the use is asked for again
    /// under the next number. The newest number in the journal counts, so an
    /// answered id is never taken twice.
    ///
    /// It follows the reservation's rule: a request that Claude declined is
    /// over once another grant is asked for, and any other unfinished request
    /// comes first. The reservation would resume that one for a new id too, but
    /// it then records the new id as answered by the old request. The automatic
    /// ids are fixed per grant use, so that use would be lost. The caller
    /// therefore repeats the old request under the old id.
    pub(crate) fn claude_spend_fence(
        &self,
        account_id: &str,
        first_id: &str,
        grant_id: &str,
        now: DateTime<Utc>,
    ) -> Result<ClaudeSpendFence, JournalError> {
        let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
        let records = self.journal.records()?;
        let mut own = records
            .iter()
            .filter(|record| record.is_for(CLAUDE_PROVIDER, account_id));
        // The newest finished request for this use, and whether any of them
        // got a final answer.
        let (mut newest, mut finished) = (0, false);
        for record in own.clone() {
            if let Some(number) = record
                .request_ids()
                .filter_map(|id| crate::claude_resets::request_number(first_id, id))
                .max()
                .filter(|_| record.status != JournalStatus::Pending)
            {
                newest = newest.max(number);
                if record.outcome != Some(ConsumeOutcome::NothingToReset) {
                    finished = true;
                } else if inside_spend_bound(parse_record_latest_time(record)?, now) {
                    return Ok(ClaudeSpendFence::LimitNotReached);
                }
            }
            // Whatever became of it, a request holds the bound.
            if record.status != JournalStatus::Resolved
                && inside_spend_bound(parse_record_latest_time(record)?, now)
            {
                return Ok(ClaudeSpendFence::Recent);
            }
        }
        if recent_spend_bound_at(&records, CLAUDE_PROVIDER, account_id, now)?.is_some() {
            return Ok(ClaudeSpendFence::Recent);
        }
        if finished {
            return Ok(ClaudeSpendFence::Answered);
        }
        let pending = own.find(|record| record.status == JournalStatus::Pending);
        Ok(match pending {
            Some(RedemptionRecord {
                claude_grant_id: Some(ClaudeGrantId(first)),
                claude_declined,
                redeem_request_id,
                ..
            }) if !claude_declined || first == grant_id => ClaudeSpendFence::Unfinished {
                request_id: redeem_request_id.clone(),
                grant_id: first.clone(),
            },
            // The reservation abandons a declined request for another grant, and
            // one that names no grant.
            _ if newest == 0 => ClaudeSpendFence::Open {
                request_id: first_id.to_string(),
            },
            _ => crate::claude_resets::request_id_after(first_id, newest)
                .map_or(ClaudeSpendFence::Answered, |request_id| {
                    ClaudeSpendFence::Open { request_id }
                }),
        })
    }

    /// The journal lock is shared with automatic ticks, including when automatic
    /// spending is disabled. No provider policy can replace the durable fence.
    pub async fn use_saved_reset(
        &self,
        account_id: &str,
        request_id: &str,
        now: DateTime<Utc>,
        transport: &dyn ResetTransport,
        request: &ResetRequest,
        timeout: Duration,
    ) -> SavedResetResult {
        self.manual_redeem(
            CODEX_PROVIDER,
            account_id,
            request_id,
            now,
            None,
            move |provider_request_id, credit_id| async move {
                match tokio::time::timeout(
                    timeout,
                    transport.consume_manual(request, &provider_request_id, credit_id.as_deref()),
                )
                .await
                {
                    Ok(Ok(body)) => normalize_consume_response(&body).map_err(|_| {
                        SavedResetError::ProviderRefused(crate::http::scrubbed_refusal_excerpt(
                            &body,
                            [request.bearer.as_str()],
                        ))
                    }),
                    Ok(Err(error)) => {
                        request.report_auth_failure(&error);
                        match error {
                            FetchError::ProviderStatus(status, excerpt) if status < 500 => {
                                Err(SavedResetError::ProviderRefused(excerpt))
                            }
                            FetchError::Unauthorized(excerpt) => {
                                Err(SavedResetError::ProviderRefused(excerpt))
                            }
                            error => Err(SavedResetError::ProviderUnavailable(error.to_string())),
                        }
                    }
                    Err(_) => Err(SavedResetError::ProviderUnavailable(
                        "consume timed out".into(),
                    )),
                }
            },
        )
        .await
    }

    /// Spend one of `provider`'s saved resets for `account_id` by running
    /// `post`, fenced by the journal whatever the provider.
    ///
    /// A request id already resolved replays its stored outcome without running
    /// `post`. An older pending request is resumed under its original id and
    /// selector, not replaced. Reservations inside the spend bound can refuse a
    /// new id, and recent resolutions can refuse even a pending retry. The
    /// attempt is recorded before `post`; an error leaves it pending, but a
    /// later press for another grant doesn't resume a request Claude declined.
    pub async fn manual_redeem<F, Fut>(
        &self,
        provider: &str,
        account_id: &str,
        request_id: &str,
        now: DateTime<Utc>,
        grant: Option<&str>,
        post: F,
    ) -> SavedResetResult
    where
        F: FnOnce(String, Option<String>) -> Fut,
        Fut: std::future::Future<Output = Result<ConsumeOutcome, SavedResetError>>,
    {
        let reserved = {
            let _guard = self.lock_for_reservation();
            self.reserve_attempt(provider, account_id, request_id, now, grant)
        };
        self.send_reserved(provider, account_id, now, reserved, post)
            .await
    }

    /// [`Self::manual_redeem`] for an automatic use of a Claude reset:
    /// `permitted` decides once more when the journal lock is held, because the
    /// wait for that lock can take time too. `None` means that it was not
    /// permitted, and then nothing is written or sent. `permitted` must not use
    /// the journal.
    pub(crate) async fn redeem_claude_if_permitted<F, Fut>(
        &self,
        account_id: &str,
        request_id: &str,
        now: DateTime<Utc>,
        grant: Option<&str>,
        permitted: impl FnOnce() -> bool,
        post: F,
    ) -> Option<SavedResetResult>
    where
        F: FnOnce(String, Option<String>) -> Fut,
        Fut: std::future::Future<Output = Result<ConsumeOutcome, SavedResetError>>,
    {
        let reserved = {
            let _guard = self.lock_for_reservation();
            if !permitted() {
                return None;
            }
            self.reserve_attempt(CLAUDE_PROVIDER, account_id, request_id, now, grant)
        };
        Some(
            self.send_reserved(CLAUDE_PROVIDER, account_id, now, reserved, post)
                .await,
        )
    }

    /// Reserve a redemption and record its attempt. The caller holds
    /// `journal_io`.
    fn reserve_attempt(
        &self,
        provider: &str,
        account_id: &str,
        request_id: &str,
        now: DateTime<Utc>,
        grant: Option<&str>,
    ) -> Result<ManualReservation, JournalError> {
        self.journal
            .reserve_manual_with_grant(provider, account_id, request_id, now, grant)
            .and_then(|reservation| {
                if let ManualReservation::Pending { request_id, .. } = &reservation {
                    self.journal
                        .record_attempt_for(provider, account_id, request_id, now)?;
                }
                Ok(reservation)
            })
    }

    /// Run `post` for a reservation that needs it, and resolve the record or
    /// note that Claude declined it.
    async fn send_reserved<F, Fut>(
        &self,
        provider: &str,
        account_id: &str,
        now: DateTime<Utc>,
        reserved: Result<ManualReservation, JournalError>,
        post: F,
    ) -> SavedResetResult
    where
        F: FnOnce(String, Option<String>) -> Fut,
        Fut: std::future::Future<Output = Result<ConsumeOutcome, SavedResetError>>,
    {
        let unavailable =
            |error: JournalError| SavedResetError::ProviderUnavailable(error.to_string());
        let (provider_request_id, selector) = match reserved {
            Ok(ManualReservation::Resolved(outcome, resolved_at)) => {
                return SavedResetResult {
                    result: Ok((outcome, resolved_at)),
                    consume_attempted: false,
                }
            }
            Ok(ManualReservation::RecentlyReset(at)) => {
                return SavedResetResult::before_post(SavedResetError::RecentlyReset(at))
            }
            Ok(ManualReservation::NothingToReset) => {
                return SavedResetResult {
                    result: Ok((ConsumeOutcome::NothingToReset, now)),
                    consume_attempted: false,
                }
            }
            Err(error) => return SavedResetResult::before_post(unavailable(error)),
            Ok(ManualReservation::Pending {
                request_id,
                grant,
                credit_id,
            }) => (request_id, grant.map(|grant| grant.0).or(credit_id)),
        };
        let result = post(provider_request_id.clone(), selector).await;
        if let Err(SavedResetError::ProviderDeclined { .. }) = &result {
            let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
            // The refusal is still the answer when it can't be noted; the
            // request then stays pending as after any other failure.
            if let Err(error) =
                self.journal
                    .mark_declined(provider, account_id, &provider_request_id)
            {
                eprintln!("{LOG_TAG} {provider} reset journal: refusal not recorded account_id={account_id}: {error}");
            }
        }
        let result = result.and_then(|outcome| {
            let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
            // Concurrent retries use the same upstream id. The first resolution
            // wins locally too, so a late already_redeemed cannot replace reset.
            if let Some(record) =
                self.journal
                    .records()
                    .map_err(unavailable)?
                    .iter()
                    .find(|record| {
                        record.is_for(provider, account_id)
                            && record.redeem_request_id == provider_request_id
                            && record.status == JournalStatus::Resolved
                    })
            {
                return record.outcome().map_err(unavailable);
            }
            let resolved_at = self
                .journal
                .resolve_for(provider, account_id, &provider_request_id, outcome)
                .map_err(unavailable)?;
            Ok((outcome, resolved_at))
        });
        SavedResetResult {
            result,
            consume_attempted: true,
        }
    }

    fn account_mutation(&self, account_id: &str) -> Arc<AccountMutation> {
        self.accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(account_id.to_string())
            .or_default()
            .clone()
    }

    /// Evaluate, reserve, mutate, and resolve without ever holding a standard
    /// mutex guard across an await point.
    pub async fn process_tick(
        &self,
        account_id: &str,
        input: ResetTickInput,
        transport: &dyn ResetTransport,
        request: &ResetRequest,
    ) -> ResetTickResult {
        self.process_tick_with_timeout(account_id, input, transport, request, CONSUME_TIMEOUT)
            .await
    }

    pub async fn process_tick_with_timeout(
        &self,
        account_id: &str,
        input: ResetTickInput,
        transport: &dyn ResetTransport,
        request: &ResetRequest,
        consume_timeout: Duration,
    ) -> ResetTickResult {
        if !input.armed {
            self.announce_withheld(account_id, None);
            return ResetTickResult::disarmed(&input);
        }

        let coordinator_started = Instant::now();
        let sibling = self.sibling_with_headroom(account_id, coordinator_started);
        let unknown_sibling = self.unknown_sibling(account_id, coordinator_started);
        let sibling_may_have_headroom = sibling.is_some() || unknown_sibling.is_some();
        let account_wall_lift = qualifying_account_wall_lift(
            input.account_wall_redemption_lift,
            input.now,
            input.account_wall_min_reset_secs,
        );
        // ONE EXHAUSTION REDEMPTION ACROSS ALL ACCOUNTS, BY THE RIGHT ACCOUNT.
        // The sibling rule holds an account at its quota limit back until every
        // other served account has a fresh reading showing the same. Once true each
        // sees no roomy or unknown sibling, so without the two rules below all of them
        // would redeem, on the same tick or on neighbouring ones.
        //
        // First, only one walled account is the candidate: the one whose wall
        // lifts latest (see `redeems_first`). The others wait; the one that
        // resets soon by itself keeps its credit.
        //
        // Second, after any account redeems, no other account's exhaustion
        // redemption fires until the redeemed account is read again or
        // `CROSS_ACCOUNT_BOUND_SECS` passes. Until that reading, the table still
        // holds the redeemed account's pre-reset reading (at its wall), and a
        // restart empties the table altogether, so this fence reads the
        // durable redemption journal, whose spend records survive a restart.
        // A fresh usage reading taken after redemption is the evidence that can
        // release this cross-account restriction early.
        //
        // Neither rule touches the expiry trigger: a credit about to lapse is
        // lost whether or not anyone needs capacity. Both kinds of redemption
        // are still spaced by `PROVIDER_REDEMPTION_FLOOR_SECS` in the journal.
        // Use the legacy ordering when every account is known to be walled.
        // Otherwise only accounts that qualify for the exception can win; an
        // account that could not redeem would leave the others waiting for nothing.
        let chosen_instead = if sibling_may_have_headroom {
            account_wall_lift.and_then(|own_lift| {
                self.choose_exhaustion_candidate(
                    account_id,
                    Some(own_lift),
                    coordinator_started,
                    |reading| {
                        qualifying_account_wall_lift(
                            reading.account_wall_redemption_lift,
                            input.now,
                            input.account_wall_min_reset_secs,
                        )
                        .map(Some)
                    },
                )
            })
        } else {
            self.chosen_instead_of(account_id, input.facts.wall_lifts_at, coordinator_started)
        };
        let account = self.account_mutation(account_id);
        let (reserved_post, trigger, no_post_result) = {
            let mut account_state = account
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // THIS IS A FAST PATH, NOT THE FENCE, and the difference is worth
            // knowing before anyone rearranges either half.
            //
            // Measured 2026-09-20: replacing this condition with `false` -- so a
            // second concurrent caller walks straight past it -- reddens NOTHING.
            // The journal's durable 30-minute spend bound catches it one layer
            // down, and forcing THAT open reddens four tests by name, including
            // `registry_scheduler_two_codex_units_same_account_send_one_consume_post`
            // and its real-provider twin.
            //
            // So the dangerous edit is the opposite of the one it looks like.
            // Deleting this costs a little redundant journal I/O and a worse
            // `pending` signal. Weakening the journal bound while trusting this to
            // cover it SPENDS A CREDIT TWICE -- and the state mutex here is held
            // only until the POST is awaited, so it cannot serialise anything
            // across a restart, which is precisely the window the journal exists
            // for.
            //
            // The condition that makes this live rather than theoretical: one
            // account can be served by two slots (a local lane and a vault handle
            // resolving the same identity), and the refresher fetches due slots
            // concurrently. Confirmed on this host by the dedup census --
            // codex 7b66addd is contested right now.
            if account_state.in_flight {
                let trigger = evaluate_trigger(&TriggerInput {
                    armed: true,
                    now: input.now,
                    earliest_expiry: input.earliest_expiry,
                    auto_use_resets_secs: input.auto_use_resets_secs,
                    any_used_floor: input.facts.any_used_floor,
                    at_wall: input.facts.at_wall,
                    pending: true,
                    spend_bound_allows: false,
                    before_post_cutoff: input.elapsed_since_attempt_start < PRE_POST_CUTOFF,
                    sibling_has_headroom: sibling_may_have_headroom,
                    account_wall_redemption_allowed: account_wall_lift.is_some(),
                    exhaustion_deferred: chosen_instead.is_some(),
                });
                let withheld = input.should_announce_withholding().then(|| {
                    withheld_line(
                        account_id,
                        "pending",
                        "an earlier banked reset is still pending",
                    )
                });
                self.announce_withheld(account_id, withheld.as_deref());
                return ResetTickResult {
                    armed: true,
                    relax_eligible: false,
                    consume_attempted: false,
                    pending: true,
                    journal_ok: true,
                    outcome: None,
                    trigger,
                    withheld,
                    used: None,
                };
            }

            let journal_state = {
                let _journal_guard = self
                    .journal_io
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                self.journal.inspect_account(account_id, Utc::now())
            };
            let journal_state = match journal_state {
                Ok(state) => state,
                Err(error) => {
                    eprintln!(
                    "{LOG_TAG} warning: codex reset journal unavailable for account_id={account_id}: {error}; tick disarmed"
                );
                    return ResetTickResult::disarmed(&input);
                }
            };

            let before_post_cutoff = input
                .elapsed_since_attempt_start
                .saturating_add(coordinator_started.elapsed())
                < PRE_POST_CUTOFF;
            let redeemed_elsewhere =
                self.unreleased_redemption(&journal_state.recent_elsewhere, coordinator_started);
            let trigger = evaluate_trigger(&TriggerInput {
                armed: true,
                now: input.now,
                earliest_expiry: input.earliest_expiry,
                auto_use_resets_secs: input.auto_use_resets_secs,
                any_used_floor: input.facts.any_used_floor,
                at_wall: input.facts.at_wall,
                pending: journal_state.pending_id.is_some(),
                spend_bound_allows: journal_state.spend_bound_allows,
                before_post_cutoff,
                sibling_has_headroom: sibling_may_have_headroom,
                account_wall_redemption_allowed: account_wall_lift.is_some(),
                exhaustion_deferred: chosen_instead.is_some() || redeemed_elsewhere.is_some(),
            });
            // A pending id represents an already-triggered logical redemption. Retry
            // that same id even if the current usage no longer triggers, so a crash
            // after a landed POST can promptly resolve as `already_redeemed` instead
            // of leaving an unresolved record for a day.
            let pending_retry_interval_elapsed = account_state
                .last_post_at
                .is_none_or(|last_post_at| last_post_at.elapsed() >= PENDING_RETRY_INTERVAL);
            let may_retry_pending = journal_state.pending_id.is_some()
                && before_post_cutoff
                && pending_retry_interval_elapsed;
            let should_reserve = trigger.fire;

            let reservation = if should_reserve || may_retry_pending {
                let _journal_guard = self
                    .journal_io
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                self.journal
                    .reserve_with_credit(account_id, Utc::now(), input.credit_id.as_deref())
            } else {
                Ok(if journal_state.pending_id.is_some() {
                    Reservation::ExistingPending(journal_state.pending_id.clone().unwrap())
                } else if !journal_state.spend_bound_allows {
                    Reservation::SpendBound
                } else {
                    Reservation::NoAction
                })
            };
            let reservation = match reservation {
                Ok(reservation) => reservation,
                Err(error) => {
                    eprintln!(
                    "{LOG_TAG} warning: codex reset reserve failed for account_id={account_id}: {error}; tick disarmed"
                );
                    return ResetTickResult::disarmed(&input);
                }
            };
            let reservation_is_pending = matches!(
                &reservation,
                Reservation::New(_) | Reservation::ExistingPending(_)
            );
            let still_before_post_cutoff = input
                .elapsed_since_attempt_start
                .saturating_add(coordinator_started.elapsed())
                < PRE_POST_CUTOFF;
            let (request_id, blocked) = match reservation {
                Reservation::New(id) if should_reserve && still_before_post_cutoff => {
                    use crate::saved_resets::Why;
                    let why = if trigger.expiry_trigger {
                        Why::BeforeExpiry
                    } else if sibling_may_have_headroom {
                        Why::AccountAtLimit
                    } else {
                        Why::WorkWouldStop
                    };
                    let mut started = self.started.lock().unwrap_or_else(|p| p.into_inner());
                    started.insert(id.clone(), (why, 0));
                    (Some(id), None)
                }
                Reservation::ExistingPending(id)
                    if may_retry_pending && still_before_post_cutoff =>
                {
                    (Some(id), None)
                }
                blocked => (None, Some(blocked)),
            };
            let withheld = blocked.and_then(|blocked| {
                let diagnose = input.should_announce_withholding();
                if let Reservation::ProviderFloor(last) = blocked {
                    let detail = format!(
                        "account_id={} redeemed a banked reset at {}, and at most one \
                         redemption per {}s is allowed across all codex accounts",
                        last.account_id,
                        crate::rfc3339_canonical(last.at),
                        PROVIDER_REDEMPTION_FLOOR_SECS
                    );
                    // Keep the existing expiry-only refusal when no window is full.
                    return Some(if diagnose {
                        withheld_line(account_id, "provider_floor", detail)
                    } else {
                        format!("codex reset refused for account_id={account_id}: {detail}")
                    });
                }
                if !diagnose {
                    return None;
                }

                // A first cutoff can prevent a reservation; a second can stop a
                // reserved request after journal I/O. Use both actual decisions.
                let cutoff = match blocked {
                    Reservation::New(_) => !still_before_post_cutoff,
                    Reservation::ExistingPending(_) => {
                        !still_before_post_cutoff
                            && journal_state.pending_id.is_some()
                            && pending_retry_interval_elapsed
                    }
                    Reservation::NoAction => {
                        !before_post_cutoff && (trigger.expiry_trigger || trigger.exhaustion_trigger)
                    }
                    _ => false,
                };
                let line = |reason, detail| withheld_line(account_id, reason, detail);
                if cutoff {
                    return Some(line("cutoff", "the pre-POST cutoff passed"));
                }
                if matches!(blocked, Reservation::ExistingPending(_)) {
                    return Some(line("pending", "an earlier banked reset is still pending"));
                }
                if matches!(blocked, Reservation::SpendBound) {
                    return Some(line("spend_bound", "the account's redemption cooldown is active"));
                }
                if !input.facts.at_wall {
                    return Some(line("limit_not_reported", "a window is full, but the provider has not reported its limit reached"));
                }
                if sibling_may_have_headroom && account_wall_lift.is_none() {
                    if input.account_wall_min_reset_secs > 0 {
                        if input.facts.limit_window_without_reset {
                            return Some(line("limit_window_without_reset", "a window at its limit has no usable reset time"));
                        }
                        if sibling.is_some() && input.account_wall_redemption_lift.is_some() {
                            return Some(line("reset_sooner_than_threshold", "the account resets sooner than the configured threshold and a sibling has room"));
                        }
                    }
                    return if let Some(sibling) = sibling.as_deref() {
                        Some(withheld_line(account_id, "sibling_has_room", format_args!(
                            "at its wall, but account_id={sibling} has room, so the banked reset is kept"
                        )))
                    } else {
                        unknown_sibling.as_deref().map(|unknown| withheld_line(account_id, "sibling_unknown", format_args!(
                            "sibling unknown ({unknown}), so the banked reset is kept"
                        )))
                    };
                }
                if let Some(redeemed) = redeemed_elsewhere {
                    return Some(withheld_line(account_id, "deferred", format_args!(
                        "at its wall, but account_id={} redeemed a banked reset at {} and has not \
                         been read since, so only one account redeems at a time",
                        redeemed.account_id,
                        crate::rfc3339_canonical(redeemed.at)
                    )));
                }
                chosen_instead.as_ref().map(|chosen| {
                    withheld_line(account_id, "deferred", format_args!(
                        "at its wall until {}, but account_id={} is walled until {}, later, so only \
                         that account redeems and this banked reset is kept",
                        describe_lift(if sibling_may_have_headroom {
                            account_wall_lift
                        } else {
                            input.facts.wall_lifts_at
                        }),
                        chosen.account_id,
                        describe_lift(chosen.wall_lifts_at)
                    ))
                })
            });
            self.announce_withheld(account_id, withheld.as_deref());
            let no_post_result = request_id.is_none().then(|| {
                let pending = reservation_is_pending || journal_state.pending_id.is_some();
                ResetTickResult {
                    armed: true,
                    relax_eligible: reporting_eligible(true, &input.facts, false, pending, true),
                    consume_attempted: false,
                    pending,
                    journal_ok: true,
                    outcome: None,
                    trigger,
                    withheld,
                    used: None,
                }
            });
            let reserved_post = if let Some(request_id) = request_id {
                let attempt_recorded = {
                    let _journal_guard = self
                        .journal_io
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    self.journal.record_attempt_returning_credit_id(
                        CODEX_PROVIDER,
                        account_id,
                        &request_id,
                        Utc::now(),
                    )
                };
                let credit_id = match attempt_recorded {
                    Ok(credit_id) => credit_id,
                    Err(error) => {
                        eprintln!(
                            "{LOG_TAG} warning: codex reset attempt record failed for account_id={account_id}: {error}; tick disarmed"
                        );
                        return ResetTickResult::disarmed(&input);
                    }
                };
                account_state.in_flight = true;
                account_state.last_post_at = Some(Instant::now());
                Some((request_id, credit_id))
            } else {
                None
            };
            (reserved_post, trigger, no_post_result)
        };
        let Some((request_id, credit_id)) = reserved_post else {
            drop(account);
            self.prune_account_mutexes();
            return no_post_result.expect("a missing request id has a no-POST result");
        };
        let in_flight = InFlightReset {
            account: Arc::clone(&account),
        };

        let response = tokio::time::timeout(
            consume_timeout,
            transport.consume(request, &request_id, credit_id.as_deref()),
        )
        .await;
        let outcome = match response {
            Ok(Ok(body)) => match normalize_consume_response(&body) {
                Ok(outcome) => Some(outcome),
                Err(error) => {
                    eprintln!(
                        "{LOG_TAG} warning: codex reset response invalid account_id={account_id} redeem_request_id={request_id}: {error}"
                    );
                    None
                }
            },
            Ok(Err(error)) => {
                request.report_auth_failure(&error);
                eprintln!(
                    "{LOG_TAG} warning: codex reset POST failed account_id={account_id} redeem_request_id={request_id}: {error}"
                );
                None
            }
            Err(_) => {
                eprintln!(
                    "{LOG_TAG} warning: codex reset POST timed out account_id={account_id} redeem_request_id={request_id}"
                );
                None
            }
        };

        let used = {
            let mut started = self.started.lock().unwrap_or_else(|p| p.into_inner());
            let (why, attempts) = started
                .get_mut(&request_id)
                .map(|(why, attempts)| {
                    *attempts += 1;
                    (Some(*why), *attempts)
                })
                .unwrap_or_default();
            if outcome.is_some() {
                started.remove(&request_id);
            }
            // To a first request, `already_redeemed` says that something else
            // used the credit.
            let happened = outcome == Some(ConsumeOutcome::Reset)
                || (outcome == Some(ConsumeOutcome::AlreadyRedeemed) && attempts > 1);
            why.filter(|_| happened)
                .map(|why| (request_id.clone(), why))
        };
        let mut journal_ok = true;
        let mut pending = true;
        if let Some(outcome) = outcome {
            {
                let _account_guard = account
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let _journal_guard = self
                    .journal_io
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Err(error) = self.journal.resolve(account_id, &request_id, outcome) {
                    journal_ok = false;
                    eprintln!(
                        "{LOG_TAG} warning: codex reset resolve failed account_id={account_id} redeem_request_id={request_id}: {error}; tick disarmed"
                    );
                } else {
                    pending = false;
                }
            }
        }

        drop(in_flight);
        drop(account);
        self.prune_account_mutexes();
        ResetTickResult {
            armed: journal_ok,
            relax_eligible: false,
            consume_attempted: true,
            pending,
            journal_ok,
            outcome,
            trigger,
            withheld: None,
            used,
        }
    }

    fn prune_account_mutexes(&self) {
        let retained_accounts: HashSet<String> = {
            let _journal_guard = self
                .journal_io
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match self.journal.records() {
                Ok(records) => records
                    .into_iter()
                    .map(|record| record.seat_key())
                    .collect(),
                Err(_) => return,
            }
        };
        self.accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain(|account_id, account| {
                retained_accounts.contains(account_id) || Arc::strong_count(account) > 1
            });
    }
}

#[cfg(test)]
mod saved_reset_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RateWindow, Usage};

    #[test]
    fn seat_keys_round_trip_without_an_ambiguous_account() {
        use crate::codex::canonical_account_id;

        for account in [
            "00000000-0000-4000-8000-000000000001",
            "workspace-2",
            "person=x",
        ] {
            let canonical = canonical_account_id(Some(format!(" {account}\t"))).unwrap();
            for person in [None, Some("A2"), Some("person-2_3.4:5")] {
                assert_eq!(
                    split_seat_key(&seat_key(&canonical, person)),
                    (account, person)
                );
            }
        }
        for whitespace in [' ', '\t', '\n', '\x0b', '\x0c', '\r'] {
            let key = canonical_account_id(Some(format!("acct{whitespace}person=x")))
                .map(|account| seat_key(&account, None));
            assert_eq!(key, None);
        }
    }

    /// Facts describing an account with room left and no wall reported.
    fn relaxable_facts() -> UsageFacts {
        UsageFacts::from_usage(&usage_at(70.0), Some(false))
    }

    /// Every condition guarding relaxed output must be load-bearing.
    ///
    /// When this returns true the module publishes `usedPercent: 0` for an
    /// account that is really part-way through its quota, on the promise that a
    /// banked credit will reset the window before it runs out. Consumers pace on
    /// that zero, so each condition is what keeps the promise honest: relaxing
    /// without one claims capacity that may not exist, and the consumer has no
    /// way to tell the difference.
    ///
    /// Asserted here rather than through the tick that calls it, because a test
    /// driving the whole tick fixes every input at once and cannot show which
    /// A window at its limit blocks relaxation even when the upstream says the
    /// account is not limited.
    ///
    /// `limit_reached` describes whichever window the upstream is currently
    /// enforcing, which is typically the shortest one. A longer window can sit
    /// at its limit while that flag reads false -- so the two disagree, and the
    /// percent check is the only thing that notices.
    ///
    /// Relaxing here would publish `usedPercent: 0` for an account whose weekly
    /// allowance is spent, on the promise that a banked credit will restore it.
    /// A consumer cannot tell that zero from an idle account and keeps routing
    /// work to it.
    ///
    /// Separate from the gate test below because that one sets both signals at
    /// once: an account reported as limited *and* at 100%. Either term alone
    /// refuses that fixture, so it cannot show that both are required.
    /// A per-test scratch directory, removed when the returned guard drops and
    /// kept for inspection when the test panicked. Built on the crate's shared
    /// [`crate::tests::ResetTempDir`] rather than adding a dependency.
    ///
    /// Each directory gets a process-wide sequence number, and that is
    /// load-bearing: two tests in this file once briefly shared a directory
    /// because they were given the same label and a timestamp resolved
    /// identically -- one test then read the other's journal and failed with a
    /// confusing mismatch. A monotonic counter makes a collision impossible
    /// regardless of what labels callers choose.
    fn scratch_dir(label: &str) -> crate::tests::ResetTempDir {
        crate::tests::ResetTempDir::with_prefix("insula-journal", label)
    }

    fn tick_credits(count: usize, expiry: DateTime<Utc>) -> CreditsSnapshot {
        CreditsSnapshot {
            available: (0..count)
                .map(|index| ResetCredit {
                    id: format!("credit-{index}"),
                    expires_at: expiry,
                })
                .collect(),
            reported_available_count: count as u64,
            available_expiries: vec![expiry; count],
        }
    }

    fn tick_facts(percent: f64) -> UsageFacts {
        UsageFacts {
            raw_percents: vec![percent],
            any_used_floor: true,
            at_wall: false,
            wall_clear: true,
            limit_window_without_reset: false,
            wall_lifts_at: None,
        }
    }

    struct JournalEnv {
        values: Vec<(&'static str, std::ffi::OsString)>,
        cwd: PathBuf,
    }

    impl cortexkit_paths::EnvSource for JournalEnv {
        fn var_os(&self, key: &str) -> Option<std::ffi::OsString> {
            self.values
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.clone())
        }
        fn current_dir(&self) -> std::io::Result<PathBuf> {
            Ok(self.cwd.clone())
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_journal_path_bytes_match_the_old_ladder_for_valid_xdg() {
        let scratch = scratch_dir("unix-paths");
        let home = scratch.path().join("home with spaces");
        let absolute = scratch.path().join("xdg-state");
        for xdg in [
            None,
            Some(std::ffi::OsString::new()),
            Some(absolute.into_os_string()),
        ] {
            let mut env = JournalEnv {
                values: vec![("HOME", home.clone().into_os_string())],
                cwd: scratch.path().to_path_buf(),
            };
            if let Some(xdg) = xdg {
                env.values.push(("XDG_STATE_HOME", xdg));
            }
            let old_base = cortexkit_paths::EnvSource::var_os(&env, "XDG_STATE_HOME")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local/state"));
            let old = old_base.join(STATE_SEGMENT).join("redemptions.json");
            assert_eq!(
                journal_path_from(&env, false).unwrap().as_os_str(),
                old.as_os_str()
            );
        }
    }

    #[test]
    fn journal_override_is_verbatim_and_never_adopts_default_records() {
        let scratch = scratch_dir("override");
        let home = scratch.path().join("home");
        let old = home.join(".local/state/cortexkit/insula/redemptions.json");
        RedemptionJournal::new(old.clone())
            .save(&[pending_record("real-account", "old-request")])
            .unwrap();
        let override_dir = scratch.path().join("override");
        let env = JournalEnv {
            values: vec![
                ("HOME", home.clone().into_os_string()),
                ("USERPROFILE", home.into_os_string()),
                ("CK_QUOTA_STATE_DIR", override_dir.clone().into_os_string()),
                ("XDG_STATE_HOME", "relative".into()),
            ],
            cwd: scratch.path().to_path_buf(),
        };
        for windows in [false, true] {
            let journal = RedemptionJournal::from_env_source(&env, windows).unwrap();
            assert_eq!(
                journal.path(),
                override_dir.join("redemptions.json"),
                "CK_QUOTA_STATE_DIR must remain authoritative"
            );
            assert!(
                journal.load().unwrap().is_empty(),
                "an override must never adopt default records"
            );
            assert!(legacy_journal_paths(&env, windows).unwrap().is_empty());
        }
        assert_eq!(
            RedemptionJournal::new(old).load().unwrap()[0].redeem_request_id,
            "old-request"
        );
        let relative_override = JournalEnv {
            values: vec![("CK_QUOTA_STATE_DIR", "scratch-relative".into())],
            cwd: scratch.path().to_path_buf(),
        };
        assert_eq!(
            journal_path_from(&relative_override, false).unwrap(),
            PathBuf::from("scratch-relative/redemptions.json")
        );
    }

    #[test]
    fn relative_xdg_adopts_pending_records_before_using_the_shared_default() {
        let scratch = scratch_dir("relative-xdg");
        let home = scratch.path().join("home");
        let env = JournalEnv {
            values: vec![
                ("HOME", home.clone().into_os_string()),
                ("XDG_STATE_HOME", "relative-state".into()),
            ],
            cwd: scratch.path().to_path_buf(),
        };
        let old = scratch
            .path()
            .join("relative-state/cortexkit/insula/redemptions.json");
        let carried = vec![pending_record("account", "same-pending-id")];
        RedemptionJournal::new(old.clone()).save(&carried).unwrap();
        let journal = RedemptionJournal::from_env_source(&env, false).unwrap();
        assert_eq!(
            journal.path(),
            home.join(".local/state/cortexkit/insula/redemptions.json")
        );
        #[cfg(not(windows))]
        assert_eq!(
            journal.path(),
            cortexkit_paths::with_env(&env)
                .cortexkit_state_dir()
                .unwrap()
                .join("insula/redemptions.json")
        );
        assert_eq!(journal.load().unwrap(), carried);
        assert!(!old.exists());
    }

    #[test]
    fn windows_journal_ladder_migrates_the_old_profile_journal_by_content() {
        let scratch = scratch_dir("windows-paths");
        let profile = scratch.path().join("profile");
        let local = scratch.path().join("local-app-data");
        let mut env = JournalEnv {
            values: vec![
                ("USERPROFILE", profile.clone().into_os_string()),
                ("LOCALAPPDATA", local.clone().into_os_string()),
            ],
            cwd: scratch.path().to_path_buf(),
        };
        let old = profile.join(".local/state/cortexkit/insula/redemptions.json");
        let carried = vec![pending_record("account", "windows-pending-id")];
        RedemptionJournal::new(old.clone()).save(&carried).unwrap();
        let journal = RedemptionJournal::from_env_source(&env, true).unwrap();
        assert_eq!(
            journal.path(),
            local.join("cortexkit/insula/redemptions.json")
        );
        assert_eq!(journal.load().unwrap(), carried);
        assert!(!old.exists());
        env.values.retain(|(key, _)| *key != "LOCALAPPDATA");
        assert_eq!(
            journal_path_from(&env, true).unwrap(),
            profile.join("AppData/Local/cortexkit/insula/redemptions.json")
        );
        let xdg = scratch.path().join("xdg");
        env.values
            .push(("XDG_STATE_HOME", xdg.clone().into_os_string()));
        assert_eq!(
            journal_path_from(&env, true).unwrap(),
            xdg.join("cortexkit/insula/redemptions.json")
        );
    }

    #[test]
    fn windows_journal_migration_preserves_a_divergent_shell_home() {
        let scratch = scratch_dir("windows-shell-home");
        let home = scratch.path().join("shell-home");
        let profile = scratch.path().join("native-profile");
        let local = scratch.path().join("local-data");
        let env = JournalEnv {
            values: vec![
                ("HOME", home.clone().into_os_string()),
                ("USERPROFILE", profile.into_os_string()),
                ("LOCALAPPDATA", local.clone().into_os_string()),
            ],
            cwd: scratch.path().to_path_buf(),
        };
        assert_eq!(old_windows_home_from(&env), Some(home.clone()));
        let old = home.join(".local/state/cortexkit/insula/redemptions.json");
        let carried = vec![pending_record("account", "shell-home-pending-id")];
        RedemptionJournal::new(old.clone()).save(&carried).unwrap();
        let journal = RedemptionJournal::from_env_source(&env, true).unwrap();
        assert_eq!(
            journal.path(),
            local.join("cortexkit/insula/redemptions.json")
        );
        assert_eq!(journal.load().unwrap(), carried);
        assert!(!old.exists());
        let drive_env = JournalEnv {
            values: vec![
                ("HOMEDRIVE", "C:".into()),
                ("HOMEPATH", r"\Users\someone".into()),
            ],
            cwd: scratch.path().to_path_buf(),
        };
        assert_eq!(
            old_windows_home_from(&drive_env),
            Some(PathBuf::from(r"C:\Users\someone"))
        );
    }

    #[test]
    fn windows_two_distinct_old_journals_refuse_adoption_and_keep_every_file() {
        let scratch = scratch_dir("windows-competing-journals");
        let home = scratch.path().join("shell-home");
        let profile = scratch.path().join("native-profile");
        let local = scratch.path().join("local-data");
        let mut env = JournalEnv {
            values: vec![
                ("HOME", home.clone().into_os_string()),
                ("USERPROFILE", profile.clone().into_os_string()),
                ("LOCALAPPDATA", local.clone().into_os_string()),
            ],
            cwd: scratch.path().to_path_buf(),
        };
        // Built exactly as the resolver builds them: the refusal names both paths,
        // and on Windows a single ".local/state/..." literal keeps its forward
        // slashes while separate joins insert backslashes, so the two spellings
        // of one file would compare unequal as strings.
        let old_path = |base: &Path| {
            base.join(".local/state")
                .join(STATE_SEGMENT)
                .join("redemptions.json")
        };
        let home_old = old_path(&home);
        let profile_old = old_path(&profile);
        let shell_records = vec![pending_record("shell", "shell-pending-id")];
        let profile_records = vec![pending_record("native", "native-pending-id")];
        RedemptionJournal::new(home_old.clone())
            .save(&shell_records)
            .unwrap();
        RedemptionJournal::new(profile_old.clone())
            .save(&profile_records)
            .unwrap();
        let error = match RedemptionJournal::from_env_source(&env, true) {
            Ok(_) => panic!("two old journals must not choose an authoritative source"),
            Err(error) => error,
        };
        assert!(error.to_string().contains(&home_old.display().to_string()));
        assert!(error
            .to_string()
            .contains(&profile_old.display().to_string()));
        assert!(!local.join("cortexkit/insula/redemptions.json").exists());
        assert_eq!(
            RedemptionJournal::new(home_old).load().unwrap(),
            shell_records
        );
        assert_eq!(
            RedemptionJournal::new(profile_old).load().unwrap(),
            profile_records
        );
        env.values.push((
            "CK_QUOTA_STATE_DIR",
            scratch.path().join("override").into_os_string(),
        ));
        assert!(RedemptionJournal::from_env_source(&env, true)
            .unwrap()
            .load()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn identical_reset_ticks_emit_only_once() {
        let logger = ResetTickLogger::default();
        let now = Utc::now();
        let facts = tick_facts(45.0);
        let credits = tick_credits(2, now);

        assert!(logger.emit(
            Some("account-a"),
            Some(&facts),
            Some(&credits),
            Some(now),
            true,
            true,
        ));
        assert!(!logger.emit(
            Some("account-a"),
            Some(&facts),
            Some(&credits),
            Some(now),
            true,
            true,
        ));
    }

    #[test]
    fn every_reset_tick_field_change_emits() {
        let now = Utc::now();
        let facts = tick_facts(45.0);
        let changed_facts = tick_facts(46.0);
        let credits = tick_credits(2, now);
        let changed_credits = tick_credits(1, now);

        {
            let logger = ResetTickLogger::default();
            assert!(logger.emit(
                Some("account-a"),
                Some(&facts),
                Some(&credits),
                Some(now),
                true,
                true
            ));
            assert!(logger.emit(
                Some("account-a"),
                Some(&changed_facts),
                Some(&credits),
                Some(now),
                true,
                true,
            ));
        }
        {
            let logger = ResetTickLogger::default();
            assert!(logger.emit(
                Some("account-a"),
                Some(&facts),
                Some(&credits),
                Some(now),
                true,
                true
            ));
            assert!(logger.emit(
                Some("account-a"),
                Some(&facts),
                Some(&changed_credits),
                Some(now),
                true,
                true,
            ));
        }
        {
            let logger = ResetTickLogger::default();
            assert!(logger.emit(
                Some("account-a"),
                Some(&facts),
                Some(&credits),
                Some(now),
                true,
                true
            ));
            assert!(logger.emit(
                Some("account-a"),
                Some(&facts),
                Some(&credits),
                Some(now + chrono::Duration::seconds(1)),
                true,
                true,
            ));
        }
        {
            let logger = ResetTickLogger::default();
            assert!(logger.emit(
                Some("account-a"),
                Some(&facts),
                Some(&credits),
                Some(now),
                true,
                true
            ));
            assert!(logger.emit(
                Some("account-a"),
                Some(&facts),
                Some(&credits),
                Some(now),
                false,
                true
            ));
        }
        {
            let logger = ResetTickLogger::default();
            assert!(logger.emit(
                Some("account-a"),
                Some(&facts),
                Some(&credits),
                Some(now),
                true,
                true
            ));
            assert!(logger.emit(
                Some("account-a"),
                Some(&facts),
                Some(&credits),
                Some(now),
                true,
                false
            ));
        }
    }

    #[test]
    fn identical_ticks_for_different_accounts_are_independent() {
        let logger = ResetTickLogger::default();
        let now = Utc::now();
        let facts = tick_facts(45.0);
        let credits = tick_credits(2, now);

        assert!(logger.emit(
            Some("account-a"),
            Some(&facts),
            Some(&credits),
            Some(now),
            true,
            true
        ));
        assert!(logger.emit(
            Some("account-b"),
            Some(&facts),
            Some(&credits),
            Some(now),
            true,
            true
        ));
        assert!(!logger.emit(
            Some("account-a"),
            Some(&facts),
            Some(&credits),
            Some(now),
            true,
            true
        ));
        assert!(!logger.emit(
            Some("account-b"),
            Some(&facts),
            Some(&credits),
            Some(now),
            true,
            true
        ));
    }

    #[test]
    fn first_reset_tick_after_restart_emits_again() {
        let now = Utc::now();
        let facts = tick_facts(45.0);
        let credits = tick_credits(2, now);
        let running_process = ResetTickLogger::default();
        let restarted_process = ResetTickLogger::default();

        assert!(running_process.emit(
            Some("account-a"),
            Some(&facts),
            Some(&credits),
            Some(now),
            true,
            true
        ));
        assert!(restarted_process.emit(
            Some("account-a"),
            Some(&facts),
            Some(&credits),
            Some(now),
            true,
            true
        ));
    }

    /// A pending record, the state whose loss costs money.
    fn pending_record(account: &str, request: &str) -> RedemptionRecord {
        RedemptionRecord {
            manual: false,
            provider: codex_provider(),
            claude_grant_id: None,
            claude_declined: false,
            codex_credit_id: None,
            reply_request_ids: Vec::new(),
            automatic: None,
            account_id: account.to_string(),
            person_id: None,
            redeem_request_id: request.to_string(),
            created_at: "2026-08-20T12:00:00+00:00".to_string(),
            last_attempt_at: None,
            attempt_count: 0,
            status: JournalStatus::Pending,
            outcome: None,
            resolved_at: None,
        }
    }

    /// A consume that burned NO credit still starts the spend cooldown.
    ///
    /// `nothing_to_reset` and `no_credit` cost nothing, so blocking the next
    /// consume for half an hour on their account reads like a bug -- and the tidy
    /// fix, counting only `reset`, removes the only rate limit this module has on
    /// a mutation endpoint. A trigger misfiring in a loop produces exactly these
    /// no-op outcomes, which is the case the fence exists for.
    ///
    /// Pinned so the tidy version fails here rather than in production, where its
    /// symptom is a consume attempt every tick.
    #[test]
    fn a_consume_that_burned_no_credit_still_holds_the_spend_bound() {
        let scratch = scratch_dir("spend-bound-outcome");
        let dir = scratch.path();
        let journal = RedemptionJournal::new(dir.join("redemptions.json"));
        let now = Utc::now();

        for outcome in [ConsumeOutcome::NothingToReset, ConsumeOutcome::NoCredit] {
            let mut record = pending_record("acct-noop", "req-noop");
            record.status = JournalStatus::Resolved;
            record.outcome = Some(outcome);
            record.created_at = now.to_rfc3339();
            record.last_attempt_at = Some(now.to_rfc3339());
            journal.save(&[record]).expect("seed the journal");

            let state = journal
                .inspect_account("acct-noop", now)
                .expect("inspect the seeded account");
            assert!(
                !state.spend_bound_allows,
                "{} burned no credit, but the cooldown is a spend-RATE fence and \
                 must still hold",
                outcome.as_code()
            );
        }
    }

    /// And it releases once the bound has passed.
    ///
    /// The control. Without it, a fence that never allowed a consume at all would
    /// satisfy the test above and disarm the feature entirely.
    #[test]
    fn the_spend_bound_releases_once_it_has_elapsed() {
        let scratch = scratch_dir("spend-bound-elapsed");
        let dir = scratch.path();
        let journal = RedemptionJournal::new(dir.join("redemptions.json"));
        let now = Utc::now();
        // One second past the bound, derived from the constant rather than a
        // number chosen by eye: a hand-picked margin silently under-covers the
        // moment the constant moves.
        let stale = now - chrono::Duration::seconds(SPEND_BOUND_SECS + 1);

        let mut record = pending_record("acct-old", "req-old");
        record.status = JournalStatus::Resolved;
        record.outcome = Some(ConsumeOutcome::NothingToReset);
        record.created_at = stale.to_rfc3339();
        record.last_attempt_at = Some(stale.to_rfc3339());
        journal.save(&[record]).expect("seed the journal");

        let state = journal
            .inspect_account("acct-old", now)
            .expect("inspect the seeded account");
        assert!(
            state.spend_bound_allows,
            "past the bound the fence must release, or the feature never fires again"
        );

        // Just before the bound it still holds, so the release above is the
        // bound elapsing and not a fence that never held at this age.
        let recent = now - chrono::Duration::seconds(SPEND_BOUND_SECS - 1);
        let mut record = pending_record("acct-recent", "req-recent");
        record.status = JournalStatus::Resolved;
        record.outcome = Some(ConsumeOutcome::NothingToReset);
        record.created_at = recent.to_rfc3339();
        record.last_attempt_at = Some(recent.to_rfc3339());
        journal.save(&[record]).expect("seed the journal");
        let state = journal
            .inspect_account("acct-recent", now)
            .expect("inspect the seeded account");
        assert!(
            !state.spend_bound_allows,
            "one second inside the bound the fence must still hold"
        );
    }

    /// A PENDING record outlives the retention horizon; only RESOLVED ones age out.
    ///
    /// THE SCRUB MUST NOT DELETE THE EVIDENCE OF THE THING IT EXISTS FOR. Pending
    /// means a consume was sent and its outcome was never confirmed -- a crash
    /// between the request and the reply. That record carries the `redeem_request_id`
    /// the next attempt REUSES, which is what makes the server's idempotency answer
    /// `already_redeemed` instead of spending a second credit. Prune it and the
    /// retry mints a fresh id, which the server has never seen.
    ///
    /// The guard is one conjunct -- `status == Resolved &&` -- and until 2026-09-06
    /// nothing asserted it. Dropping that clause so age alone decides leaves the
    /// whole suite GREEN: every other test seeds records that are either resolved
    /// or young, so no fixture distinguishes "old" from "old and unresolved".
    ///
    /// The fixture is deliberately BOTH old and pending, and the age is derived
    /// from the constant rather than picked: it is the only shape that separates
    /// the two rules, and a hand-chosen margin stops covering the moment the
    /// constant moves.
    #[test]
    fn a_pending_record_survives_the_resolved_retention_horizon() {
        let scratch = scratch_dir("pending-survives-retention");
        let dir = scratch.path();
        let journal = RedemptionJournal::new(dir.join("redemptions.json"));
        let now = Utc::now();
        let ancient = now - chrono::Duration::seconds(RESOLVED_RETENTION_SECS + 1);

        let mut record = pending_record("acct-pending", "req-unconfirmed");
        record.created_at = ancient.to_rfc3339();
        record.last_attempt_at = Some(ancient.to_rfc3339());
        journal.save(&[record]).expect("seed the journal");

        let state = journal
            .inspect_account("acct-pending", now)
            .expect("inspect the seeded account");
        assert_eq!(
            state.pending_id.as_deref(),
            Some("req-unconfirmed"),
            "an unconfirmed redemption must keep its request id past the retention \
             horizon -- pruning it makes the next attempt mint a fresh id, and a \
             fresh id is a second spend the server cannot recognise as a retry"
        );

        // THE CONTROL, AND MY FIRST ATTEMPT AT IT WAS VACUOUS. It asserted
        // `spend_bound_allows` on an aged RESOLVED record -- which is true whether
        // or not the prune ran, because the record is 7 days old and the spend
        // bound is 30 minutes, so the bound has released either way. Deleting the
        // entire prune reddened nothing.
        //
        // The prune's effect is only observable in the FILE, so read it: seed both
        // records together, inspect once, and see which survived. Without this arm
        // the assertion above would pass just as well against a prune that removes
        // nothing at all.
        let mut resolved = pending_record("acct-resolved", "req-done");
        resolved.status = JournalStatus::Resolved;
        resolved.outcome = Some(ConsumeOutcome::NothingToReset);
        resolved.created_at = ancient.to_rfc3339();
        resolved.last_attempt_at = Some(ancient.to_rfc3339());

        let mut still_pending = pending_record("acct-pending", "req-unconfirmed");
        still_pending.created_at = ancient.to_rfc3339();
        still_pending.last_attempt_at = Some(ancient.to_rfc3339());

        // A resolved record exactly at the horizon is not yet past it, so it is
        // kept: the boundary control for the age rule.
        let at_horizon = now - chrono::Duration::seconds(RESOLVED_RETENTION_SECS);
        let mut boundary = pending_record("acct-boundary", "req-boundary");
        boundary.status = JournalStatus::Resolved;
        boundary.outcome = Some(ConsumeOutcome::NothingToReset);
        boundary.created_at = at_horizon.to_rfc3339();
        boundary.last_attempt_at = Some(at_horizon.to_rfc3339());

        journal
            .save(&[resolved, still_pending, boundary])
            .expect("seed the records");
        journal
            .inspect_account("acct-pending", now)
            .expect("inspect, which prunes as a side effect");

        let surviving: Vec<String> = journal
            .load()
            .expect("read the journal back")
            .into_iter()
            .map(|r| r.account_id)
            .collect();
        assert_eq!(
            surviving,
            vec!["acct-pending".to_string(), "acct-boundary".to_string()],
            "the aged RESOLVED record must be gone and the aged PENDING one must \
             remain -- if both survive the retention rule does nothing, and if \
             both vanish the unconfirmed request id is lost"
        );

        // And the id a caller would actually reuse is still that one: the next
        // reservation for the account answers with the surviving pending id
        // rather than minting a fresh one.
        assert_eq!(
            journal.reserve("acct-pending", now),
            Ok(Reservation::ExistingPending("req-unconfirmed".to_string()))
        );
    }

    /// Only the environment-resolving constructor may migrate.
    ///
    /// THE BUG THIS PINS WAS SHIPPED AND OBSERVED. The migration was briefly run
    /// from `probe_atomic_write`, which every coordinator performs -- including
    /// the ones tests build over temporary directories. The legacy path resolves
    /// from the process environment regardless of where the journal itself
    /// lives, and adoption is defined as "current empty, legacy populated", so a
    /// plain `cargo test` adopted this developer's real redemption records into
    /// a scratch file and deleted the original. The records happened to be
    /// resolved and past retention; on a host with a pending one it would have
    /// destroyed a live fence against spending real money twice.
    ///
    /// ASSERTED OVER THE SOURCE, deliberately, and the first attempt at this
    /// test is why. Driving it through the real constructor cannot work: the
    /// buggy path reads the ENVIRONMENT's legacy location, so a test that seeds
    /// a legacy-shaped file in a scratch directory proves nothing -- reinstating
    /// the bug left it green. Making it observable would mean setting
    /// XDG_STATE_HOME, which is process-global and races every other test here.
    /// What is actually decidable is the property itself: the universal probe
    /// must not consult the environment's previous answer.
    #[test]
    fn only_the_env_constructor_reaches_the_legacy_path() {
        // Production only, through the shared boundary rule: this test's own
        // strings name both functions and must not be read as their bodies.
        let source = crate::tests::production_body(include_str!("codex_resets.rs"));
        // One function's body: from its signature to the closing brace at the
        // signature's own indentation, which rustfmt guarantees. Cutting at the
        // next `fn` instead would read past a body that ends in a nested item
        // or a closure, and stop early at a nested `fn`.
        let body_of = |signature: &str| -> String {
            let start = source
                .find(signature)
                .unwrap_or_else(|| panic!("{signature} must exist"));
            let line_start = source[..start].rfind('\n').map_or(0, |at| at + 1);
            let line = &source[line_start..];
            let indent = &line[..line.len() - line.trim_start().len()];
            let close = format!("\n{indent}}}\n");
            let end = source[start..]
                .find(&close)
                .map_or(source.len(), |at| start + at);
            source[start..end].to_string()
        };
        let body = body_of("fn probe_atomic_write(");
        assert!(
            body.contains("fn probe_atomic_write(") && body.lines().count() > 3,
            "the probe's body was not found: {body}"
        );
        assert!(
            !body.contains("legacy_redemption_journal_path") && !body.contains("adopt_from"),
            "probe_atomic_write runs for EVERY journal including temporary ones, \
             so reaching the environment's legacy path from here lets a test \
             consume real redemption records"
        );
        // Not vacuous: the migration must still exist somewhere, and that
        // somewhere must be the constructor that asked the environment in the
        // first place.
        let from_env_body = body_of("fn from_env_source(");
        assert!(
            from_env_body.contains("adopt_from"),
            "the migration has to live in from_env; if it lives nowhere, a \
             journal at the old location is silently abandoned"
        );
    }

    /// A journal at the pre-rename location is carried across, then removed.
    ///
    /// The rename from `ck-quota` to `insula` could not be a path edit: a
    /// renamed segment finds no file, creates an empty journal, and an empty
    /// journal is indistinguishable from a migrated one -- while every pending
    /// redemption it fenced is free to be spent again. Money, no symptom.
    /// An unreadable journal at the CURRENT path refuses adoption rather than
    /// being overwritten.
    ///
    /// This was `self.load().unwrap_or_default()`, so a corrupt file at the new
    /// path decoded to an empty record set, fell through the "already holds
    /// records" guard, and was OVERWRITTEN by the legacy contents. The records
    /// destroyed that way are the double-spend fence for irreversible credit
    /// redemptions: a pending record is what stops a reused request id being
    /// spent a second time.
    ///
    /// A FAILED READING IS NOT EVIDENCE THAT THERE IS NOTHING TO LOSE. The
    /// corrupt file is left exactly where it is, so an operator can look at it.
    #[test]
    fn an_unreadable_current_journal_refuses_adoption_rather_than_being_overwritten() {
        let scratch = scratch_dir("adopt-unreadable");
        let dir = scratch.path();
        let legacy_dir = dir.join("cortexkit/ck-quota");
        let current_dir = dir.join("cortexkit/insula");
        std::fs::create_dir_all(&legacy_dir).expect("legacy dir");
        std::fs::create_dir_all(&current_dir).expect("current dir");

        let legacy = legacy_dir.join("redemptions.json");
        RedemptionJournal::new(legacy.clone())
            .save(&[pending_record("acct-legacy", "req-legacy")])
            .expect("seed the legacy journal");

        // Not valid JSON, which is what a torn write or a truncated file looks
        // like -- the realistic corruption, rather than a permission error that
        // would need a mode change the test harness may not survive.
        let current_path = current_dir.join("redemptions.json");
        std::fs::write(&current_path, b"{ this is not json").expect("seed a corrupt journal");

        let journal = RedemptionJournal::new(current_path.clone());
        let error = journal
            .adopt_from(&legacy)
            .expect_err("an unreadable current journal must refuse adoption");
        assert!(
            error.to_string().contains("adoption was refused"),
            "the refusal must say why it refused, got {error}"
        );

        assert_eq!(
            std::fs::read(&current_path).expect("the corrupt file must still be there"),
            b"{ this is not json",
            "the unreadable journal must be left untouched for an operator to inspect"
        );
        assert!(
            legacy.exists(),
            "the legacy journal must survive a refused adoption, or its records are \
             lost with nothing holding them"
        );
    }

    #[test]
    fn adoption_readback_rejects_same_count_different_records() {
        let scratch = scratch_dir("adopt-substitution");
        let legacy = scratch.path().join("old.json");
        let journal = RedemptionJournal::new(scratch.path().join("current.json"));
        let carried = vec![pending_record("source-account", "source-id")];
        RedemptionJournal::new(legacy.clone())
            .save(&carried)
            .unwrap();
        let mut substituted = carried.clone();
        substituted[0].redeem_request_id = "different-pending-id".to_string();
        journal.save(&substituted).unwrap();
        let error = journal
            .verify_adoption(&legacy, &carried)
            .expect_err("same-count substituted records must refuse adoption");
        assert!(error.to_string().contains("readback differs"));
        assert_eq!(journal.load().unwrap(), substituted);
        assert_eq!(
            RedemptionJournal::new(legacy.clone()).load().unwrap(),
            carried
        );
        journal.save(&carried).unwrap();
        journal.verify_adoption(&legacy, &carried).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn journal_save_atomically_replaces_the_open_destination() {
        use std::io::Read;
        let scratch = scratch_dir("atomic-save");
        let journal = RedemptionJournal::new(scratch.path().join("redemptions.json"));
        journal
            .save(&[pending_record("account", "old-id")])
            .unwrap();
        let old_bytes = fs::read(journal.path()).unwrap();
        let mut reader = File::open(journal.path()).unwrap();
        let new_records = vec![pending_record("account", "new-id")];
        journal.save(&new_records).unwrap();
        let mut held_bytes = Vec::new();
        reader.read_to_end(&mut held_bytes).unwrap();
        assert_eq!(
            held_bytes, old_bytes,
            "atomic replacement must not overwrite the open destination inode"
        );
        assert_eq!(journal.load().unwrap(), new_records);
        assert_eq!(
            fs::read_dir(scratch.path()).unwrap().count(),
            1,
            "successful replacement must consume its same-folder temp"
        );
    }

    #[cfg(windows)]
    #[test]
    fn journal_save_refuses_a_non_delete_sharing_reader_then_recovers() {
        use std::os::windows::fs::OpenOptionsExt;
        let scratch = scratch_dir("sharing-save");
        let journal = RedemptionJournal::new(scratch.path().join("redemptions.json"));
        let old = vec![pending_record("account", "old-id")];
        journal.save(&old).unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(1 | 2)
            .open(journal.path())
            .unwrap();
        let replacement = vec![pending_record("account", "new-id")];
        journal
            .save(&replacement)
            .expect_err("persistent sharing denial must fail the save");
        assert_eq!(
            journal.load().unwrap(),
            old,
            "a refused save must preserve pending records"
        );
        assert_eq!(
            fs::read_dir(scratch.path()).unwrap().count(),
            1,
            "failed replacement must clean up its temp"
        );
        drop(held);
        journal.save(&replacement).unwrap();
        assert_eq!(journal.load().unwrap(), replacement);
        assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_journal_at_the_old_location_is_adopted_and_the_old_file_removed() {
        let scratch = scratch_dir("adopt");
        let dir = scratch.path();
        let legacy_dir = dir.join("cortexkit/ck-quota");
        let current_dir = dir.join("cortexkit/insula");
        std::fs::create_dir_all(&legacy_dir).expect("legacy dir");
        std::fs::create_dir_all(&current_dir).expect("current dir");

        let legacy = legacy_dir.join("redemptions.json");
        let carried = vec![pending_record("acct-1", "req-1")];
        RedemptionJournal::new(legacy.clone())
            .save(&carried)
            .expect("seed the legacy journal");

        let journal = RedemptionJournal::new(current_dir.join("redemptions.json"));
        journal.adopt_from(&legacy).expect("adoption succeeds");

        let adopted = journal.load().expect("read the adopted journal");
        assert_eq!(adopted.len(), 1, "the pending record must survive the move");
        assert_eq!(adopted[0].redeem_request_id, "req-1");
        assert!(
            !legacy.exists(),
            "the legacy journal must be removed once its contents are verified, \
             or the next reader cannot tell which location is authoritative"
        );
    }

    /// A populated current journal is never overwritten by a legacy one.
    ///
    /// This is the downgrade-then-upgrade case: an older binary wrote to the old
    /// path after the migration. Adopting there would DISCARD the newer records,
    /// which is the same double-spend hazard pointing the other way.
    #[test]
    fn a_populated_journal_is_not_overwritten_by_the_legacy_one() {
        let scratch = scratch_dir("no-overwrite");
        let dir = scratch.path();
        let legacy_dir = dir.join("cortexkit/ck-quota");
        let current_dir = dir.join("cortexkit/insula");
        std::fs::create_dir_all(&legacy_dir).expect("legacy dir");
        std::fs::create_dir_all(&current_dir).expect("current dir");

        let legacy = legacy_dir.join("redemptions.json");
        RedemptionJournal::new(legacy.clone())
            .save(&[pending_record("acct-old", "req-old")])
            .expect("seed the legacy journal");

        let journal = RedemptionJournal::new(current_dir.join("redemptions.json"));
        journal
            .save(&[pending_record("acct-new", "req-new")])
            .expect("seed the current journal");

        journal.adopt_from(&legacy).expect("adoption is a no-op");

        let kept = journal.load().expect("read the current journal");
        assert_eq!(kept.len(), 1);
        assert_eq!(
            kept[0].redeem_request_id, "req-new",
            "the current journal must win; adopting would discard newer records"
        );
        assert!(
            legacy.exists(),
            "the legacy file must be LEFT for inspection rather than deleted, \
             because its records were not carried anywhere"
        );
    }

    #[test]
    fn a_window_at_its_limit_blocks_relaxation_even_when_the_upstream_reports_clear() {
        let mut usage = usage_at(4.0);
        usage.secondary = Some(RateWindow {
            window_kind: None,
            used_percent: 99.5,
            raw_used_percent: None,
            window_minutes: Some(10080),
            resets_at: None,
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: None,
        });

        // The upstream is explicit that it is not currently refusing requests.
        let facts = UsageFacts::from_usage(&usage, Some(false));
        assert!(
            facts.wall_clear,
            "the fixture must model an upstream reporting itself unlimited"
        );
        assert!(
            !facts.at_wall,
            "the fixture must model an account that is not at its wall: only a \
             reported limit is the wall, so the refusal below comes from the \
             relaxation ceiling alone"
        );

        assert!(
            !reporting_eligible(true, &facts, false, false, true),
            "a spent window must block relaxation even when the upstream reports clear"
        );

        // The control: with that window well below its limit, the same inputs do
        // relax -- so the refusal above comes from the percent, not from some
        // other condition of the fixture.
        let healthy = UsageFacts::from_usage(&usage_at(4.0), Some(false));
        assert!(
            reporting_eligible(true, &healthy, false, false, true),
            "an account below its wall must still relax"
        );
    }

    /// condition did the work.
    #[test]
    fn every_condition_guarding_relaxed_output_is_required() {
        let facts = relaxable_facts();

        // The control: with every condition met, relaxation is permitted. Without
        // this the assertions below would pass against a gate that never relaxes
        // at all.
        assert!(
            reporting_eligible(true, &facts, false, false, true),
            "a fresh, below-wall, mutation-free, journal-clean tick must relax"
        );

        // Not armed: the feature is off, or this account has no credits to spend.
        // Relaxing here reports capacity that nothing will ever restore.
        assert!(
            !reporting_eligible(false, &facts, false, false, true),
            "relaxed output must require the feature to be armed"
        );

        // At the wall: the upstream is already refusing. A zero here tells a
        // consumer to keep routing work at an account that cannot serve it.
        let walled = UsageFacts::from_usage(&usage_at(100.0), Some(true));
        assert!(
            !reporting_eligible(true, &walled, false, false, true),
            "relaxed output must require the account to be below its wall"
        );

        // A consume was attempted this tick, so the credit balance is mid-flight:
        // the spend may have failed, and the percents in hand predate its result.
        assert!(
            !reporting_eligible(true, &facts, true, false, true),
            "a tick that attempted a consume must report the true numbers"
        );

        // A journal record is pending, so a previous spend never resolved. Until
        // it does, whether a credit was actually redeemed is unknown.
        assert!(
            !reporting_eligible(true, &facts, false, true, true),
            "an unresolved redemption must report the true numbers"
        );

        // The journal could not be read or written, so double-spend protection is
        // unavailable -- and with it any basis for promising a reset.
        assert!(
            !reporting_eligible(true, &facts, false, false, false),
            "an unusable journal must report the true numbers"
        );
    }

    fn usage_at(percent: f64) -> Usage {
        Usage {
            primary: Some(RateWindow {
                window_kind: None,
                used_percent: percent,
                raw_used_percent: None,
                window_minutes: Some(10080),
                resets_at: None,
                used_count: None,
                total_count: None,
                regeneration: None,
                breakdown: None,
                model_scope: None,
            }),
            ..Usage::default()
        }
    }

    /// Only the upstream's own `limit_reached: true` puts an account at its
    /// wall. A percent, however close to 100, never does.
    ///
    /// Driven from usage rather than by handing `at_wall` in directly. The
    /// trigger tests take it as a parameter, so they exercise what the gate does
    /// with the answer and never how the answer is reached -- and the derivation
    /// is where a wrong rule would live.
    ///
    /// Both directions are asserted because they fail differently. Reading a
    /// percent as the wall spends a credit on an account that still had room,
    /// which cannot be undone: the upstream reports whole percentages, so 99
    /// can hide most of a percent of a weekly window. Ignoring a reported limit
    /// leaves a walled account unrelieved while its credits expire unspent.
    #[test]
    fn only_a_reported_limit_is_the_wall() {
        for percent in [98.9, 99.0, 99.5, 100.0] {
            for limit_reached in [Some(false), None] {
                assert!(
                    !UsageFacts::from_usage(&usage_at(percent), limit_reached).at_wall,
                    "{percent}% with limit_reached {limit_reached:?} must not read as walled"
                );
            }
        }

        // A reported `limit_reached: true` is the wall even when the percent
        // looks low: the upstream knows its own enforcement, and the percent is
        // only an inference from its accounting.
        for percent in [3.0, 100.0] {
            assert!(
                UsageFacts::from_usage(&usage_at(percent), Some(true)).at_wall,
                "a reported limit is the wall at {percent}%"
            );
        }
    }

    /// The used floor stops a credit being spent on an account that has consumed
    /// nothing.
    ///
    /// Without it an expiring credit would be redeemed against an untouched
    /// window, spending something irreplaceable to reset a limit nobody had
    /// approached.
    #[test]
    fn the_used_floor_holds_on_both_sides() {
        assert!(
            !UsageFacts::from_usage(&usage_at(0.9), None).any_used_floor,
            "0.9% is below the floor"
        );
        assert!(
            UsageFacts::from_usage(&usage_at(1.0), None).any_used_floor,
            "1.0% is the floor"
        );
    }

    fn window(percent: f64, resets_at: Option<&str>) -> Option<RateWindow> {
        Some(RateWindow {
            resets_at: resets_at.map(str::to_string),
            ..usage_at(percent).primary.unwrap()
        })
    }

    /// A walled account's wall lifts at the LATEST reset among all its windows,
    /// whatever their percents: the wall is the upstream's statement, which
    /// does not say which window it is about, so every window counts. The
    /// later slot is the one that decides here, so a lookup that read only the
    /// headline window would fail.
    #[test]
    fn the_wall_lifts_when_the_latest_window_resets() {
        let usage = Usage {
            primary: window(100.0, Some("2026-10-03T16:58:00Z")),
            secondary: window(99.5, Some("2026-10-06T05:49:00Z")),
            tertiary: window(40.0, Some("2026-12-01T00:00:00Z")),
            ..Usage::default()
        };
        assert_eq!(
            UsageFacts::from_usage(&usage, Some(true))
                .wall_lifts_at
                .map(crate::rfc3339_canonical),
            Some(crate::rfc3339_canonical(
                DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc)
            ))
        );

        // An account that is not at its wall has no wall to lift, even with a
        // window at 100%.
        for limit_reached in [Some(false), None] {
            assert_eq!(
                UsageFacts::from_usage(&usage, limit_reached).wall_lifts_at,
                None,
                "limit_reached {limit_reached:?}"
            );
        }

        // No window states a reset, so the lift time is unknown (`None`)
        // rather than guessed.
        let unstated = Usage {
            primary: window(100.0, None),
            ..Usage::default()
        };
        assert_eq!(
            UsageFacts::from_usage(&unstated, Some(true)).wall_lifts_at,
            None
        );
    }

    /// A withheld line is logged on the transition, not on every tick.
    #[test]
    fn a_withheld_line_is_announced_once_per_change() {
        let scratch = scratch_dir("announce-once");
        let coordinator =
            ResetCoordinator::new(RedemptionJournal::new(scratch.path().join("r.json"))).unwrap();
        assert!(coordinator.announce_withheld("acct", Some("held by a")));
        assert!(!coordinator.announce_withheld("acct", Some("held by a")));
        assert!(
            coordinator.announce_withheld("other", Some("held by a")),
            "accounts are announced independently"
        );
        assert!(coordinator.announce_withheld("acct", Some("held by b")));
        assert!(!coordinator.announce_withheld("acct", None));
        assert!(
            coordinator.announce_withheld("acct", Some("held by b")),
            "withheld again after a tick that was not"
        );
    }
}
