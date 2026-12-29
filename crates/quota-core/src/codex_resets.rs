//! Codex banked-reset credits, trigger policy, and crash-safe redemption journal.
//!
//! Mutation is fenced by a pending journal record written before every POST. The
//! file lives at `$XDG_STATE_HOME/cortexkit/insula/redemptions.json` (default
//! `~/.local/state/cortexkit/insula/redemptions.json`). Tests and supervised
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
use crate::model::{CreditExpiry, SavedResets};
use crate::provider::{CredentialHandle, FetchError};
use crate::LOG_TAG;

pub const CREDITS_PATH: &str = "/wham/rate-limit-reset-credits";
pub const CONSUME_PATH: &str = "/wham/rate-limit-reset-credits/consume";
pub const CREDITS_TIMEOUT: Duration = Duration::from_secs(8);
pub const CONSUME_TIMEOUT: Duration = Duration::from_secs(8);
pub const CREDIT_SAFETY_MARGIN_SECS: i64 = 60;
/// A window used by less than this is not worth a saved reset.
pub(crate) const USED_FLOOR_PERCENT: f64 = 1.0;
pub const SPEND_BOUND_SECS: i64 = 30 * 60;

/// Minimum time between automatic redemptions of the same provider. Every
/// request in the journal counts, including requests made by hand.
pub const PROVIDER_REDEMPTION_FLOOR_SECS: i64 = 10 * 60;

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
    /// The credit with the earliest expiry that can still be safely redeemed.
    ///
    /// Credits within [`CREDIT_SAFETY_MARGIN_SECS`] of expiring are excluded: a
    /// redemption is not instantaneous, and one raced against its own expiry can
    /// be consumed without resetting anything -- spending an irreplaceable credit
    /// for nothing.
    ///
    pub fn earliest_usable_credit(&self, now: DateTime<Utc>) -> Option<&ResetCredit> {
        let safety_cutoff = now + chrono::Duration::seconds(CREDIT_SAFETY_MARGIN_SECS);
        self.available
            .iter()
            .filter(|credit| credit.expires_at > safety_cutoff)
            .min_by_key(|credit| credit.expires_at)
    }

    /// Whether a credit was listed without an id or an end. It isn't in
    /// `available`, so an id that is missing there may be this one.
    pub(crate) fn has_unnamed(&self) -> bool {
        self.reported_available_count > self.available.len() as u64
            || self.available_expiries.len() > self.available.len()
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
    /// The provider decided against the latest attempt, so it spent nothing. A new
    /// attempt clears this, because its reply can be lost again. (An automatic use
    /// by the shared rule that OpenAI refused is put aside at once instead.)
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
pub(crate) use automatic::{SendError, Unfinished};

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
    RecentlySpent(DateTime<Utc>),
    NothingToReset,
}

/// A request that the journal has; see [`ResetCoordinator::known_request`].
pub(crate) enum KnownRequest {
    Answered(ConsumeOutcome, DateTime<Utc>),
    /// No final answer yet. The person that it was for, if it was for one seat.
    Unfinished {
        person_id: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SavedResetError {
    UnsupportedProvider,
    UnknownAccount,
    /// The account is a workspace published one row per person, and the
    /// request didn't say which person's saved reset to spend.
    PersonRequired,
    RecentlyReset(DateTime<Utc>),
    RecentlySpent(DateTime<Utc>),
    ProviderRefused(String),
    /// An answer arrived, but it does not establish whether the spend happened.
    /// Retains the old refusal excerpt and outer code.
    UndecidedRefusal(String),
    ProviderUnavailable(String),
    /// The consume request ended without a usable decision.
    ResetAnswerMissing(String),
    /// The provider stated the spend, but it couldn't be recorded locally.
    ResetNotRecorded(String),
    /// The provider definitively refused, under the existing unavailable code.
    UnavailableRefusal(String),
    LocalSourceUnavailable,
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
    /// A complete inventory proved there is no usable reset, rather than only
    /// that this request couldn't select one.
    pub no_reset_left: bool,
}

impl SavedResetResult {
    pub fn before_post(error: SavedResetError) -> Self {
        Self {
            result: Err(error),
            consume_attempted: false,
            no_reset_left: false,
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

    /// The journal at its environment-resolved location. No other location is
    /// ever read: records from another one could be older than what this one
    /// has seen since.
    pub fn from_env() -> Result<Self, JournalError> {
        Self::from_env_source(&cortexkit_paths::SystemEnv, cfg!(windows))
    }

    fn from_env_source(
        env: &impl cortexkit_paths::EnvSource,
        windows: bool,
    ) -> Result<Self, JournalError> {
        journal_path_from(env, windows).map(Self::new)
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
    fn probe_atomic_write(&self) -> Result<(), JournalError> {
        let records = self.load()?;
        eprintln!(
            "{LOG_TAG} codex reset journal: {} ({} record(s))",
            self.path.display(),
            records.len()
        );
        self.save(&records)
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
        self.reserve_manual_with_reset(provider, account_id, request_id, now, None)
    }

    /// `reset` is the Claude grant or the ChatGPT credit to name in a new request.
    /// Without one a ChatGPT request leaves the choice to OpenAI.
    pub(crate) fn reserve_manual_with_reset(
        &self,
        provider: &str,
        account_id: &str,
        request_id: &str,
        now: DateTime<Utc>,
        reset: Option<&str>,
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
                if records.iter().any(|record| {
                    record.spend_bound_covers(provider, account_id)
                        && record.status == JournalStatus::Resolved
                        && matches!(
                            record.outcome,
                            Some(ConsumeOutcome::Reset | ConsumeOutcome::AlreadyRedeemed)
                        )
                        && parse_record_latest_time(record).is_ok_and(|spent| spent == at)
                }) {
                    return Ok(ManualReservation::RecentlySpent(at));
                }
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
            // send its old reset for every later press, and one that has ended
            // would keep the account from ever spending another one.
            if matching.is_none() && record.claude_declined && record.selector() != reset {
                record.status = JournalStatus::Abandoned;
                record.claude_grant_id = None;
                record.codex_credit_id = None;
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
        let (claude_grant_id, codex_credit_id) = if provider == CLAUDE_PROVIDER {
            let Some(grant) = reset else {
                return Ok(ManualReservation::NothingToReset);
            };
            (Some(ClaudeGrantId(grant.to_owned())), None)
        } else {
            // The workspace can have changed between one row and one row per person
            // since this id was first sent, and then no record above was found for
            // it. The first request may have used the credit that it named, so the
            // same id must not name another.
            let first = records.iter().find(|record| {
                record.undecided()
                    && record.spend_bound_covers(provider, account_id)
                    && record.answers(request_id)
            });
            let credit = first.map_or(reset, RedemptionRecord::selector);
            (None, credit.map(str::to_owned))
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
            codex_credit_id: codex_credit_id.clone(),
            claude_grant_id: claude_grant_id.clone(),
            claude_declined: false,
            reply_request_ids: Vec::new(),
            automatic: None,
        });
        self.save(&records)?;
        Ok(ManualReservation::Pending {
            request_id: request_id.to_owned(),
            grant: claude_grant_id,
            credit_id: codex_credit_id,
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

/// Where the redemption journal lives.
///
/// This is where every redemption this host has ever reserved is recorded. The
/// `CK_QUOTA_STATE_DIR` override keeps its retired name on purpose: it may be set
/// in a live config, and under another name the journal would silently start
/// empty somewhere else, with every pending redemption unfenced.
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

/// A person's press for a ChatGPT reset.
#[derive(Debug, Clone, Copy)]
pub struct Press<'a> {
    pub request_id: &'a str,
    /// The credit to use. `None` when the account's list couldn't be read, and
    /// then OpenAI chooses.
    pub credit_id: Option<&'a str>,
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

    /// Keeps the status of a refusal for every sign-in, so that a refusal, which
    /// used nothing, can be told from a failure that may have used the reset.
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
    pending_without_credit: Mutex<HashSet<(String, String)>>,
    announced: Mutex<HashMap<String, String>>,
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
            pending_without_credit: Mutex::default(),
            announced: Mutex::new(HashMap::new()),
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

    /// What the journal knows about the request `request_id` for `provider`'s
    /// `account_id`. `None` when it never had it. Without a person, a request for
    /// any person of the account counts, unless two people used the same id.
    pub(crate) fn known_request(
        &self,
        provider: &str,
        account_id: &str,
        person_id: Option<&str>,
        request_id: &str,
    ) -> Result<Option<KnownRequest>, JournalError> {
        let (key, person_id) = {
            let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
            let records = self.journal.records()?;
            let mut matching = records.iter().filter(|record| {
                record.provider == provider
                    && !record.has_ambiguous_codex_account()
                    && record.account_id == account_id
                    && person_id.is_none_or(|person| record.person_id.as_deref() == Some(person))
                    && record.answers(request_id)
            });
            let (Some(record), None) = (matching.next(), matching.next()) else {
                return Ok(None);
            };
            (record.seat_key(), record.person_id.clone())
        };
        let answer = self.saved_reset_outcome_for(provider, &key, request_id)?;
        Ok(Some(match answer {
            Some((outcome, at)) => KnownRequest::Answered(outcome, at),
            None => KnownRequest::Unfinished { person_id },
        }))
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

    /// The journal lock is shared with automatic ticks, including when automatic
    /// spending is disabled. No provider policy can replace the durable fence.
    ///
    /// A repeat sends the credit that its first request named. After a refusal,
    /// which used nothing, a later press may name another one.
    pub async fn use_saved_reset(
        &self,
        account_id: &str,
        press: Press<'_>,
        now: DateTime<Utc>,
        transport: &dyn ResetTransport,
        request: &ResetRequest,
        timeout: Duration,
    ) -> SavedResetResult {
        let refused = Mutex::new(None);
        let refused_id = &refused;
        let result = self
            .manual_redeem(
                CODEX_PROVIDER,
                account_id,
                press.request_id,
                now,
                press.credit_id,
                move |provider_request_id, credit_id| async move {
                    match tokio::time::timeout(
                        timeout,
                        transport.consume_manual(
                            request,
                            &provider_request_id,
                            credit_id.as_deref(),
                        ),
                    )
                    .await
                    {
                        Ok(Ok(body)) => normalize_consume_response(&body).map_err(|_| {
                            SavedResetError::UndecidedRefusal(
                                crate::http::scrubbed_refusal_excerpt(
                                    &body,
                                    [request.bearer.as_str()],
                                ),
                            )
                        }),
                        Ok(Err(error)) => {
                            request.report_auth_failure(&error);
                            if matches!(SendError::from_failure(&error), SendError::Declined { .. })
                            {
                                *refused_id.lock().unwrap_or_else(|p| p.into_inner()) =
                                    Some(provider_request_id.clone());
                            }
                            match error {
                                FetchError::ProviderStatus(status, excerpt)
                                    if (400..500).contains(&status)
                                        && !matches!(status, 408 | 409 | 425) =>
                                {
                                    Err(SavedResetError::ProviderRefused(excerpt))
                                }
                                FetchError::ProviderStatus(status, excerpt) if status < 500 => {
                                    Err(SavedResetError::UndecidedRefusal(excerpt))
                                }
                                FetchError::Unauthorized(excerpt) => {
                                    Err(SavedResetError::ProviderRefused(excerpt))
                                }
                                error => {
                                    Err(SavedResetError::ResetAnswerMissing(error.to_string()))
                                }
                            }
                        }
                        Err(_) => Err(SavedResetError::ResetAnswerMissing(
                            "consume timed out".into(),
                        )),
                    }
                },
            )
            .await;
        let refused = refused.into_inner().unwrap_or_else(|p| p.into_inner());
        if let Some(id) = refused {
            let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
            if let Err(error) = self.journal.mark_declined(CODEX_PROVIDER, account_id, &id) {
                eprintln!("{LOG_TAG} codex reset journal: refusal not recorded account_id={account_id}: {error}");
            }
        }
        result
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
        reset: Option<&str>,
        post: F,
    ) -> SavedResetResult
    where
        F: FnOnce(String, Option<String>) -> Fut,
        Fut: std::future::Future<Output = Result<ConsumeOutcome, SavedResetError>>,
    {
        let reserved = {
            let _guard = self.lock_for_reservation();
            self.reserve_attempt(provider, account_id, request_id, now, reset)
        };
        self.send_reserved(provider, account_id, now, reserved, post)
            .await
    }

    /// Reserve a redemption and record its attempt. The caller holds
    /// `journal_io`.
    fn reserve_attempt(
        &self,
        provider: &str,
        account_id: &str,
        request_id: &str,
        now: DateTime<Utc>,
        reset: Option<&str>,
    ) -> Result<ManualReservation, JournalError> {
        self.journal
            .reserve_manual_with_reset(provider, account_id, request_id, now, reset)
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
                    no_reset_left: false,
                }
            }
            Ok(ManualReservation::RecentlyReset(at)) => {
                return SavedResetResult::before_post(SavedResetError::RecentlyReset(at))
            }
            Ok(ManualReservation::RecentlySpent(at)) => {
                return SavedResetResult::before_post(SavedResetError::RecentlySpent(at))
            }
            Ok(ManualReservation::NothingToReset) => {
                return SavedResetResult {
                    result: Ok((ConsumeOutcome::NothingToReset, now)),
                    consume_attempted: false,
                    no_reset_left: false,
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
            let record_failure = |error: JournalError| {
                if matches!(
                    outcome,
                    ConsumeOutcome::Reset | ConsumeOutcome::AlreadyRedeemed
                ) {
                    SavedResetError::ResetNotRecorded(error.to_string())
                } else {
                    unavailable(error)
                }
            };
            let _guard = self.journal_io.lock().unwrap_or_else(|p| p.into_inner());
            // Concurrent retries use the same upstream id. The first resolution
            // wins locally too, so a late already_redeemed cannot replace reset.
            if let Some(record) =
                self.journal
                    .records()
                    .map_err(record_failure)?
                    .iter()
                    .find(|record| {
                        record.is_for(provider, account_id)
                            && record.redeem_request_id == provider_request_id
                            && record.status == JournalStatus::Resolved
                    })
            {
                return record.outcome().map_err(record_failure);
            }
            let resolved_at = self
                .journal
                .resolve_for(provider, account_id, &provider_request_id, outcome)
                .map_err(record_failure)?;
            Ok((outcome, resolved_at))
        });
        SavedResetResult {
            result,
            consume_attempted: true,
            no_reset_left: false,
        }
    }
}

#[cfg(test)]
mod saved_reset_tests;

#[cfg(test)]
mod tests {
    use super::*;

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
    fn a_valid_xdg_state_home_moves_the_unix_journal_byte_for_byte() {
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
            let base = cortexkit_paths::EnvSource::var_os(&env, "XDG_STATE_HOME")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local/state"));
            let expected = base.join("cortexkit/insula").join("redemptions.json");
            assert_eq!(
                journal_path_from(&env, false).unwrap().as_os_str(),
                expected.as_os_str()
            );
        }
    }

    #[test]
    fn journal_override_is_verbatim_and_never_reads_the_default_records() {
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
                "an override must never read the default records"
            );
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
    fn a_relative_xdg_state_home_is_ignored_and_a_journal_under_it_left_alone() {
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
        let left = vec![pending_record("account", "old-id")];
        RedemptionJournal::new(old.clone()).save(&left).unwrap();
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
        assert!(journal.load().unwrap().is_empty());
        assert_eq!(RedemptionJournal::new(old).load().unwrap(), left);
    }

    #[test]
    fn windows_journal_ladder_leaves_a_journal_in_the_profile_alone() {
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
        let left = vec![pending_record("account", "old-id")];
        RedemptionJournal::new(old.clone()).save(&left).unwrap();
        let journal = RedemptionJournal::from_env_source(&env, true).unwrap();
        assert_eq!(
            journal.path(),
            local.join("cortexkit/insula/redemptions.json")
        );
        assert!(journal.load().unwrap().is_empty());
        assert_eq!(RedemptionJournal::new(old).load().unwrap(), left);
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
