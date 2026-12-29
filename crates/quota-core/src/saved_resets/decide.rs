//! Whether a saved reset may be used, and which one. Pure: readings, bounds,
//! settings and the time go in, a decision comes out.
//!
//! ChatGPT and Claude share all of it. What differs is small and stands in
//! [`Provider`]: what "at its limit" means, and what each kind of reset brings
//! back.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

use chrono::{DateTime, Utc};

use super::reading::{HeldReset, LimitKind, LimitReading, LimitWindow};
use super::settings::{Rule, SavedResetUse};
use super::wire::{Reason, Refusal};
use crate::codex_resets::{CREDIT_SAFETY_MARGIN_SECS, USED_FLOOR_PERCENT};
use crate::model::saved_reset_kind;

/// A window is at its limit from here.
const FULL_PERCENT: f64 = 100.0;

/// ChatGPT's only window counts as the limit that OpenAI reports from here. With
/// more room left it's another limit, for example one whose window came without a
/// percent, and this window's reset wouldn't end it.
const ALMOST_FULL_PERCENT: f64 = 99.0;

/// The least wait that an answer names when a limit's stated time has passed
/// and the account still stands at it: its next reading isn't sooner.
const PAST_RESET_RETRY_SECS: i64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Provider {
    ChatGpt,
    Claude,
}

impl Provider {
    pub(crate) fn named(name: &str) -> Option<Self> {
        match name {
            crate::codex::PROVIDER_NAME => Some(Self::ChatGpt),
            crate::anthropic::PROVIDER_NAME => Some(Self::Claude),
            _ => None,
        }
    }

    /// The windows that hold the account at its limit, or `None` while it has
    /// room.
    ///
    /// For ChatGPT only OpenAI's own statement counts, never a percent. The
    /// percents only tell which window it is. When none is full it's the only
    /// one if that is almost full. Otherwise the list is empty, because then nobody
    /// knows when the account comes back. For Claude,
    /// `models` are the model weeks that the waiting work counts against, and a
    /// 100 counts only as Claude's exact figure: rounded up it can still have
    /// room, so the account counts as one with room.
    fn at_limit<'a>(
        self,
        reading: &'a LimitReading,
        models: &BTreeSet<&str>,
    ) -> Option<Vec<&'a LimitWindow>> {
        let full = reading
            .windows
            .iter()
            .filter(|window| window.used_percent >= FULL_PERCENT);
        match self {
            Self::ChatGpt => (reading.limit_reached == Some(true)).then(|| {
                let full: Vec<_> = full.collect();
                match reading.windows.as_slice() {
                    [only] if full.is_empty() && only.used_percent >= ALMOST_FULL_PERCENT => {
                        vec![only]
                    }
                    _ => full,
                }
            }),
            Self::Claude => {
                let full: Vec<_> = full
                    .filter(|window| match &window.kind {
                        LimitKind::FiveHours | LimitKind::Week => true,
                        LimitKind::Model(id) => models.contains(id.as_str()),
                        LimitKind::Other => false,
                    })
                    .collect();
                (!full.is_empty() && full.iter().all(|window| window.exact)).then_some(full)
            }
        }
    }

    /// Whether `reset` brings back every one of `windows`, as a rank: of two
    /// that fit and end together, the one that brings back less goes first.
    fn fits(self, reset: &HeldReset, windows: &[&LimitWindow]) -> Option<u8> {
        let any = |wanted: fn(&LimitKind) -> bool| windows.iter().any(|w| wanted(&w.kind));
        let five_hours = any(|kind| *kind == LimitKind::FiveHours);
        let week = any(|kind| *kind == LimitKind::Week);
        let model = any(|kind| matches!(kind, LimitKind::Model(_)));
        let other = any(|kind| *kind == LimitKind::Other);
        match self {
            // A credit is worth a week, too much for five hours alone.
            Self::ChatGpt => (week && !model && !other).then_some(0),
            Self::Claude => match (reset.kind?, five_hours, week, model) {
                (saved_reset_kind::SESSION, true, false, false)
                | (saved_reset_kind::WEEKLY, false, true, false)
                | (saved_reset_kind::MODEL_WEEKLY, false, false, true) => Some(0),
                (saved_reset_kind::FULL, _, true, false) => Some(1),
                _ => None,
            },
        }
    }

    fn brings_back(self, reset: &HeldReset, window: &LimitWindow) -> bool {
        match self {
            Self::ChatGpt => window.kind == LimitKind::Week,
            Self::Claude => match reset.kind {
                Some(saved_reset_kind::SESSION) => window.kind == LimitKind::FiveHours,
                Some(saved_reset_kind::WEEKLY) => window.kind == LimitKind::Week,
                Some(saved_reset_kind::FULL) => {
                    matches!(window.kind, LimitKind::FiveHours | LimitKind::Week)
                }
                Some(saved_reset_kind::MODEL_WEEKLY) => {
                    matches!(window.kind, LimitKind::Model(_))
                }
                _ => false,
            },
        }
    }
}

/// What is known about one sign-in of the provider.
#[derive(Debug, Clone)]
pub(crate) enum LaneState<'a> {
    /// The provider or the vault rejected the sign-in, so it can't take work.
    SignInRejected,
    /// It couldn't be read, so it may have room.
    Unknown,
    Read {
        reading: &'a LimitReading,
        age: Duration,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct Lane<'a> {
    /// The journal's key of the account. Without one no reset can be used.
    pub(crate) key: Option<&'a str>,
    /// The waiting work may use it.
    pub(crate) listed: bool,
    pub(crate) state: LaneState<'a>,
}

impl<'a> Lane<'a> {
    fn fresh(&self, max_age: Duration) -> Option<&'a LimitReading> {
        match self.state {
            LaneState::Read { reading, age } if age <= max_age => Some(reading),
            _ => None,
        }
    }
}

/// What the journal holds back.
#[derive(Debug, Clone, Default)]
pub(crate) struct Bounds {
    /// Until when the provider's last use holds the next one back.
    pub(crate) provider_until: Option<DateTime<Utc>>,
    /// The same per account.
    pub(crate) account_until: HashMap<String, DateTime<Utc>>,
    /// An automatic request of the last half hour has no answer yet.
    pub(crate) in_doubt: bool,
    /// Accounts with an older request that never got its answer. It has to be
    /// finished before another one starts.
    pub(crate) unfinished: HashSet<String>,
    /// Codex accounts with a pending request that did not name the credit.
    pub(crate) needs_manual: HashSet<String>,
}

impl Bounds {
    pub(crate) fn refusal(&self, key: &str, now: DateTime<Utc>) -> Option<Refusal> {
        if self.in_doubt {
            return Some(Refusal::new(Reason::InDoubt));
        }
        let until = self
            .provider_until
            .max(self.account_until.get(key).copied());
        if let Some(until) = until.filter(|until| *until > now) {
            return Some(Refusal::after(Reason::RecentlyUsed, until - now));
        }
        (self.unfinished.contains(key) || self.needs_manual.contains(key))
            .then(|| Refusal::new(Reason::InDoubt))
    }
}

/// Everything that a decision depends on, apart from the accounts.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Terms<'a> {
    pub(crate) provider: Provider,
    pub(crate) rule: Rule,
    pub(crate) bounds: &'a Bounds,
    /// A reading older than this says nothing.
    pub(crate) max_age: Duration,
    pub(crate) now: DateTime<Utc>,
}

/// Use this reset of this lane.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Choice {
    pub(crate) lane: usize,
    pub(crate) reset: HeldReset,
    /// The windows that hold the account at its limit.
    pub(crate) windows: Vec<LimitWindow>,
}

/// Whether to use a reset because work would stop.
///
/// `models` are the model weeks the work counts against. `only` limits the
/// choice to one reset, to ask whether the same use would be decided again.
pub(crate) fn decide_for_work(
    terms: &Terms<'_>,
    lanes: &[Lane<'_>],
    models: &BTreeSet<String>,
    only: Option<&str>,
) -> Result<Choice, Refusal> {
    let Terms {
        provider,
        rule,
        now,
        ..
    } = *terms;
    if rule.choice != SavedResetUse::WhenWorkStops {
        return Err(Refusal::new(Reason::SwitchedOff));
    }
    let models = models_of_listed(terms, lanes, models);

    // Every account must be at its limit, listed or not.
    let mut unknown = false;
    let mut limited = Vec::new();
    for (index, lane) in lanes.iter().enumerate() {
        if matches!(lane.state, LaneState::SignInRejected) {
            continue;
        }
        let Some(reading) = lane.fresh(terms.max_age) else {
            unknown = true;
            continue;
        };
        let Some(windows) = provider.at_limit(reading, &models) else {
            return Err(Refusal::new(Reason::AccountHasRoom));
        };
        limited.push((index, lane, reading, windows));
    }
    if unknown {
        return Err(Refusal::new(Reason::ReadingUnknown));
    }

    let soonest = limited
        .iter()
        .filter_map(|(.., windows)| comes_back(windows))
        .min();
    if let Some(soonest) = soonest.filter(|at| *at - now < rule.min_wait) {
        let wait = (soonest - now).max(chrono::Duration::zero());
        let past = chrono::Duration::seconds(PAST_RESET_RETRY_SECS);
        let wait = if wait.is_zero() { past } else { wait };
        return Err(Refusal::after(Reason::ComesBackSoon, wait));
    }
    if limited
        .iter()
        .any(|(.., windows)| comes_back(windows).is_none())
    {
        return Err(Refusal::new(Reason::ResetTimeUnknown));
    }

    // The account that comes back last; on it, the reset that ends first.
    let (_, key, choice) = limited
        .iter()
        .filter(|(_, lane, ..)| lane.listed)
        .filter_map(|(index, lane, reading, windows)| {
            let reset = reading
                .resets()
                .iter()
                .filter(|reset| only.is_none_or(|only| reset.id == only))
                .filter(|reset| usable(reset, now))
                .filter_map(|reset| Some((provider.fits(reset, windows)?, reset)))
                .min_by_key(|(rank, reset)| order(*rank, reset))?
                .1;
            let choice = Choice {
                lane: *index,
                reset: reset.clone(),
                windows: windows.iter().map(|window| (*window).clone()).collect(),
            };
            Some((comes_back(windows)?, lane.key?, choice))
        })
        .min_by(|left, right| {
            // A held account still counts for headroom, but another limited
            // account can receive the reset instead.
            terms
                .bounds
                .needs_manual
                .contains(left.1)
                .cmp(&terms.bounds.needs_manual.contains(right.1))
                .then_with(|| right.0.cmp(&left.0))
                .then_with(|| left.1.cmp(right.1))
        })
        .ok_or(Refusal::new(Reason::NoFittingReset))?;
    match terms.bounds.refusal(key, now) {
        Some(refusal) => Err(refusal),
        None => Ok(choice),
    }
}

/// Whether to use a reset of this one account because it would end unused.
/// Other accounts don't matter. `None` means that no reset ends so soon.
pub(crate) fn decide_before_expiry(
    terms: &Terms<'_>,
    lane: &Lane<'_>,
    only: Option<&str>,
) -> Option<Result<HeldReset, Refusal>> {
    let Terms {
        provider,
        rule,
        now,
        ..
    } = *terms;
    if !rule.choice.before_expiry() {
        return None;
    }
    let key = lane.key?;
    let reading = lane.fresh(terms.max_age)?;
    // No work is named here, so no model's week counts as the account's limit.
    let limited = provider
        .at_limit(reading, &BTreeSet::new())
        .filter(|windows| comes_back(windows).is_some_and(|at| at - now >= rule.min_wait));
    let reset = reading
        .resets()
        .iter()
        .filter(|reset| only.is_none_or(|only| reset.id == only))
        .filter(|reset| usable(reset, now))
        .filter_map(|reset| {
            let left = reset.ends_at? - now;
            let at_limit = limited
                .as_ref()
                .filter(|_| left <= rule.at_limit_before_expiry)
                .and_then(|windows| provider.fits(reset, windows));
            let expiring = left <= rule.before_expiry
                && reading.windows.iter().any(|window| {
                    window.used_percent >= USED_FLOOR_PERCENT && provider.brings_back(reset, window)
                });
            Some((at_limit.or(expiring.then_some(2))?, reset))
        })
        .min_by_key(|(rank, reset)| order(*rank, reset))?
        .1;
    Some(match terms.bounds.refusal(key, now) {
        Some(refusal) => Err(refusal),
        None => Ok(reset.clone()),
    })
}

/// The windows of `reading` that `reset` brings back.
pub(crate) fn brought_back(
    provider: Provider,
    reading: &LimitReading,
    reset: &HeldReset,
) -> Vec<LimitWindow> {
    let windows = reading.windows.iter();
    windows
        .filter(|window| provider.brings_back(reset, window))
        .cloned()
        .collect()
}

/// The named model weeks that a listed account reports. Any other id is
/// ignored.
fn models_of_listed<'a>(
    terms: &Terms<'_>,
    lanes: &[Lane<'_>],
    named: &'a BTreeSet<String>,
) -> BTreeSet<&'a str> {
    named
        .iter()
        .map(String::as_str)
        .filter(|id| {
            lanes
                .iter()
                .filter(|lane| lane.listed)
                .filter_map(|lane| lane.fresh(terms.max_age))
                .flat_map(|reading| &reading.windows)
                .any(|window| matches!(&window.kind, LimitKind::Model(held) if held == id))
        })
        .collect()
}

/// When an account's limits are all back. `None` when one doesn't say.
fn comes_back(windows: &[&LimitWindow]) -> Option<DateTime<Utc>> {
    let times: Option<Vec<_>> = windows.iter().map(|window| window.resets_at).collect();
    times?.into_iter().max()
}

/// The provider says that it can be used now, and it doesn't end so soon that
/// the request could arrive too late.
fn usable(reset: &HeldReset, now: DateTime<Utc>) -> bool {
    let margin = chrono::Duration::seconds(CREDIT_SAFETY_MARGIN_SECS);
    reset.usable && reset.left > 0 && reset.ends_at.is_none_or(|end| end - now > margin)
}

/// First the reset that ends first, one without an end last; then the one that
/// brings back less. The id only makes the choice the same every time.
fn order(rank: u8, reset: &HeldReset) -> (bool, Option<DateTime<Utc>>, u8, String) {
    (
        reset.ends_at.is_none(),
        reset.ends_at,
        rank,
        reset.id.clone(),
    )
}

/// Whether a request whose answer never arrived may go out again.
///
/// If the first one arrived, a repeat only fetches the answer. If it didn't,
/// the repeat uses the reset. So it's allowed when the reset is gone or used
/// up, which makes it harmless, or when the same use would be decided now.
pub(crate) fn may_repeat(
    reading: &LimitReading,
    selector: &str,
    decided_again: impl FnOnce() -> bool,
    now: DateTime<Utc>,
) -> bool {
    let Some(inventory) = &reading.inventory else {
        return false;
    };
    if inventory.unread_ids.iter().any(|id| id == selector) {
        return false;
    }
    let Some(listed) = inventory.resets.iter().find(|reset| reset.id == selector) else {
        return !inventory.unnamed;
    };
    let over = listed.left <= 0 || listed.ends_at.is_some_and(|end| end <= now);
    over || decided_again()
}

#[cfg(test)]
#[path = "decide_tests.rs"]
mod tests;
