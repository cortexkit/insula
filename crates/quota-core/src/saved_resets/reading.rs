//! What an account's own poll says about its limits and its saved resets.
//!
//! Readings that other programs report from a provider's replies never come
//! here: they can't say whether a limit is reached or a reset is held.

use chrono::{DateTime, Utc};

use crate::model::{RateWindow, Usage};

const FIVE_HOURS_MINUTES: i64 = 5 * 60;
const WEEK_MINUTES: i64 = 7 * 24 * 60;

/// Which limit a window belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LimitKind {
    FiveHours,
    Week,
    /// One model's week, by its id in `extraRateWindows`.
    Model(String),
    /// A period this rule knows nothing about, so no reset is worth it.
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct LimitWindow {
    pub(crate) kind: LimitKind,
    pub(crate) used_percent: f64,
    /// `false` for a whole percent of Claude's without its exact figure. Claude
    /// rounds up, so 100 can then stand for 99.1.
    pub(crate) exact: bool,
    pub(crate) resets_at: Option<DateTime<Utc>>,
}

impl LimitWindow {
    fn new(kind: LimitKind, window: &RateWindow) -> Self {
        Self {
            kind,
            used_percent: window.used_percent,
            exact: true,
            resets_at: window
                .resets_at
                .as_deref()
                .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
                .map(|at| at.with_timezone(&Utc)),
        }
    }
}

/// One saved reset that a poll listed. Its `Debug` leaves the id out: whoever
/// holds a Claude id can use the reset.
#[derive(Clone, PartialEq, Eq)]
pub struct HeldReset {
    pub(crate) id: String,
    /// Claude's kind. ChatGPT has one kind and states none.
    pub(crate) kind: Option<&'static str>,
    pub(crate) ends_at: Option<DateTime<Utc>>,
    /// The provider says that it can be used now.
    pub(crate) usable: bool,
    /// How many uses are left in it.
    pub(crate) left: i64,
    /// For Claude, the id of the first request for this use. It's the same
    /// after a restart and on another computer.
    pub(crate) first_request_id: Option<String>,
}

impl std::fmt::Debug for HeldReset {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HeldReset")
            .field("id", &"<redacted>")
            .field("kind", &self.kind)
            .field("ends_at", &self.ends_at)
            .field("usable", &self.usable)
            .field("left", &self.left)
            .finish()
    }
}

/// The saved resets that one poll listed.
#[derive(Clone, Default)]
pub(crate) struct Inventory {
    pub(crate) resets: Vec<HeldReset>,
    /// Ids that the provider listed and insula couldn't read in full.
    pub(crate) unread_ids: Vec<String>,
    /// Something was listed without an id, so any id that's missing may be it.
    pub(crate) unnamed: bool,
    /// How many the account has, as published.
    pub(crate) count: Option<u32>,
}

impl std::fmt::Debug for Inventory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Inventory")
            .field("resets", &self.resets)
            .field("unread", &self.unread_ids.len())
            .field("unnamed", &self.unnamed)
            .field("count", &self.count)
            .finish()
    }
}

/// One account's limits and resets, from one poll of insula's own.
#[derive(Debug, Clone)]
pub struct LimitReading {
    /// OpenAI's own statement that the limit is reached. Always `None` for
    /// Claude, which states only percents.
    pub(crate) limit_reached: Option<bool>,
    pub(crate) windows: Vec<LimitWindow>,
    /// `None` when the poll couldn't read them.
    pub(crate) inventory: Option<Inventory>,
}

impl LimitReading {
    /// A ChatGPT reading. `skew` is how far the provider's clock is ahead of
    /// this computer's: every stated time is moved to this computer's clock,
    /// so that a wrong clock here can't make a limit look further away.
    pub(crate) fn chatgpt(
        usage: &Usage,
        limit_reached: Option<bool>,
        inventory: Option<Inventory>,
        skew: chrono::Duration,
    ) -> Self {
        let kind = |window: &RateWindow| match window.window_minutes {
            Some(FIVE_HOURS_MINUTES) => LimitKind::FiveHours,
            Some(WEEK_MINUTES) => LimitKind::Week,
            _ => LimitKind::Other,
        };
        let mut reading = Self {
            limit_reached,
            windows: crate::model::windows(usage)
                .map(|window| LimitWindow::new(kind(window), window))
                .collect(),
            inventory,
        };
        if skew.num_seconds().abs() > 60 {
            for window in &mut reading.windows {
                window.resets_at = window.resets_at.map(|at| at - skew);
            }
            for reset in reading.inventory.iter_mut().flat_map(|i| &mut i.resets) {
                reset.ends_at = reset.ends_at.map(|at| at - skew);
            }
        }
        reading
    }

    /// A Claude reading. `rounded` are the windows of which Claude stated only
    /// the whole percent.
    pub(crate) fn claude(
        usage: &Usage,
        rounded: &[LimitKind],
        inventory: Option<Inventory>,
    ) -> Self {
        let models = usage
            .extra_rate_windows
            .iter()
            .flatten()
            .filter_map(|extra| Some((extra.id.clone()?, extra.window.as_ref()?)))
            .map(|(id, window)| LimitWindow::new(LimitKind::Model(id), window));
        let mut windows: Vec<_> = [
            (LimitKind::FiveHours, &usage.primary),
            (LimitKind::Week, &usage.secondary),
        ]
        .into_iter()
        .filter_map(|(kind, window)| Some(LimitWindow::new(kind, window.as_ref()?)))
        .chain(models)
        .collect();
        for window in &mut windows {
            window.exact = !rounded.contains(&window.kind);
        }
        Self {
            limit_reached: None,
            windows,
            inventory,
        }
    }

    pub(crate) fn resets(&self) -> &[HeldReset] {
        self.inventory
            .as_ref()
            .map_or(&[], |inventory| &inventory.resets)
    }

    pub(crate) fn count(&self) -> Option<u32> {
        self.inventory.as_ref()?.count
    }
}
