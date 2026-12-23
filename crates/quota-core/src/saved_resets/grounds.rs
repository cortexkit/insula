//! The part of a use's log line that says what it was decided on. The poll
//! after a use replaces that reading, so the line is the only place to look it
//! up later.
//!
//! No reset id and no text of the provider: the kinds are insula's own words,
//! and a model's week isn't named.

use std::time::Duration;

use chrono::{DateTime, Utc};

use super::reading::{HeldReset, LimitKind, LimitWindow};

/// The reset, the windows that decided, the one that comes back last first,
/// and the age of the oldest reading that counted.
pub(crate) fn describe(reset: &HeldReset, windows: &[LimitWindow], oldest: Duration) -> String {
    let kind = reset
        .kind
        .map(|kind| format!("{kind}, "))
        .unwrap_or_default();
    let ends = match reset.ends_at {
        Some(at) => format!("ends {}", minute(at)),
        None => "no known end".to_owned(),
    };
    let mut windows: Vec<_> = windows.iter().collect();
    windows.sort_by_key(|window| std::cmp::Reverse(window.resets_at));
    let windows: Vec<_> = windows.into_iter().map(window_text).collect();
    format!(
        "{kind}{ends}; {}; oldest reading {} s",
        windows.join(", "),
        oldest.as_secs()
    )
}

fn window_text(window: &LimitWindow) -> String {
    let name = match window.kind {
        LimitKind::FiveHours => "5 hours",
        LimitKind::Week => "week",
        LimitKind::Model(_) => "a model's week",
        LimitKind::Other => "another limit",
    };
    let until = match window.resets_at {
        Some(at) => format!("until {}", minute(at)),
        None => "until an unknown time".to_owned(),
    };
    format!("{name} {}% {until}", window.used_percent)
}

pub(super) fn minute(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%MZ").to_string()
}
