//! What a person chose: per provider when insula may use a saved reset by
//! itself, and the three times that only the settings file can change.

use serde::{Deserialize, Deserializer};

/// No saved reset lasts longer than 30 days.
const MAX_RESET_WINDOW_SECS: u64 = 30 * 24 * 60 * 60;

/// When insula uses saved resets by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedResetUse {
    ByHand,
    BeforeExpiry,
    /// Before it expires, too.
    WhenWorkStops,
}

impl SavedResetUse {
    pub const ALL: [Self; 3] = [Self::ByHand, Self::BeforeExpiry, Self::WhenWorkStops];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ByHand => "by_hand",
            Self::BeforeExpiry => "before_expiry",
            Self::WhenWorkStops => "when_work_stops",
        }
    }

    /// The words the settings page shows.
    pub fn title(self) -> &'static str {
        match self {
            Self::ByHand => "Only by hand",
            Self::BeforeExpiry => "Before it expires",
            Self::WhenWorkStops => "When work would stop, and before it expires",
        }
    }

    pub(crate) fn before_expiry(self) -> bool {
        self != Self::ByHand
    }
}

/// A provider's choice, including where it came from for settings diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SavedResetChoice {
    #[default]
    Default,
    Set(SavedResetUse),
    FromOldNumber(SavedResetUse),
    /// Set to something this version doesn't know. Nothing is used by itself.
    Unknown,
}

impl<'de> Deserialize<'de> for SavedResetChoice {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(value
            .as_str()
            .and_then(|word| {
                SavedResetUse::ALL
                    .into_iter()
                    .find(|choice| choice.as_str() == word)
            })
            .map_or(Self::Unknown, Self::Set))
    }
}

pub const BEFORE_EXPIRY_SECS: u64 = 2 * 60 * 60;
pub const AT_LIMIT_BEFORE_EXPIRY_SECS: u64 = 48 * 60 * 60;
pub const MIN_WAIT_SECS: u64 = 3 * 60 * 60;

/// `saved_resets`: the three times. `None` is a value that can't be read, and
/// then nothing is used by itself for a provider that uses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedResetTimes {
    /// A reset that ends this soon is used if its limit is used at all.
    pub before_expiry_secs: Option<u64>,
    /// A reset that ends this soon is used if the account is at its limit.
    pub at_limit_before_expiry_secs: Option<u64>,
    /// A limit that comes back sooner than this isn't worth a reset.
    pub min_wait_secs: Option<u64>,
}

impl Default for SavedResetTimes {
    fn default() -> Self {
        Self {
            before_expiry_secs: Some(BEFORE_EXPIRY_SECS),
            at_limit_before_expiry_secs: Some(AT_LIMIT_BEFORE_EXPIRY_SECS),
            min_wait_secs: Some(MIN_WAIT_SECS),
        }
    }
}

impl<'de> Deserialize<'de> for SavedResetTimes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let read = |name: &str, default: u64| match value.get(name) {
            None if value.is_object() => Some(default),
            None => None,
            // No saved reset lasts longer than 30 days, so more changes
            // nothing, and the arithmetic with dates stays in range.
            Some(secs) => secs.as_u64().map(|secs| secs.min(MAX_RESET_WINDOW_SECS)),
        };
        Ok(Self {
            before_expiry_secs: read("before_expiry_secs", BEFORE_EXPIRY_SECS),
            at_limit_before_expiry_secs: read(
                "at_limit_before_expiry_secs",
                AT_LIMIT_BEFORE_EXPIRY_SECS,
            ),
            min_wait_secs: read("min_wait_secs", MIN_WAIT_SECS),
        })
    }
}

/// The shared rule with its times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub choice: SavedResetUse,
    pub before_expiry: chrono::Duration,
    pub at_limit_before_expiry: chrono::Duration,
    pub min_wait: chrono::Duration,
}

impl Rule {
    pub(crate) const OFF: Self = Self {
        choice: SavedResetUse::ByHand,
        before_expiry: chrono::Duration::zero(),
        at_limit_before_expiry: chrono::Duration::zero(),
        min_wait: chrono::Duration::zero(),
    };
    pub(crate) fn new(choice: SavedResetChoice, times: SavedResetTimes) -> Self {
        let choice = match choice {
            SavedResetChoice::Default | SavedResetChoice::Unknown => return Self::OFF,
            SavedResetChoice::Set(choice) | SavedResetChoice::FromOldNumber(choice) => choice,
        };
        let secs = |secs: u64| chrono::Duration::seconds(secs as i64);
        match (
            times.before_expiry_secs,
            times.at_limit_before_expiry_secs,
            times.min_wait_secs,
        ) {
            (Some(before), Some(at_limit), Some(wait)) => Self {
                choice,
                before_expiry: secs(before),
                at_limit_before_expiry: secs(at_limit),
                min_wait: secs(wait),
            },
            _ => Self::OFF,
        }
    }
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
