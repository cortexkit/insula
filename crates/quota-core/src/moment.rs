//! One moment on two clocks, for the age of a reading.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

/// The scheduler's clock can stand still while the computer sleeps, and the wall
/// clock can be set, so neither alone says how old a reading is.
#[derive(Debug, Clone, Copy)]
pub struct Moment {
    pub(crate) steady: Instant,
    pub(crate) wall: DateTime<Utc>,
}

impl Moment {
    pub(crate) fn now() -> Self {
        Self {
            steady: crate::scheduler_now(),
            wall: Utc::now(),
        }
    }

    /// How long ago this was at `now`, by the clock that says longer. `None`
    /// when the wall clock was set back to before it: a sleep in between would
    /// go unseen.
    pub(crate) fn age(self, now: Self) -> Option<Duration> {
        let wall = (now.wall - self.wall).to_std().ok()?;
        Some(wall.max(now.steady.saturating_duration_since(self.steady)))
    }

    /// How much further the wall clock moved since `earlier` than the steady
    /// one: for how long the computer slept, or how far somebody set the clock
    /// forward. Zero when it was set back.
    pub(crate) fn unseen_since(self, earlier: Self) -> Duration {
        let wall = (self.wall - earlier.wall).to_std().unwrap_or_default();
        wall.saturating_sub(self.steady.saturating_duration_since(earlier.steady))
    }
}

/// A moment that only the steady clock dated. No sleep since then is assumed.
impl From<Instant> for Moment {
    fn from(steady: Instant) -> Self {
        let ago = chrono::Duration::from_std(steady.elapsed()).unwrap_or_default();
        Self {
            steady,
            wall: Utc::now() - ago,
        }
    }
}
