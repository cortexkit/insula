//! One rule for using saved resets by themselves, for ChatGPT and Claude.
//!
//! A saved reset sets an account's used-up limit back to zero, once. It can't
//! be taken back, so every state that isn't clear ends in using nothing.
//!
//! - [`settings`]: what a person chose per provider, and the three times.
//! - [`reading`]: what an account's own poll says about its limits and resets.
//! - [`decide`]: the decision, a pure function that both providers share.
//! - [`desk`]: polls, decides and sends, for a question or by itself.
//! - [`grounds`]: what a use was decided on, for the log.
//! - [`wire`]: the question and the answer as routing sends and reads them.
//!
//! Every use goes through the redemption journal in [`crate::codex_resets`],
//! which holds one use back from the next and survives a restart.

pub(crate) mod decide;
pub(crate) mod desk;
mod grounds;
pub(crate) mod reading;
pub mod settings;
pub mod wire;

use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};

use crate::provider::CredentialHandle;
pub use reading::{HeldReset, LimitReading};
pub use settings::SavedResetUse;
pub use wire::{Answer, Question, Reason, Refusal};

/// The providers that give saved resets.
pub const PROVIDERS: [&str; 2] = [crate::codex::PROVIDER_NAME, crate::anthropic::PROVIDER_NAME];

/// Why insula used a saved reset by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Work would have stopped: every account was at its limit.
    WorkWouldStop,
    /// The reset would have ended unused.
    BeforeExpiry,
    /// This account was at its limit while another one may have had room. Only
    /// `codex.redeem_on_account_wall_min_reset_secs`, an older setting, asks
    /// for that.
    AccountAtLimit,
}

impl Why {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WorkWouldStop => "work_would_stop",
            Self::BeforeExpiry => "before_expiry",
            Self::AccountAtLimit => "account_at_limit",
        }
    }

    pub(crate) fn parse(word: &str) -> Option<Self> {
        [
            Self::WorkWouldStop,
            Self::BeforeExpiry,
            Self::AccountAtLimit,
        ]
        .into_iter()
        .find(|why| why.as_str() == word)
    }
}

/// One automatic use that happened, for the notice to the person. It names the
/// account only by its vault id, never by a name or an email address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutomaticUse {
    pub provider: String,
    /// The vault id of the sign-in that was used. Absent for ChatGPT's own
    /// local sign-in, which has none.
    pub credential_ref: Option<String>,
    /// The id of the request, the same when it's repeated.
    pub request_id: String,
    pub why: Why,
    /// How many saved resets the account has left, when that's known.
    pub remaining: Option<u32>,
}

/// Asked again at the last moment before a use is written and sent, because
/// reading the sign-in takes time and a setting can change meanwhile.
pub type Gate = Arc<dyn Fn() -> bool + Send + Sync>;

/// One decided use, for the provider to send.
#[derive(Clone)]
pub struct SavedResetOrder {
    pub(crate) handle: CredentialHandle,
    pub(crate) account_id: String,
    pub(crate) person_id: Option<String>,
    /// The journal's key for the account: a Codex seat, or a Claude account.
    pub(crate) key: String,
    pub(crate) what: OrderedUse,
    pub(crate) gate: Gate,
    /// Nothing may be sent after this.
    pub(crate) send_by: Instant,
}

#[derive(Clone)]
pub(crate) enum OrderedUse {
    New {
        reset: HeldReset,
        why: Why,
    },
    /// The provider's answer to this request never arrived. The same request
    /// goes out again, with the reset that it named.
    Repeat {
        request_id: String,
        /// The reset is still there to be used. If the first request never
        /// arrived, this one uses it.
        may_use_reset: bool,
    },
}

/// What became of an order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderResult {
    /// The journal's spacing holds it back. Nothing was sent.
    HeldBack(Refusal),
    /// [`Gate`] said no at the last moment. Nothing was sent.
    NotPermitted,
    /// The sign-in, the journal or the account wasn't usable. Nothing was sent.
    Failed,
    Used {
        request_id: String,
        at: DateTime<Utc>,
    },
    /// The provider decided against it, so nothing was used. It may say until
    /// when.
    Declined { until: Option<DateTime<Utc>> },
    /// Sent, and no answer that says what became of it.
    InDoubt,
}

impl OrderResult {
    pub(crate) fn sent(&self) -> bool {
        matches!(
            self,
            Self::Used { .. } | Self::Declined { .. } | Self::InDoubt
        )
    }
}
