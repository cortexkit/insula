//! `usage.request_saved_reset`: routing's question and insula's answer.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

const MAX_CREDENTIAL_REFS: usize = 64;
const MAX_MODEL_WINDOW_IDS: usize = 16;

/// Which work waits, and which accounts it may use. The list says nothing
/// about the provider's other accounts: insula looks at all it knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub provider: String,
    pub credential_refs: BTreeSet<String>,
    pub model_window_ids: BTreeSet<String>,
}

impl Question {
    /// Read the `params` of a request. Unknown members are ignored.
    pub fn from_params(params: &Value) -> Result<Self, String> {
        let provider = params["provider"]
            .as_str()
            .filter(|provider| super::PROVIDERS.contains(provider))
            .ok_or("provider must be codex or claude")?;
        let ids = |name: &str, least: usize, most: usize| {
            let refused = || format!("{name} must be a list of {least} to {most} ids");
            let values = match params.get(name) {
                None if least == 0 => return Ok(BTreeSet::new()),
                value => value.and_then(Value::as_array).ok_or_else(refused)?,
            };
            if !(least..=most).contains(&values.len()) {
                return Err(refused());
            }
            values
                .iter()
                .map(|value| value.as_str().filter(|id| !id.is_empty()))
                .map(|id| id.map(str::to_owned).ok_or_else(refused))
                .collect()
        };
        Ok(Self {
            provider: provider.to_owned(),
            credential_refs: ids("credential_refs", 1, MAX_CREDENTIAL_REFS)?,
            model_window_ids: ids("model_window_ids", 0, MAX_MODEL_WINDOW_IDS)?,
        })
    }
}

/// Why no saved reset was used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    SwitchedOff,
    AccountHasRoom,
    ReadingUnknown,
    ComesBackSoon,
    ResetTimeUnknown,
    NoFittingReset,
    RecentlyUsed,
    Declined,
    InDoubt,
    Failed,
}

impl Reason {
    pub const ALL: [Self; 10] = [
        Self::SwitchedOff,
        Self::AccountHasRoom,
        Self::ReadingUnknown,
        Self::ComesBackSoon,
        Self::ResetTimeUnknown,
        Self::NoFittingReset,
        Self::RecentlyUsed,
        Self::Declined,
        Self::InDoubt,
        Self::Failed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SwitchedOff => "switched_off",
            Self::AccountHasRoom => "account_has_room",
            Self::ReadingUnknown => "reading_unknown",
            Self::ComesBackSoon => "comes_back_soon",
            Self::ResetTimeUnknown => "reset_time_unknown",
            Self::NoFittingReset => "no_fitting_reset",
            Self::RecentlyUsed => "recently_used",
            Self::Declined => "declined",
            Self::InDoubt => "in_doubt",
            Self::Failed => "failed",
        }
    }
}

/// No use, why, and when asking again can make sense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub reason: Reason,
    pub retry_after: Option<chrono::Duration>,
}

impl Refusal {
    pub fn new(reason: Reason) -> Self {
        Self {
            reason,
            retry_after: None,
        }
    }

    pub fn after(reason: Reason, wait: chrono::Duration) -> Self {
        Self {
            reason,
            retry_after: Some(wait),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Used {
        provider: String,
        credential_ref: String,
        /// Claude's kind; absent for ChatGPT.
        kind: Option<&'static str>,
        request_id: String,
        redeemed_at: DateTime<Utc>,
        remaining: Option<u32>,
    },
    None(Refusal),
}

impl From<Refusal> for Answer {
    fn from(refusal: Refusal) -> Self {
        Self::None(refusal)
    }
}

impl Answer {
    /// The reply body, wrapped in `result` like every other reply.
    pub fn to_reply(&self) -> Value {
        let mut result = match self {
            Self::Used {
                provider,
                credential_ref,
                kind,
                request_id,
                redeemed_at,
                remaining,
            } => {
                let mut result = json!({
                    "outcome": "used",
                    "provider": provider,
                    "credential_ref": credential_ref,
                    "request_id": request_id,
                    "redeemed_at": crate::rfc3339_canonical(*redeemed_at),
                });
                if let Some(kind) = kind {
                    result["kind"] = json!(kind);
                }
                if let Some(remaining) = remaining {
                    result["remaining"] = json!(remaining);
                }
                result
            }
            Self::None(refusal) => {
                json!({"outcome": "none", "reason": refusal.reason.as_str()})
            }
        };
        if let Self::None(Refusal {
            retry_after: Some(wait),
            ..
        }) = self
        {
            result["retry_after_ms"] = json!(wait.num_milliseconds().max(0));
        }
        json!({ "result": result })
    }
}
