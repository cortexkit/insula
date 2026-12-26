//! Codex (openai) usage fetcher — the "oauth-bearer-from-local-file" archetype.
//!
//! Auth: read `~/.codex/auth.json`. CodexBar's credential parser prefers a
//! top-level `OPENAI_API_KEY` over the OAuth token, but for USAGE we deliberately
//! prefer the OAuth token: the usage endpoint is account-scoped via the
//! `ChatGPT-Account-Id` header, which an API key alone does not carry, and the
//! OAuth `tokens.access_token` is the credential CodexBar's own usage path uses.
//!
//! READ-ONLY BY DESIGN: this reads the access token the Codex CLI already
//! obtained and never performs a refresh of its own. That is not an omission to
//! fill in later. OpenAI's refresh grant ROTATES -- its token response carries a
//! replacement refresh token and the previous one stops working, which the CLI
//! persists -- so a refresh performed here would invalidate the credential the
//! user's own `codex` install depends on, to collect a usage figure. The CLI
//! could not distinguish that from an expired session.
//!
//! The cost of staying read-only is bounded and visible: when the stored access
//! token expires before the CLI renews it, the fetch returns 401 and the
//! provider degrades with `credential_rejected` until the user next runs Codex.
//! An unreadable window is recoverable; a broken sign-in is not.
//!
//! The same asymmetry decides which credential stores are safe to read for other
//! providers. Google does not rotate, so `antigravity` reads the opencode
//! plugin's refresh token and exchanges it freely. Anthropic and OpenAI both
//! rotate, so their plugin stores are read-only sources of an ALREADY-VALID
//! access token or nothing at all.
//! When only an API key is present we fall back to it (no account header).
//!
//! Fetch: `GET {base}/wham/usage` with `Authorization: Bearer <token>`,
//! `ChatGPT-Account-Id: <account_id>`. `base` defaults to
//! `https://chatgpt.com/backend-api`; only the local login honors `chatgpt_base_url`
//! in `~/.codex/config.toml` (CODEX_HOME-relative), matching CodexBar.
//!
//! Normalize: `rate_limit.{primary,secondary}_window` →
//! `usage.{primary,secondary}` RateWindows. Each upstream window is
//! `{ used_percent, reset_at (epoch s), limit_window_seconds }`; we map
//! `reset_at` → ISO 8601 `resetsAt` and `limit_window_seconds / 60` →
//! `windowMinutes`.
//!
//! A workspace seat whose usage reply carries `spend_control` without a limit
//! gets one more, optional request for the person's monthly credit limit; see
//! `codex_monthly_limit.rs`.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::codex_resets::{
    account_wall_redemption_lift, normalize_credits, response_now, withheld_line,
    CreditsHttpResponse, CreditsSnapshot, ReqwestResetTransport, ResetCoordinator, ResetCredit,
    ResetRequest, ResetTickInput, ResetTickLogger, ResetTransport, UsageFacts,
};
use crate::config::{CodexConfig, LiveQuotaConfig};
use crate::credential_source::{CredentialSource, VaultCredential};
use crate::model::{Amount, Pool, PoolBasis, PoolFunding};
use crate::moment::Moment;
use crate::money::common_exponent;
use crate::provider::AccountObservation;
use crate::provider::{CredentialHandle, FetchAttempt};
use crate::vault_handles::VaultHandleLoader;
use crate::{
    http::{Header, JsonRequest},
    model::{AccountInfo, RateWindow, Usage},
    provider::{FetchError, UsageProvider},
    LOG_TAG,
};

pub const PROVIDER_NAME: &str = "codex";
const DEFAULT_BASE: &str = "https://chatgpt.com/backend-api";
const USAGE_PATH: &str = "/wham/usage";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const ARMED_USAGE_TIMEOUT: Duration = Duration::from_secs(12);

/// Resolved credentials for the usage call.
#[derive(Clone, PartialEq)]
pub struct CodexCredentials {
    pub bearer: String,
    pub account_id: Option<String>,
    /// Email from the local OAuth id_token profile claim, when present.
    pub email: Option<String>,
    /// True when `bearer` is the OAuth access token (account-scoped), false when
    /// it is a fallback API key.
    pub is_oauth: bool,
}

/// The subset of `auth.json` we read.
#[derive(Deserialize)]
struct AuthFile {
    #[serde(rename = "OPENAI_API_KEY")]
    openai_api_key: Option<String>,
    tokens: Option<AuthTokens>,
}

#[derive(Deserialize)]
struct AuthTokens {
    access_token: Option<String>,
    account_id: Option<String>,
    id_token: Option<String>,
}

impl std::fmt::Debug for CodexCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CodexCredentials")
            .field("bearer", &"<redacted>")
            .field("account_id", &self.account_id)
            .field("email", &self.email)
            .field("is_oauth", &self.is_oauth)
            .finish()
    }
}

impl std::fmt::Debug for AuthFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthFile")
            .field(
                "openai_api_key",
                &self.openai_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("tokens", &self.tokens)
            .finish()
    }
}

impl std::fmt::Debug for AuthTokens {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthTokens")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("account_id", &self.account_id)
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// One immutable credential result used by every read and mutation in a tick.
struct ServedCodexContext {
    bearer: String,
    canonical_account_id: Option<String>,
    person_id: Option<String>,
    record_version: Option<u64>,
    email: Option<String>,
    org_name: Option<String>,
    vault_handle: Option<CredentialHandle>,
    is_oauth: bool,
    source: &'static str,
}

impl std::fmt::Debug for ServedCodexContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServedCodexContext")
            .field("bearer", &"<redacted>")
            .field("canonical_account_id", &self.canonical_account_id)
            .field("record_version", &self.record_version)
            .field("email", &self.email)
            .field("org_name", &self.org_name)
            .field("vault_handle", &self.vault_handle)
            .field("is_oauth", &self.is_oauth)
            .field("source", &self.source)
            .finish()
    }
}

/// The one normalisation every codex account id goes through before it is
/// published or compared. Ignore padding, but reject empty IDs and IDs with
/// embedded ASCII whitespace. The seat key joins account and person with a
/// space-bearing separator, and real ChatGPT account IDs are UUIDs.
pub(crate) fn canonical_account_id(account_id: Option<String>) -> Option<String> {
    account_id
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty() && !account_id_has_ascii_whitespace(value))
}

pub(crate) fn account_id_has_ascii_whitespace(account_id: &str) -> bool {
    account_id
        .bytes()
        .any(|b| matches!(b, b' ' | b'\t'..=b'\r'))
}

fn chatgpt_account_id(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    canonical_account_id(
        claims
            .get("chatgpt_account_id")
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                claims
                    .get("https://api.openai.com/auth")
                    .and_then(|auth| auth.get("chatgpt_account_id"))
                    .and_then(serde_json::Value::as_str)
            })
            .map(ToString::to_string),
    )
}

/// Read the account's email from an OAuth id token, for display.
///
/// TWO CLAIMS, because the token this host actually holds carries only the
/// second. The OpenAI-namespaced `profile.email` is checked first so tokens that
/// have it are unaffected; the standard OIDC top-level `email` is the fallback.
///
/// Found live: the local lane published an account with no email while the id
/// token beside it carried one. Nothing failed -- the profile claim was simply
/// absent from a 16-claim token, so the lookup returned None and the account
/// rendered unlabelled. The sibling `https://api.openai.com/auth` claim was
/// being read successfully for the plan type the whole time, which is why the
/// gap was invisible: the token was clearly parsing.
///
/// `email_verified` is deliberately NOT gated on. This value is a display label
/// beside an account id that carries the identity, so refusing an unverified
/// address would drop a usable label without protecting anything.
fn id_token_email(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let namespaced = claims
        .get("https://api.openai.com/profile")
        .and_then(|profile| profile.get("email"));
    let standard = claims.get("email");
    canonical_label(
        namespaced
            .or(standard)
            .and_then(serde_json::Value::as_str)
            .map(|email| email.trim().to_ascii_lowercase()),
    )
}

impl ServedCodexContext {
    fn local(credentials: CodexCredentials) -> Self {
        Self {
            canonical_account_id: canonical_account_id(credentials.account_id),
            person_id: None,
            bearer: credentials.bearer,
            record_version: None,
            email: canonical_label(credentials.email),
            org_name: None,
            vault_handle: None,
            is_oauth: credentials.is_oauth,
            source: if credentials.is_oauth { "oauth" } else { "api" },
        }
    }

    fn vault(
        handle: CredentialHandle,
        mut credential: VaultCredential,
    ) -> Result<Self, FetchError> {
        // This site returns a Result rather than an attempt: the caller turns it
        // into one, with the observation it holds and this function does not.
        let bearer = crate::credential_source::take_utf8_payload(&mut credential.payload)?;
        let canonical_account_id = canonical_account_id(credential.account_id.clone())
            .or_else(|| chatgpt_account_id(&bearer));
        let email = canonical_label(credential.email.clone());
        let org_name = canonical_label(credential.org_name.clone());
        Ok(Self {
            bearer,
            canonical_account_id,
            person_id: credential.person_id.take(),
            record_version: Some(credential.record_version),
            email,
            org_name,
            vault_handle: Some(handle),
            is_oauth: true,
            source: "vault",
        })
    }

    /// Only a named seat requires proof of a person. A merged workspace can
    /// be served by any of its sign-ins.
    fn matches_seat_person(&self, expected: Option<&str>) -> bool {
        expected.is_none() || self.person_id.as_deref() == expected
    }

    fn credentials(&self) -> CodexCredentials {
        CodexCredentials {
            bearer: self.bearer.clone(),
            account_id: self.canonical_account_id.clone(),
            email: self.email.clone(),
            is_oauth: self.is_oauth,
        }
    }

    fn observation(&self) -> AccountObservation {
        AccountObservation::new(self.canonical_account_id.clone(), self.record_version)
    }

    fn account_info(&self, plan_type: Option<String>) -> Option<AccountInfo> {
        let info = AccountInfo {
            email: self.email.clone(),
            org_name: self.org_name.clone(),
            plan_type: plan_type.and_then(|value| canonical_label(Some(value))),
            subscription_renews_at: None,
            subscription_ends_at: None,
        };
        (!info.is_empty()).then_some(info)
    }
}

fn canonical_label(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Parse credentials from raw `auth.json` bytes, preferring the OAuth token.
pub fn parse_credentials(data: &[u8]) -> Result<CodexCredentials, FetchError> {
    let auth: AuthFile = serde_json::from_slice(data)
        .map_err(|e| FetchError::Decode(format!("auth.json is not valid JSON: {e}")))?;

    // Prefer the OAuth access token (account-scoped usage). Only when it is
    // absent do we fall back to a bare API key.
    if let Some(tokens) = &auth.tokens {
        if let Some(access) = tokens.access_token.as_deref().filter(|t| !t.is_empty()) {
            return Ok(CodexCredentials {
                bearer: access.to_string(),
                // The explicit field duplicates a claim the access token already
                // carries, so fall back to the token when it is absent. Losing the
                // identity is not cosmetic: it disarms account-scoped banked resets,
                // and because the read path emits a single unlabeled entry unless
                // EVERY handle resolves an account, one identity-less lane collapses
                // all of this provider's accounts into one row. The vault path
                // already resolves identity this way.
                account_id: tokens
                    .account_id
                    .clone()
                    .filter(|account_id| !account_id.is_empty())
                    .or_else(|| chatgpt_account_id(access)),
                email: tokens.id_token.as_deref().and_then(id_token_email),
                is_oauth: true,
            });
        }
    }

    if let Some(key) = auth.openai_api_key.as_deref().filter(|k| !k.is_empty()) {
        return Ok(CodexCredentials {
            bearer: key.to_string(),
            account_id: None,
            email: None,
            is_oauth: false,
        });
    }

    // auth.json was found and parsed; it simply carries no usable credential.
    Err(FetchError::CredentialUnusable(
        "auth.json has neither tokens.access_token nor OPENAI_API_KEY".to_string(),
    ))
}

/// Upstream `/wham/usage` response (the subset we normalize).
#[derive(Debug, Deserialize)]
struct UsageResponse {
    #[serde(default)]
    plan_type: Option<String>,
    rate_limit: Option<RateLimit>,
    #[serde(default)]
    credits: Option<CreditDetails>,
    /// Workspace spend controls on team and enterprise accounts.
    ///
    /// Held as raw JSON and read by hand in [`normalize_usage_snapshot`] rather
    /// than through a typed struct. The only typed instance anyone holds comes
    /// from one account's historical records, so a field arriving in a shape we
    /// have not seen must drop this pool, never fail the decode and take the
    /// rate windows down with it.
    #[serde(default)]
    spend_control: Option<serde_json::Value>,
}

/// The prepaid credit balance carried in the same `/wham/usage` body.
///
/// Separate from `rate_limit`: this is money on the account rather than a share
/// of a period, and it is what keeps serving once the plan windows are spent.
#[derive(Debug, Deserialize)]
struct CreditDetails {
    /// The account's own statement that a credit pool exists at all.
    ///
    /// Load-bearing rather than decorative: an account with no pool reports
    /// `balance: "0"` here too, so the balance alone cannot distinguish "no
    /// credit left" from "no credit product". Publishing the first as a
    /// zero-balance pool would state an exhausted pool that does not exist.
    #[serde(default)]
    has_credits: Option<bool>,
    /// Upstream sends a decimal string; a number is accepted because the
    /// reference implementation accepts both and we have only observed one.
    #[serde(default)]
    balance: Option<serde_json::Value>,
    /// The plan carries no credit cap.
    ///
    /// Parsed and deliberately not acted on. The pool shape already states this
    /// correctly: an absent `total` means no stated ceiling, which is what an
    /// uncapped pool has, so branching on the flag would change nothing that
    /// reaches a consumer.
    ///
    /// Kept in the struct so the observed payload shape stays visible here, and
    /// so its absence from the output reads as a decision. No account on this
    /// host reports it true, so any behaviour keyed on it would ship untested.
    #[allow(dead_code)]
    #[serde(default)]
    unlimited: Option<bool>,
    /// The account has spent past its overage allowance -- an enforcement
    /// statement, unlike a balance, which is only a quantity.
    #[serde(default)]
    overage_limit_reached: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct RateLimit {
    primary_window: Option<WindowSnapshot>,
    secondary_window: Option<WindowSnapshot>,
    /// The upstream's own statement that this account's limit is reached, and
    /// the ONLY thing that puts a Codex account at its wall for the banked-reset
    /// policy (see `UsageFacts::from_usage`). Absent and `null` both decode to
    /// `None`, which is read as not at the wall: no credit is spent on it.
    #[serde(default)]
    limit_reached: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct WindowSnapshot {
    used_percent: Option<f64>,
    reset_at: Option<i64>,
    limit_window_seconds: Option<i64>,
}

/// Normalize one upstream window snapshot to a [`RateWindow`].
///
/// Requires only `used_percent`; `reset_at` is carried through when present and
/// omitted otherwise (an idle window can report a percent with no pending reset,
/// which CodexBar shows rather than dropping). The reset is never fabricated.
fn normalize_window(snapshot: &WindowSnapshot) -> Option<RateWindow> {
    let used_percent = snapshot.used_percent?;
    let resets_at = snapshot.reset_at.and_then(crate::env::epoch_to_iso8601);
    let window_minutes = snapshot
        .limit_window_seconds
        .filter(|s| *s > 0)
        .map(|s| s / 60);
    Some(RateWindow {
        window_kind: None,
        used_percent,
        raw_used_percent: None,
        resets_at,
        window_minutes,
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    })
}

#[path = "codex_call_windows.rs"]
mod call_readings;

/// The shared rule's side of ChatGPT: what a poll says, and sending a use.
#[path = "codex_automatic.rs"]
mod automatic;
pub use call_readings::call_windows;

#[path = "codex_monthly_limit.rs"]
mod monthly_limit;

#[cfg(test)]
#[path = "codex_call_tests.rs"]
pub(crate) mod call_window_tests;

#[cfg(test)]
#[path = "codex_observation_money_tests.rs"]
mod observation_money_tests;

/// Build the credit pool this account holds, when it holds one.
///
/// Returns an EMPTY vector rather than a zero-balance pool when the account has
/// no credit product. Both cases report `balance: "0"`, and the difference
/// matters to a consumer deciding where to route: an exhausted pool may refill,
/// while a pool that does not exist never will.
///
/// The pool is published only when `has_credits` is explicitly true. Absent is
/// not treated as true, because inventing a pool is the direction that puts a
/// figure in front of a router that might spend against it.
fn credit_pools(credits: Option<&CreditDetails>) -> Vec<Pool> {
    let Some(details) = credits else {
        return Vec::new();
    };
    if details.has_credits != Some(true) {
        return Vec::new();
    }

    // An absent `total` only says no ceiling was stated. `unlimited` carries
    // wham's own statement that there is none (or that there is one), passed
    // through as given, so a router can tell an uncapped workspace from one
    // with an unstated balance.
    let remaining = details
        .balance
        .as_ref()
        .and_then(amount_from_json)
        .map(|(minor, exponent)| Amount {
            minor,
            exponent,
            unit: CREDIT_UNIT.to_string(),
        });

    vec![Pool {
        id: "credits".to_string(),
        label: "Prepaid credits".to_string(),
        // Upstream states a balance without saying how it was funded: a
        // promotional grant and a purchased top-up land in the same field.
        funding: PoolFunding::Unknown,
        // Only a stated balance has a basis. `has_credits: true` beside
        // `balance: null` is a real shape (seen on every sample of a team
        // account), and claiming `Reported` there would say the provider
        // stated a remainder it did not.
        basis: if remaining.is_some() {
            PoolBasis::Reported
        } else {
            PoolBasis::Unstated
        },
        remaining,
        total: None,
        // `overage_limit_reached` is the account's own enforcement statement.
        // Only the blocking direction is propagated: true means no further
        // spend is accepted, while false says the overage allowance is intact
        // and is not a claim that this pool itself may be drawn on.
        spendable: match details.overage_limit_reached {
            Some(true) => Some(false),
            _ => None,
        },
        // The payload states no period for prepaid credit.
        resets_at: None,
        expires_at: None,
        unlimited: details.unlimited,
    }]
}

/// Build the workspace credit-limit pool from a stated `individual_limit`.
///
/// Team and enterprise workspaces can cap each member's monthly credit spend.
/// Upstream shape, as recorded from a team account (insula#28):
/// `{"reached": bool, "individual_limit": {source, unit, limit, used, remaining,
/// used_percent, remaining_percent, reset_at}}`, with the amounts as decimal
/// strings and `reset_at` in epoch seconds. Accounts without the control send
/// `individual_limit: null`.
///
/// Every unreadable case returns `None`: a limit that isn't an object, a missing
/// or unparseable `limit` or `remaining`, or a missing `unit`. A unit is never
/// guessed, because a credit figure labelled with the wrong denomination looks
/// authoritative. The rate windows never depend on this, so nothing here can
/// fail the fetch.
fn individual_limit_pool(limit: &serde_json::Value) -> Option<Pool> {
    let limit = limit.as_object()?;
    let unit = limit
        .get("unit")?
        .as_str()
        .map(str::trim)
        .filter(|unit| !unit.is_empty())?;
    let amount = |field: &str| {
        limit
            .get(field)
            .and_then(amount_from_json)
            .map(|(minor, exponent)| Amount {
                minor,
                exponent,
                unit: unit.to_string(),
            })
    };
    let (total, remaining) = common_exponent(amount("limit")?, amount("remaining")?)?;

    Some(Pool {
        id: "individual_limit".to_string(),
        label: "Workspace credit limit".to_string(),
        // A cap set by the workspace admin. It is not a grant, a purchase or a
        // subscription allowance, so none of the named funding kinds is true.
        funding: PoolFunding::Unknown,
        remaining: Some(remaining),
        total: Some(total),
        basis: PoolBasis::Reported,
        // `usage_attempt` applies the reply's own `reached`.
        spendable: None,
        // The provider's own period end, rendered the same way as rate-window
        // resets. Absent or unreadable leaves it unstated, and the pool is
        // still published: the amounts stand on their own.
        resets_at: limit
            .get("reset_at")
            .and_then(serde_json::Value::as_i64)
            .and_then(crate::env::epoch_to_iso8601),
        expires_at: None,
        unlimited: None,
    })
}

/// The workspace credit-limit pool when wham states a budget this module can't
/// read and no earlier readable pool is remembered.
fn unstated_individual_limit_pool() -> Pool {
    Pool {
        id: "individual_limit".to_string(),
        label: "Workspace credit limit".to_string(),
        funding: PoolFunding::Unknown,
        remaining: None,
        total: None,
        basis: PoolBasis::Unstated,
        spendable: None,
        resets_at: None,
        expires_at: None,
        unlimited: None,
    }
}

/// Codex states no currency on this balance, and the account's billing currency
/// is not determinable from this payload. A currency code guessed from the plan
/// would look authoritative and be a guess about somebody's money.
const CREDIT_UNIT: &str = "credit";

/// Read a balance that upstream may send as a decimal string or as a number.
///
/// Strings go through the shared strict parser. A JSON number is accepted
/// because the reference implementation accepts both shapes, and is converted
/// through its own decimal rendering rather than by scaling a float -- the
/// scaling is what introduces the representation error the minor-unit
/// representation exists to avoid.
fn amount_from_json(value: &serde_json::Value) -> Option<(i64, u8)> {
    let text = match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        _ => return None,
    };
    let negative = text.trim_start().starts_with('-');
    let (text, inexact) = floor_fraction(&text, WHAM_MAX_FRACTION_DIGITS);
    let amount = crate::money::parse_amount(&text, CREDIT_UNIT)?;
    // `floor_fraction` cut a negative figure toward zero; one more minor unit
    // down makes it a true floor. Use the original sign because truncation can
    // turn a negative amount into zero.
    let minor = if inexact && negative {
        amount.minor.checked_sub(1)?
    } else {
        amount.minor
    };
    Some((minor, amount.exponent))
}

/// wham's credit amounts are rendered from floats and can carry 12 to 14
/// fractional digits (`remaining` with 12 was seen on a live workspace limit in
/// October 2026). Those digits are float noise, not stated precision, and the
/// shared money parser refuses fractions past nine places, so the whole pool
/// was dropped. Nine places keeps every digit a credit figure could mean.
const WHAM_MAX_FRACTION_DIGITS: usize = 9;

/// Cut a decimal string's fraction to at most `max` digits, toward zero, and
/// say whether any non-zero digit was dropped.
///
/// Toward zero is a floor for a positive figure, so a remaining balance is never
/// overstated; the caller completes the floor for a negative one. Text that
/// isn't a plain decimal passes through unchanged, so the strict parser still
/// refuses it.
fn floor_fraction(text: &str, max: usize) -> (String, bool) {
    let trimmed = text.trim();
    let Some((whole, fraction)) = trimmed.split_once('.') else {
        return (trimmed.to_string(), false);
    };
    if fraction.len() <= max || !fraction.chars().all(|c| c.is_ascii_digit()) {
        return (trimmed.to_string(), false);
    }
    let (kept, dropped) = fraction.split_at(max);
    (format!("{whole}.{kept}"), dropped.chars().any(|c| c != '0'))
}

/// Raw usage plus the server's explicit wall indicator.
#[derive(Debug, Clone, PartialEq)]
pub struct CodexUsageSnapshot {
    pub usage: Usage,
    pub limit_reached: Option<bool>,
    pub plan_type: Option<String>,
    /// Prepaid credit and the workspace credit limit on this account. Empty
    /// when the account has neither, which is not the same as a spent pool.
    pub pools: Vec<Pool>,
    /// The reply stated a budget that couldn't be read, so `pools` holds no
    /// `individual_limit` pool even though the person has a budget.
    ///
    /// A null or missing `individual_limit` means no budget, and an absent pool
    /// says exactly that to a consumer, which clears any budget it remembered.
    /// An unreadable limit must not look the same: it would clear a real one.
    pub spend_control_unreadable: bool,
    /// `spend_control.reached`: the workspace refuses further spend. It holds
    /// whether or not the amounts could be read.
    pub spend_limit_reached: bool,
    /// The workspace credit limit has to be asked for separately because this
    /// reply doesn't state it.
    pub monthly_limit_wanted: bool,
}

/// Normalize a full `/wham/usage` JSON body without relaxing any percentages.
pub fn normalize_usage_snapshot(body: &[u8]) -> Result<CodexUsageSnapshot, FetchError> {
    let response: UsageResponse = crate::unread_keys::decode_reporting_unread(PROVIDER_NAME, body)
        .map_err(|e| FetchError::Decode(format!("usage response not decodable: {e}")))?;
    let rate_limit = response
        .rate_limit
        .ok_or_else(|| FetchError::Decode("usage response missing rate_limit".to_string()))?;
    // The limit can stand in more places than the typed response names. A number
    // that `Value` can't hold, in a field nobody reads, only fails this decode;
    // then `spend_control` is still read from the typed response.
    let root: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(body)
        .unwrap_or_else(|_| {
            let control = response.spend_control.into_iter();
            control
                .map(|control| ("spend_control".to_string(), control))
                .collect()
        });
    let controls = monthly_limit::spend_controls(&root);
    let limits = monthly_limit::stated_limits(&root);
    let limit_pool = limits.iter().copied().find_map(individual_limit_pool);
    let budget_stated = !limits.is_empty() || controls.iter().any(|control| !control.is_object());
    Ok(CodexUsageSnapshot {
        plan_type: canonical_label(response.plan_type),
        usage: Usage {
            unmetered_pools: None,
            primary: rate_limit
                .primary_window
                .as_ref()
                .and_then(normalize_window),
            secondary: rate_limit
                .secondary_window
                .as_ref()
                .and_then(normalize_window),
            tertiary: None,
            extra_rate_windows: None,
        },
        limit_reached: rate_limit.limit_reached,
        spend_control_unreadable: budget_stated && limit_pool.is_none(),
        spend_limit_reached: controls.iter().any(|control| {
            control.get("reached").and_then(serde_json::Value::as_bool) == Some(true)
        }),
        // A limit published from this reply is never asked for again.
        monthly_limit_wanted: limit_pool.is_none() && monthly_limit::lookup_wanted(&root),
        pools: credit_pools(response.credits.as_ref())
            .into_iter()
            .chain(limit_pool)
            .collect(),
    })
}

/// Resolve the codex home directory (`CODEX_HOME` or `~/.codex`).
fn codex_home() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("CODEX_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home));
    }
    dirs_home().map(|h| h.join(".codex"))
}

fn dirs_home() -> Option<PathBuf> {
    crate::env::home_dir()
}

fn read_local_config(home: &std::path::Path) -> Result<Option<String>, FetchError> {
    use crate::local_file::{self, ReadError};
    let unavailable = |reason| {
        FetchError::known(
            format!("cannot read codex config.toml: {reason}"),
            crate::causes::KnownCause::unreadable_file(crate::causes::Program::Codex),
        )
    };
    let path = home.join("config.toml");
    match local_file::read(&path) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|error| unavailable(error.to_string())),
        Err(ReadError::Missing(error)) => match std::fs::symlink_metadata(path) {
            Err(probe) if probe.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(probe) => Err(unavailable(probe.to_string())),
            Ok(_) => Err(unavailable(error.to_string())),
        },
        Err(ReadError::Io(error)) => Err(unavailable(error.to_string())),
        Err(ReadError::Refused(reason)) => Err(unavailable(reason.to_owned())),
    }
}

fn require_codex_home(home: Option<PathBuf>) -> Result<PathBuf, FetchError> {
    home.ok_or_else(|| {
        FetchError::known(
            "cannot resolve CODEX_HOME or $HOME/.codex".to_string(),
            crate::causes::KnownCause::unreadable_file(crate::causes::Program::Codex),
        )
    })
}

/// Resolve the API base, honoring a `chatgpt_base_url` override in config.toml.
fn resolve_base_url(config_toml: Option<&str>) -> String {
    let base = config_toml
        .and_then(parse_chatgpt_base_url)
        .unwrap_or_else(|| DEFAULT_BASE.to_string());
    let mut normalized = base.trim().trim_end_matches('/').to_string();
    if normalized.is_empty() {
        normalized = DEFAULT_BASE.to_string();
    }
    // chatgpt.com / chat.openai.com hosts carry the /backend-api prefix.
    if (normalized.starts_with("https://chatgpt.com")
        || normalized.starts_with("https://chat.openai.com"))
        && !normalized.contains("/backend-api")
    {
        normalized.push_str("/backend-api");
    }
    normalized
}

/// Extract `chatgpt_base_url = "..."` from a config.toml body (comment-aware).
fn parse_chatgpt_base_url(contents: &str) -> Option<String> {
    for raw_line in contents.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "chatgpt_base_url" {
            continue;
        }
        let value = value.trim().trim_matches(['"', '\'']).trim();
        if value.is_empty() {
            return None;
        }
        return Some(value.to_string());
    }
    None
}

fn usage_request(url: String, credentials: &CodexCredentials, timeout: Duration) -> JsonRequest {
    let mut request = JsonRequest::get(url)
        .timeout(timeout)
        .bearer(&credentials.bearer)
        .header(Header::new("User-Agent", "ai-provider-quota"));
    if let Some(account_id) = &credentials.account_id {
        request = request.header(Header::new("ChatGPT-Account-Id", account_id.clone()));
    }
    request
}

async fn send_codex_request(
    request: JsonRequest,
    client: &reqwest::Client,
    preserve_provider_status: bool,
) -> Result<Vec<u8>, FetchError> {
    let reply = if preserve_provider_status {
        request
            .send_provider_status_first(client, PROVIDER_NAME)
            .await
            .map(|response| response.body)
    } else {
        request.send(client).await
    };
    reply.map_err(|error| {
        if !says_workspace_is_closed(&error) {
            error
        } else if preserve_provider_status {
            FetchError::known(
                "This ChatGPT workspace is closed. Remove its sign-in: `ck auth logout`."
                    .to_string(),
                crate::causes::KnownCause::WorkspaceClosed,
            )
        } else {
            FetchError::known(
                "This ChatGPT workspace is closed. Remove its sign-in: `codex logout`.".to_string(),
                crate::causes::KnownCause::WorkspaceClosed,
            )
        }
    })
}

/// Whether ChatGPT refused because the workspace doesn't exist any more. That
/// doesn't pass, so its last figures must not stay. Any other HTTP 402 may.
fn says_workspace_is_closed(error: &FetchError) -> bool {
    let detail = match error {
        FetchError::ProviderStatus(402, body) => body,
        FetchError::Upstream(detail) | FetchError::Unreachable(detail)
            if detail.starts_with("HTTP 402") =>
        {
            detail
        }
        _ => return false,
    };
    detail.contains("deactivated_workspace")
}

pub(crate) fn normalize_credits_tick(
    response: Result<CreditsHttpResponse, FetchError>,
    local_now: DateTime<Utc>,
) -> Result<(CreditsSnapshot, DateTime<Utc>), FetchError> {
    response.and_then(|response| {
        let now = response_now(response.date_header.as_deref(), local_now);
        normalize_credits(&response.body).map(|credits| (credits, now))
    })
}

pub(crate) fn unarmed_usage_attempt(
    observed: Option<AccountObservation>,
    source: &str,
    snapshot: CodexUsageSnapshot,
    read_at: DateTime<Utc>,
) -> FetchAttempt {
    usage_attempt(observed, source, snapshot, read_at)
}

/// Build a successful attempt from a usage snapshot, carrying its credit pools.
///
/// Every success path goes through here rather than calling
/// `FetchAttempt::success` directly. The armed path returns from six places
/// depending on how far the reset coordinator gets, and attaching pools at each
/// one would make the field appear and disappear by code path -- a consumer
/// would read that as an account gaining and losing its credit product between
/// polls, which is the one thing a balance must never do.
///
/// `read_at` is when the usage reply arrived. The poll can wait seconds longer
/// for the saved resets, and a model reply that reports newer usage meanwhile
/// must not lose to this one.
pub(crate) fn usage_attempt(
    observed: Option<AccountObservation>,
    source: &str,
    snapshot: CodexUsageSnapshot,
    read_at: DateTime<Utc>,
) -> FetchAttempt {
    let mut attempt =
        FetchAttempt::success(observed, source, snapshot.usage).with_value_observed_at(read_at);
    let mut pools = snapshot.pools;
    // This reply's word about the limit, whichever pool stands for it by now: its
    // own, a remembered one, the monthly endpoint's or one without amounts. Same
    // one-direction rule as `overage_limit_reached`: `reached: true` says that
    // further spend is refused, while false is not a promise that the pool may be
    // drawn on.
    if snapshot.spend_limit_reached {
        for pool in pools.iter_mut().filter(|p| p.id == "individual_limit") {
            pool.spendable = Some(false);
        }
    }
    // Always Some, never None: this provider asks about credit on every fetch,
    // so an empty list is the honest answer for an account with no credit
    // product. None would say the question was not asked.
    attempt.pools = Some(pools);
    attempt
}

pub(crate) fn reset_trigger_credit(
    credits: &CreditsSnapshot,
    now: DateTime<Utc>,
) -> Option<&ResetCredit> {
    credits.earliest_usable_credit(now)
}

fn reset_credentials_eligible(config: &CodexConfig, credentials: &CodexCredentials) -> bool {
    config.is_enabled()
        && credentials.is_oauth
        && credentials
            .account_id
            .as_deref()
            .is_some_and(|account_id| !account_id.trim().is_empty())
}

/// The codex usage provider.
pub struct CodexProvider {
    http: reqwest::Client,
    /// The live config handle, shared with the reloader. Read on every
    /// decision, never copied into the provider: a copy would keep spending
    /// banked resets after the operator set `auto_use_resets` to 0.
    reset_config: LiveQuotaConfig,
    reset_transport: Arc<dyn ResetTransport>,
    /// Built on the first turn that finds resets armed, then kept for the
    /// life of the process, so arming at runtime needs no restart and a host
    /// that never arms never touches the redemption journal. A build failure
    /// is kept too: a journal directory that cannot be written is not retried
    /// every turn, and each armed tick reports it instead.
    reset_coordinator: std::sync::OnceLock<Result<Arc<ResetCoordinator>, String>>,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    codex_home_override: Option<PathBuf>,
    #[cfg(test)]
    vault_base_override: Option<String>,
    reset_tick_logger: ResetTickLogger,
    /// Each person's last readable workspace credit-limit pool, so a reading
    /// whose limit couldn't be parsed keeps it rather than dropping it (see
    /// [`CodexUsageSnapshot::spend_control_unreadable`]). Process memory only.
    last_budget: std::sync::Mutex<std::collections::HashMap<monthly_limit::SeatPerson, Pool>>,
    /// Monthly credit limits read from their own endpoint.
    monthly_limits: Arc<monthly_limit::MonthlyLimits>,
    /// Uses by the older settings, until the registry takes them.
    automatic_uses: std::sync::Mutex<Vec<crate::saved_resets::AutomaticUse>>,
    /// What each sign-in's newest poll listed, for a press by hand: the
    /// journal's key of the seat, the credits, and how far OpenAI's clock is
    /// ahead. By sign-in, because two people of one workspace that is published
    /// as one row have credits of their own. Absent when the list couldn't be
    /// read.
    held_credits: std::sync::Mutex<
        std::collections::HashMap<String, (String, CreditsSnapshot, chrono::Duration)>,
    >,
    /// Accounts for which the older settings sent a use, until the registry
    /// takes them; see [`UsageProvider::take_redeemed_accounts`].
    redeemed: std::sync::Mutex<Vec<String>>,
}

impl CodexProvider {
    fn reset_request(
        &self,
        context: &ServedCodexContext,
        base_url: String,
        account_id: &str,
    ) -> ResetRequest {
        let auth_failure = match (
            self.credential_source.as_ref(),
            context.vault_handle.as_ref(),
            context.record_version,
        ) {
            (Some(source), Some(handle), Some(record_version)) => {
                Some(crate::codex_resets::AuthFailureContext {
                    source: Arc::clone(source),
                    handle: handle.clone(),
                    record_version,
                })
            }
            _ => None,
        };
        ResetRequest {
            base_url,
            bearer: context.bearer.clone(),
            account_id: account_id.to_owned(),
            auth_failure,
        }
    }
    pub fn new(
        reset_config: impl Into<LiveQuotaConfig>,
        credential_source: Option<Arc<dyn CredentialSource>>,
    ) -> Self {
        Self::new_with_handle_loader(
            reset_config,
            credential_source,
            Arc::new(VaultHandleLoader::default()),
        )
    }

    pub(crate) fn new_with_handle_loader(
        reset_config: impl Into<LiveQuotaConfig>,
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        let http = crate::http::provider_client();
        let live_config: LiveQuotaConfig = reset_config.into();
        Self {
            reset_transport: Arc::new(ReqwestResetTransport::new(http.clone())),
            http,
            reset_config: live_config,
            reset_coordinator: std::sync::OnceLock::new(),
            credential_source,
            handle_loader,
            codex_home_override: None,
            #[cfg(test)]
            vault_base_override: None,
            reset_tick_logger: ResetTickLogger::default(),
            last_budget: std::sync::Mutex::new(std::collections::HashMap::new()),
            monthly_limits: Arc::default(),
            automatic_uses: std::sync::Mutex::default(),
            held_credits: std::sync::Mutex::default(),
            redeemed: std::sync::Mutex::default(),
        }
    }

    /// Keep a person's workspace credit-limit pool consistent across readings.
    ///
    /// A readable pool is remembered. A reading that states a budget but can't
    /// be read gets the remembered pool back, so a consumer doesn't take its
    /// absence for "no budget". A reading with no budget (wham sends `null`)
    /// forgets it.
    fn settle_budget(
        &self,
        person: &monthly_limit::SeatPerson,
        mut snapshot: CodexUsageSnapshot,
    ) -> CodexUsageSnapshot {
        let Ok(mut last) = self.last_budget.lock() else {
            return snapshot;
        };
        let current = snapshot
            .pools
            .iter()
            .find(|pool| pool.id == "individual_limit")
            .cloned();
        match (current, snapshot.spend_control_unreadable) {
            (Some(pool), _) => {
                last.insert(person.clone(), pool);
            }
            (None, true) => {
                // With nothing remembered (a first reading, or after a restart),
                // publish the budget as existing with its amount unstated. An
                // absent pool would tell a consumer "no budget" and clear the one
                // it holds; `basis: unstated` with no amounts means "a budget
                // exists, amount unknown", which is what this reading says.
                snapshot.pools.push(
                    last.get(person)
                        .cloned()
                        .unwrap_or_else(unstated_individual_limit_pool),
                );
            }
            (None, false) => {
                last.remove(person);
            }
        }
        snapshot
    }

    /// Built through the production constructor, so the tests exercise the
    /// same handling of the config handle that a real registry gets; only the
    /// transport, the coordinator and the Codex home are substituted.
    #[cfg(test)]
    pub(crate) fn new_for_test(
        reset_config: impl Into<LiveQuotaConfig>,
        credential_source: Option<Arc<dyn CredentialSource>>,
        reset_transport: Arc<dyn ResetTransport>,
        reset_coordinator: Arc<ResetCoordinator>,
        handle_loader: impl Into<Arc<VaultHandleLoader>>,
        codex_home_override: PathBuf,
    ) -> Self {
        let mut provider =
            Self::new_with_handle_loader(reset_config, credential_source, handle_loader.into());
        provider.reset_transport = reset_transport;
        provider.reset_coordinator = std::sync::OnceLock::from(Ok(reset_coordinator));
        provider.codex_home_override = Some(codex_home_override);
        provider
    }

    /// The redemption coordinator, if one has been built.
    fn coordinator(&self) -> Option<&Arc<ResetCoordinator>> {
        self.reset_coordinator
            .get()
            .and_then(|built| built.as_ref().ok())
    }

    /// Build the coordinator the first time resets are found armed.
    ///
    /// Called while listing the turn's handles, before any fetch in the turn,
    /// so the coordinator learns every served lane before it can authorize a
    /// redemption. A coordinator that started mid-turn would know none of the
    /// sibling accounts, and the sibling rules would have nothing to hold a
    /// redemption back with. Once built it is kept while resets are disarmed,
    /// and keeps observing lanes, so re-arming finds current sibling readings.
    fn ensure_coordinator_if_armed(&self) {
        if self.reset_config.codex().is_enabled() {
            let _ = self.open_coordinator();
        }
    }

    /// The coordinator, built now if it wasn't before.
    fn open_coordinator(&self) -> Result<Arc<ResetCoordinator>, String> {
        self.reset_coordinator
            .get_or_init(|| {
                ResetCoordinator::from_env()
                    .map(Arc::new)
                    .map_err(|error| error.to_string())
            })
            .clone()
    }

    fn hold_credits(
        &self,
        context: &ServedCodexContext,
        seat: &str,
        credits: Option<&(CreditsSnapshot, DateTime<Utc>)>,
        local_now: DateTime<Utc>,
    ) {
        let handle = context
            .vault_handle
            .clone()
            .unwrap_or_else(CredentialHandle::implicit);
        let mut held = self.held_credits.lock().unwrap_or_else(|p| p.into_inner());
        match credits {
            Some((credits, now)) => held.insert(
                handle.stable_id().to_owned(),
                (seat.to_owned(), credits.clone(), *now - local_now),
            ),
            None => held.remove(handle.stable_id()),
        };
    }

    /// The credit that a press through this sign-in should name: of those that
    /// its newest poll listed, the one that ends first.
    fn credit_to_name(&self, handle: &CredentialHandle, seat: &str) -> Option<String> {
        let held = self.held_credits.lock().unwrap_or_else(|p| p.into_inner());
        let (of, credits, ahead) = held.get(handle.stable_id())?;
        let credit = credits.earliest_usable_credit(Utc::now() + *ahead)?;
        (of == seat).then(|| credit.id.clone())
    }

    /// Point the local lane at `home` on a provider built by
    /// `new_with_handle_loader`, which is the constructor that can share its
    /// loader with a registry.
    #[cfg(test)]
    pub(crate) fn with_codex_home_for_test(mut self, home: PathBuf) -> Self {
        self.codex_home_override = Some(home);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_vault_base_for_test(mut self, base_url: impl Into<String>) -> Self {
        self.vault_base_override = Some(base_url.into());
        self
    }

    fn vault_base(&self) -> String {
        #[cfg(test)]
        if let Some(base_url) = &self.vault_base_override {
            return base_url.clone();
        }
        // The CLI's configured proxy is only authorized for its own login.
        DEFAULT_BASE.to_owned()
    }

    fn resolved_codex_home(&self) -> Option<PathBuf> {
        self.codex_home_override.clone().or_else(codex_home)
    }

    /// The reset coordinator's key for `account_id` read through `handle`.
    ///
    /// A vault sign-in that is one seat of a split (or single-person known)
    /// ChatGPT workspace keys on its person as well; the local `auth.json`
    /// lane and a merged workspace key on the account alone, as before seats.
    pub(crate) fn seat_for(&self, handle: Option<&CredentialHandle>, account_id: &str) -> String {
        let person = self.seat_person_for(handle, account_id);
        crate::codex_resets::seat_key(account_id, person.as_deref())
    }

    fn seat_person_for(
        &self,
        handle: Option<&CredentialHandle>,
        account_id: &str,
    ) -> Option<String> {
        handle
            .and_then(CredentialHandle::vault_credential_id)
            .and_then(|credential_id| {
                self.handle_loader
                    .codex_seat_person(credential_id, account_id)
            })
    }

    /// True only when the local login file definitely does not exist.
    ///
    /// Anything short of a clean "not found" -- an unresolvable home directory,
    /// a permission error -- is "could not look", not "absent", and keeps the
    /// lane so its own fetch reports what went wrong.
    fn local_login_absent(&self) -> bool {
        let Some(home) = self.resolved_codex_home() else {
            return false;
        };
        matches!(
            std::fs::symlink_metadata(home.join("auth.json")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    }

    fn report_auth_failure(&self, context: &ServedCodexContext, error: &FetchError) {
        // A served context may carry neither vault handle nor version: a local
        // credential has no custodian to report to. Resolve those first, then let
        // the shared helper decide whether the error itself is reportable.
        let (Some(handle), Some(record_version)) =
            (context.vault_handle.as_ref(), context.record_version)
        else {
            return;
        };
        crate::credential_source::report_vault_auth_failure(
            self.credential_source.as_ref(),
            handle,
            record_version,
            error,
        );
    }

    /// Read the sign-in behind `handle` for a use of a saved reset, and make
    /// sure that it's still the account and the person the use was meant for.
    async fn resolve_reset_request(
        &self,
        handle: &CredentialHandle,
        account_id: &str,
        person_id: Option<&str>,
    ) -> Result<ResetRequest, crate::codex_resets::SavedResetError> {
        use crate::codex_resets::SavedResetError;
        let (context, base_url) = if handle.is_vault() {
            let source = self
                .credential_source
                .as_ref()
                .ok_or(SavedResetError::UnknownAccount)?;
            let credential = crate::credential_source::get_vault_credential(
                source,
                handle,
                crate::credential_source::VAULT_READ_MIN_TTL_MS,
            )
            .await
            .map_err(|_| SavedResetError::ProviderUnavailable("credential unavailable".into()))?;
            (
                ServedCodexContext::vault(handle.clone(), credential).map_err(|_| {
                    SavedResetError::ProviderUnavailable("credential unreadable".into())
                })?,
                self.vault_base(),
            )
        } else {
            // Without the file nobody is signed in. One that can't be read says
            // nothing about whose it is.
            let refused = |error: FetchError| match error.error_class() {
                "credential_absent" => SavedResetError::UnknownAccount,
                _ => SavedResetError::ProviderUnavailable("credential unreadable".into()),
            };
            let home = self.resolved_codex_home().ok_or_else(|| {
                SavedResetError::ProviderUnavailable("no home folder to look in".into())
            })?;
            let data = crate::env::read_credential_file(
                &home.join("auth.json"),
                "codex auth.json",
                crate::causes::Program::Codex,
            )
            .map_err(refused)?;
            let config_toml =
                read_local_config(&home).map_err(|_| SavedResetError::LocalSourceUnavailable)?;
            (
                ServedCodexContext::local(parse_credentials(&data).map_err(refused)?),
                resolve_base_url(config_toml.as_deref()),
            )
        };
        // A credential can rotate after the usage row was read. Never spend
        // on the replacement identity using the old row's account label.
        if !context.is_oauth || context.canonical_account_id.as_deref() != Some(account_id) {
            return Err(SavedResetError::UnknownAccount);
        }
        // The same holds for the person: a seat's spend goes out only on a
        // sign-in the vault says is still that person's, so another person
        // signing in on the same record is never charged for it.
        if !context.matches_seat_person(person_id) {
            return Err(SavedResetError::UnknownAccount);
        }
        Ok(self.reset_request(&context, base_url, account_id))
    }

    async fn fetch_context(
        &self,
        context: ServedCodexContext,
        base_url: String,
        attempt_started: Moment,
    ) -> FetchAttempt {
        let source = context.source;
        let credentials = context.credentials();
        let preserve_provider_status = context.vault_handle.is_some();
        let usage_url = format!("{base_url}{USAGE_PATH}");
        let account_id = context
            .canonical_account_id
            .as_deref()
            .filter(|account_id| context.is_oauth && !account_id.trim().is_empty());
        // The reset rules key on the seat, not the workspace: two people in one
        // ChatGPT workspace each have their own allowance and saved resets. The
        // HTTP requests still name the workspace (`account_id`).
        let person = account_id
            .and_then(|account_id| self.seat_person_for(context.vault_handle.as_ref(), account_id));
        if !context.matches_seat_person(person.as_deref()) {
            // A credential can change before the vault listing does. Do not
            // attribute usage or a reset to the listed seat until the
            // credential confirms it.
            eprintln!("{LOG_TAG} codex vault credential person does not match the listed seat; skipping usage and saved resets");
            return FetchAttempt::unverified_vault_failure(
                crate::credential_source::VaultGetError::Transient,
            );
        }
        let seat = account_id
            .map(|account_id| crate::codex_resets::seat_key(account_id, person.as_deref()));
        let observed = Some(AccountObservation {
            person_id: person,
            ..context.observation()
        });
        if let Some(coordinator) = self.coordinator() {
            coordinator.observe_handle_identity(
                &context
                    .vault_handle
                    .clone()
                    .unwrap_or_else(CredentialHandle::implicit),
                seat.as_deref(),
            );
        }
        // Read once here for the choices made before the network calls (the
        // usage timeout, and whether this account counts as a redeemer for its
        // siblings). The redemption itself reads the policy again below.
        let reset_config = self.reset_config.codex();
        let reset_eligible = account_id.is_some_and(|account_id| {
            reset_credentials_eligible(&reset_config, &credentials) && !account_id.trim().is_empty()
        });

        let Some(account_id) = account_id else {
            let usage = send_codex_request(
                usage_request(usage_url, &credentials, REQUEST_TIMEOUT),
                &self.http,
                preserve_provider_status,
            )
            .await;
            let read_at = Utc::now();
            let usage = usage.and_then(|body| normalize_usage_snapshot(&body));
            if let Err(error) = &usage {
                self.report_auth_failure(&context, error);
            }
            if reset_config.is_enabled() {
                let facts = usage.as_ref().ok().map(|snapshot| {
                    UsageFacts::from_usage(&snapshot.usage, snapshot.limit_reached)
                });
                self.reset_tick_logger
                    .emit(None, facts.as_ref(), None, None, false, false);
            }
            return match usage {
                Ok(snapshot) => {
                    let plan_type = snapshot.plan_type.clone();
                    let reading = automatic::limit_reading(&snapshot, None, Utc::now());
                    unarmed_usage_attempt(observed, source, snapshot, read_at)
                        .with_limit_reading(reading)
                        .with_account_info(context.account_info(plan_type))
                }
                Err(error) => FetchAttempt::failure(observed, Some(source.to_string()), error),
            };
        };

        let monthly_limit_url = monthly_limit::url(&base_url, account_id);
        let reset_request = self.reset_request(&context, base_url, account_id);
        let seat = seat.as_deref().unwrap_or(account_id);
        let usage_timeout = if reset_eligible {
            ARMED_USAGE_TIMEOUT
        } else {
            REQUEST_TIMEOUT
        };
        let usage_future = async {
            let reply = send_codex_request(
                usage_request(usage_url, &credentials, usage_timeout),
                &self.http,
                preserve_provider_status,
            )
            .await;
            (reply, Moment::now())
        };
        // Metadata reads are always allowed for account-scoped OAuth contexts;
        // only the coordinator below can authorize a consume POST.
        let credits_future = self.reset_transport.fetch_credits(&reset_request);
        let ((usage_http, read), credits_http) = tokio::join!(usage_future, credits_future);
        let read_at = read.wall;
        if let Err(error) = &credits_http {
            reset_request.report_auth_failure(error);
        }

        // The person comes from the served credential, not from the seat: a
        // workspace published as one row has no seat person, yet each of its
        // sign-ins has its own credit limit.
        let budget_person = monthly_limit::SeatPerson::new(
            account_id,
            context.person_id.as_deref(),
            &context.bearer,
        );
        let usage_snapshot = usage_http
            .and_then(|body| normalize_usage_snapshot(&body))
            .map(|snapshot| self.settle_budget(&budget_person, snapshot));
        let local_now = Utc::now();
        let credits_snapshot = normalize_credits_tick(credits_http, local_now);
        self.hold_credits(&context, seat, credits_snapshot.as_ref().ok(), local_now);

        let mut usage_snapshot = match usage_snapshot {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.report_auth_failure(&context, &error);
                let credits = credits_snapshot.as_ref().ok().map(|(credits, _)| credits);
                let earliest_expiry = credits.and_then(CreditsSnapshot::earliest_available_expiry);
                self.reset_tick_logger.emit(
                    Some(seat),
                    None,
                    credits,
                    earliest_expiry,
                    false,
                    false,
                );
                return FetchAttempt::failure(observed, Some(source.to_string()), error);
            }
        };
        if let Some(url) = monthly_limit_url.filter(|_| usage_snapshot.monthly_limit_wanted) {
            let (limit, _refresh) = self.monthly_limits.read(
                budget_person,
                url,
                &credentials,
                &self.http,
                Instant::now(),
            );
            monthly_limit::publish(&mut usage_snapshot.pools, limit);
        }
        let facts = UsageFacts::from_usage(&usage_snapshot.usage, usage_snapshot.limit_reached);
        let reading =
            automatic::limit_reading(&usage_snapshot, credits_snapshot.as_ref().ok(), local_now);
        let account_wall_redemption_lift =
            credits_snapshot.as_ref().ok().and_then(|(credits, _)| {
                account_wall_redemption_lift(
                    &usage_snapshot.usage,
                    credits.reported_available_count,
                )
            });
        // HERE, BEFORE ANY ELIGIBILITY CHECK. An account holding no banked credit
        // returns below without ever reaching the coordinator, and that is exactly
        // the account whose headroom should stop a walled sibling spending one.
        //
        // The credit half asks the same question the tick below asks before it
        // reaches the coordinator -- armed, and holding a credit it may safely
        // spend -- so an account the policy picks to redeem is one that would.
        if let Some(coordinator) = self.coordinator() {
            let redeemable_credit = reset_eligible
                && credits_snapshot
                    .as_ref()
                    .is_ok_and(|(credits, now)| reset_trigger_credit(credits, *now).is_some());
            coordinator.observe_handle(
                &context
                    .vault_handle
                    .clone()
                    .unwrap_or_else(CredentialHandle::implicit),
                seat,
                &facts,
                redeemable_credit,
                account_wall_redemption_lift,
                read,
            );
        }
        let (credits, now) = match credits_snapshot {
            Ok(snapshot) => snapshot,
            Err(error) => {
                eprintln!(
                    "{LOG_TAG} warning: codex credits GET failed account_id={seat}: {error}; usage metadata unavailable"
                );
                self.reset_tick_logger
                    .emit(Some(seat), Some(&facts), None, None, false, false);
                let account_info = context.account_info(usage_snapshot.plan_type.clone());
                return usage_attempt(observed, source, usage_snapshot, read_at)
                    .with_limit_reading(reading)
                    .with_account_info(account_info);
            }
        };
        let saved_resets = Some(credits.saved_resets());
        let account_info = context.account_info(usage_snapshot.plan_type.clone());
        let Some(credit) = reset_trigger_credit(&credits, now) else {
            if let Some(coordinator) = self.coordinator() {
                let withheld = (reset_eligible
                    && self.reset_config.codex().is_enabled()
                    && credits.reported_available_count > 0
                    && facts.at_wall_or_full())
                .then(|| {
                    let detail = if credits.available_expiries.is_empty() {
                        "no usable expiry was reported"
                    } else if credits.available.is_empty() {
                        "no available credit has an id"
                    } else {
                        "the credit is inside the expiry safety margin"
                    };
                    withheld_line(seat, "not_redeemable_yet", detail)
                });
                coordinator.announce_withheld(seat, withheld.as_deref());
            }
            self.reset_tick_logger.emit(
                Some(seat),
                Some(&facts),
                Some(&credits),
                None,
                false,
                false,
            );
            return usage_attempt(observed, source, usage_snapshot, read_at)
                .with_limit_reading(reading)
                .with_account_info(account_info)
                .with_saved_resets(saved_resets);
        };

        let earliest_expiry = credit.expires_at;
        if !reset_eligible {
            self.reset_tick_logger.emit(
                Some(seat),
                Some(&facts),
                Some(&credits),
                Some(earliest_expiry),
                false,
                false,
            );
            return usage_attempt(observed, source, usage_snapshot, read_at)
                .with_limit_reading(reading)
                .with_account_info(account_info)
                .with_saved_resets(saved_resets);
        }

        let coordinator = match self.reset_coordinator.get() {
            Some(Ok(coordinator)) => coordinator,
            built => {
                // `None`: resets were armed after this turn listed its handles,
                // so the coordinator starts on the next turn, once it has seen
                // every lane. Skipping one tick is the safe side of that race.
                if let Some(Err(error)) = built {
                    eprintln!(
                        "{LOG_TAG} warning: codex reset journal path unavailable: {error}; tick disarmed"
                    );
                }
                self.reset_tick_logger.emit(
                    Some(seat),
                    Some(&facts),
                    Some(&credits),
                    Some(earliest_expiry),
                    false,
                    false,
                );
                return usage_attempt(observed, source, usage_snapshot, read_at)
                    .with_limit_reading(reading)
                    .with_account_info(account_info)
                    .with_saved_resets(saved_resets);
            }
        };
        // READ AGAIN AT THE MOMENT OF DECIDING. The usage and credits requests
        // above can take seconds, and a reload in that time must reach this
        // redemption: an operator who has just set `auto_use_resets` to 0 must
        // not have a credit spent on the strength of the value it replaced. The
        // same goes for a settings file that somebody broke in that time.
        self.reset_config.check_user_file();
        let reset_config = self.reset_config.codex();
        let result = coordinator
            .process_tick(
                seat,
                ResetTickInput {
                    armed: reset_config.is_enabled(),
                    now,
                    earliest_expiry: Some(earliest_expiry),
                    credit_id: Some(credit.id.clone()),
                    credits: credits.clone(),
                    auto_use_resets_secs: reset_config.auto_use_resets,
                    account_wall_min_reset_secs: reset_config.account_wall_min_reset_secs(),
                    account_wall_redemption_lift,
                    facts: facts.clone(),
                    // An age that the clocks can't tell counts as too old to
                    // send anything on.
                    elapsed_since_attempt_start: attempt_started
                        .age(Moment::now())
                        .unwrap_or(Duration::MAX),
                },
                self.reset_transport.as_ref(),
                &reset_request,
            )
            .await;
        if result.consume_attempted {
            // Also when no answer came: the reset may have happened. The poll
            // that follows at once can't use another one. The journal holds back
            // each new use of the account for 30 minutes. One without an answer
            // goes out again 60 seconds later at the earliest, under its own id,
            // and while its credit is still there only if a new use would be sent.
            self.redeemed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(account_id.to_string());
        }
        if let Some((request_id, why)) = result.used {
            let used = crate::saved_resets::AutomaticUse {
                provider: PROVIDER_NAME.to_string(),
                credential_ref: context
                    .vault_handle
                    .as_ref()
                    .and_then(CredentialHandle::vault_credential_id)
                    .map(str::to_string),
                request_id,
                why,
                remaining: u32::try_from(credits.reported_available_count)
                    .ok()
                    .and_then(|count| count.checked_sub(1)),
            };
            self.automatic_uses
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(used);
        }
        self.reset_tick_logger.emit(
            Some(seat),
            Some(&facts),
            Some(&credits),
            Some(earliest_expiry),
            result.armed,
            result.relax_eligible,
        );
        usage_attempt(observed, source, usage_snapshot, read_at)
            .with_limit_reading(reading)
            .with_account_info(account_info)
            .with_saved_resets(saved_resets)
            .with_relax_eligible(result.relax_eligible)
    }
}

impl Default for CodexProvider {
    fn default() -> Self {
        Self::new(CodexConfig::default(), None)
    }
}

#[async_trait]
impl UsageProvider for CodexProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    /// The local `auth.json` lane is always enumerated beside the vault handles,
    /// including when the local login belongs to an account the vault also
    /// holds. It is the backup that keeps such an account visible while the
    /// vault is down or restarting: its credential read fails, and a healthy
    /// local login is then the only lane still serving the account.
    ///
    /// A FAILING local lane for a vault-held account must not speak for that
    /// account (a stale login would report a healthy account's credential as
    /// rejected while the vault slot's label is in flux, insula#23). That is
    /// decided where entries are published, in `Registry::usage_snapshot`,
    /// because only the registry sees the vault slots beside this one.
    ///
    /// THE ONE CASE THE LANE IS LEFT OUT: vault handles exist and `auth.json`
    /// does not exist. Enumerated anyway, the lane could only fail `NoSession`
    /// with no account identity. An identity-less failing slot stops the
    /// registry from listing the provider in `completeProviders` (the claim that
    /// every account was read), so a host keeping all its codex accounts in the
    /// vault would never be complete, and would also publish an unlabelled
    /// `credential_absent` row beside its healthy accounts. Seen on a host with
    /// no `~/.codex/auth.json` (insula#23). With no vault handles the lane stays,
    /// so an unconfigured host still reports the missing credential.
    fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
        let vault = if self.credential_source.is_some() {
            self.handle_loader.codex_handles()?
        } else {
            Vec::new()
        };
        let mut handles = Vec::new();
        if vault.is_empty() || !self.local_login_absent() {
            handles.push(CredentialHandle::implicit());
        }
        handles.extend(vault);
        self.ensure_coordinator_if_armed();
        if let Some(coordinator) = self.coordinator() {
            coordinator.register_handles(&handles);
        }
        Ok(handles)
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let attempt = async {
            let attempt_started = Moment::now();
            if handle.is_vault() {
                let Some(credential_source) = self.credential_source.as_ref() else {
                    return FetchAttempt::unverified_vault_failure(
                        crate::credential_source::VaultGetError::Permanent,
                    );
                };
                let credential = match crate::credential_source::get_vault_credential(
                    credential_source,
                    handle,
                    crate::credential_source::VAULT_READ_MIN_TTL_MS,
                )
                .await
                {
                    Ok(credential) => credential,
                    Err(error) => return FetchAttempt::unverified_vault_failure(error),
                };
                let fallback_observation = Some(AccountObservation::new(
                    canonical_account_id(credential.account_id.clone()),
                    Some(credential.record_version),
                ));
                let context = match ServedCodexContext::vault(handle.clone(), credential) {
                    Ok(context) => context,
                    Err(error) => {
                        return FetchAttempt::failure(fallback_observation, None, error);
                    }
                };
                self.fetch_context(context, self.vault_base(), attempt_started)
                    .await
            } else {
                let codex_home = self.resolved_codex_home();
                let resolved = tokio::task::spawn_blocking(move || {
                    let home = require_codex_home(codex_home)?;
                    let auth_path = home.join("auth.json");
                    let data = crate::env::read_credential_file(
                        &auth_path,
                        "codex auth.json",
                        crate::causes::Program::Codex,
                    )?;
                    let credentials = parse_credentials(&data)?;
                    let config_toml = read_local_config(&home)?;
                    Ok::<_, FetchError>((ServedCodexContext::local(credentials), config_toml))
                })
                .await;
                let (context, config_toml) = match resolved {
                    Ok(Ok(resolved)) => resolved,
                    Ok(Err(error)) => {
                        if self.reset_config.codex().is_enabled() {
                            self.reset_tick_logger
                                .emit(None, None, None, None, false, false);
                        }
                        return FetchAttempt::failure(None, None, error);
                    }
                    Err(_) => {
                        if self.reset_config.codex().is_enabled() {
                            self.reset_tick_logger
                                .emit(None, None, None, None, false, false);
                        }
                        return FetchAttempt::failure(
                            None,
                            None,
                            FetchError::Decode(
                                "codex credential resolution task panicked".to_string(),
                            ),
                        );
                    }
                };
                let mut attempt = self
                    .fetch_context(
                        context,
                        resolve_base_url(config_toml.as_deref()),
                        attempt_started,
                    )
                    .await;
                // insula never renews this sign-in, and nothing else in the entry
                // says that it isn't one of the vault's.
                if attempt.sign_in_rejected {
                    attempt.usage = Err(FetchError::known(
                        "Run `codex login`, or `codex logout` if unused. The Codex CLI's \
                         auth.json was refused."
                            .to_string(),
                        crate::causes::KnownCause::LocalLoginEnded(
                            crate::causes::Program::Codex,
                            crate::causes::LoginLegacy::Unauthorized,
                        ),
                    ));
                }
                attempt
            }
        }
        .await;
        if attempt.usage.is_err() {
            if let Some(coordinator) = self.coordinator() {
                if let Some(observed) = &attempt.observed {
                    let seat = observed
                        .account_id
                        .as_deref()
                        .map(|account_id| self.seat_for(Some(handle), account_id));
                    coordinator.observe_handle_identity(handle, seat.as_deref());
                }
                coordinator.observe_handle_failure(handle);
            }
        }
        attempt
    }

    fn reset_journal(&self) -> Option<Arc<ResetCoordinator>> {
        self.open_coordinator().ok()
    }

    async fn send_saved_reset(
        &self,
        order: crate::saved_resets::SavedResetOrder,
    ) -> crate::saved_resets::OrderResult {
        self.send_order(order).await
    }

    fn take_redeemed_accounts(&self) -> Vec<String> {
        std::mem::take(
            &mut *self
                .redeemed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    fn take_automatic_uses(&self) -> Vec<crate::saved_resets::AutomaticUse> {
        std::mem::take(
            &mut *self
                .automatic_uses
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    async fn use_saved_reset(
        &self,
        handle: &CredentialHandle,
        account_id: &str,
        person_id: Option<&str>,
        request_id: &str,
        // Codex states one kind of saved reset, so a requested kind is ignored.
        _kind: Option<&str>,
    ) -> crate::codex_resets::SavedResetResult {
        use crate::codex_resets::{Press, SavedResetError, SavedResetResult, CONSUME_TIMEOUT};
        // The journal keys the spend on the seat, so request-id replay and the
        // spend bound are per person within a split workspace.
        let seat = crate::codex_resets::seat_key(account_id, person_id);
        // Manual intent is independent of auto_use_resets, but both paths must
        // share this coordinator's journal lock for whole-file writes.
        let coordinator = match self.open_coordinator() {
            Ok(coordinator) => coordinator,
            Err(error) => {
                return SavedResetResult::before_post(SavedResetError::ProviderUnavailable(error))
            }
        };
        match coordinator.saved_reset_outcome(&seat, request_id) {
            Ok(Some(outcome)) => {
                return SavedResetResult {
                    result: Ok(outcome),
                    consume_attempted: false,
                    no_reset_left: false,
                }
            }
            Ok(None) => {}
            Err(error) => {
                return SavedResetResult::before_post(SavedResetError::ProviderUnavailable(
                    error.to_string(),
                ))
            }
        }
        let request = match self
            .resolve_reset_request(handle, account_id, person_id)
            .await
        {
            Ok(request) => request,
            Err(error) => return SavedResetResult::before_post(error),
        };
        let credit = self.credit_to_name(handle, &seat);
        coordinator
            .use_saved_reset(
                &seat,
                Press {
                    request_id,
                    credit_id: credit.as_deref(),
                },
                Utc::now(),
                self.reset_transport.as_ref(),
                &request,
                CONSUME_TIMEOUT,
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    // Test clients live for one test, so the pool bound in clippy.toml's
    // client rule does not apply to them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::codex_resets::RedemptionJournal;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct ReportingSource {
        reports: Arc<Mutex<Vec<(u16, u64)>>>,
    }

    #[async_trait]
    impl CredentialSource for ReportingSource {
        async fn get_scoped(
            &self,
            _credential_id: &str,
            _min_ttl_ms: u64,
        ) -> Result<VaultCredential, crate::credential_source::VaultGetError> {
            unreachable!("reporting test does not fetch")
        }

        async fn report_auth_failure_scoped(
            &self,
            _credential_id: &str,
            provider_status: u16,
            record_version: u64,
        ) {
            self.reports
                .lock()
                .unwrap()
                .push((provider_status, record_version));
        }
    }

    async fn serve_one_raw_response(response: Vec<u8>) -> String {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 8192];
            let _ = stream.read(&mut request).await;
            stream.write_all(&response).await.unwrap();
        });
        format!("http://{address}/backend-api")
    }

    async fn serve_codex_metadata_routes(
        usage_body: Vec<u8>,
        credits_body: Vec<u8>,
    ) -> (
        String,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let usage_gets = Arc::new(AtomicUsize::new(0));
        let credits_gets = Arc::new(AtomicUsize::new(0));
        let consume_posts = Arc::new(AtomicUsize::new(0));
        let usage_gets_server = Arc::clone(&usage_gets);
        let credits_gets_server = Arc::clone(&credits_gets);
        let consume_posts_server = Arc::clone(&consume_posts);
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 2048];
                loop {
                    let read = stream.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&request);
                let path = request.split_whitespace().nth(1).unwrap_or("");
                let (body, method) = if path.ends_with("/wham/usage") {
                    usage_gets_server.fetch_add(1, Ordering::SeqCst);
                    (&usage_body, "GET")
                } else if path.ends_with("/wham/rate-limit-reset-credits") {
                    credits_gets_server.fetch_add(1, Ordering::SeqCst);
                    (&credits_body, "GET")
                } else if path.ends_with("/wham/rate-limit-reset-credits/consume") {
                    consume_posts_server.fetch_add(1, Ordering::SeqCst);
                    (&credits_body, "POST")
                } else {
                    (&credits_body, "GET")
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.write_all(body).await.unwrap();
                let _ = method;
            }
        });
        (
            format!("http://{address}/backend-api"),
            usage_gets,
            credits_gets,
            consume_posts,
            task,
        )
    }

    fn context_config(base_url: &str) -> Option<String> {
        Some(format!("chatgpt_base_url = {base_url:?}\n"))
    }

    struct CountingResetTransport {
        gets: AtomicUsize,
        posts: AtomicUsize,
        fail_get: bool,
    }

    #[async_trait]
    impl ResetTransport for CountingResetTransport {
        async fn fetch_credits(
            &self,
            _request: &ResetRequest,
        ) -> Result<CreditsHttpResponse, FetchError> {
            self.gets.fetch_add(1, Ordering::SeqCst);
            if self.fail_get {
                return Err(FetchError::Upstream("credits unavailable".to_string()));
            }
            Ok(CreditsHttpResponse {
                body: br#"{
                    "credits": [{
                        "id": "credit-unarmed",
                        "status": "available",
                        "expires_at": "2026-07-15T12:00:00Z"
                    }],
                    "available_count": 1
                }"#
                .to_vec(),
                date_header: None,
            })
        }

        async fn consume(
            &self,
            _request: &ResetRequest,
            _redeem_request_id: &str,
            _credit_id: Option<&str>,
        ) -> Result<Vec<u8>, FetchError> {
            self.posts.fetch_add(1, Ordering::SeqCst);
            Err(FetchError::Upstream(
                "consume should not be called".to_string(),
            ))
        }
    }

    #[tokio::test]
    async fn an_unreadable_local_config_stops_both_the_poll_and_the_reset() {
        let home = crate::tests::ResetTempDir::with_prefix("ck-codex-local", "unreadable-config");
        std::fs::write(
            home.path().join("auth.json"),
            r#"{"tokens":{"access_token":"synthetic-bearer","account_id":"synthetic-account"}}"#,
        )
        .unwrap();
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let proxy =
            reqwest::Proxy::all(format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let routed = Arc::new(AtomicUsize::new(0));
        let received = routed.clone();
        let server = tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                received.fetch_add(1, Ordering::SeqCst);
            }
        });
        let transport = Arc::new(CountingResetTransport {
            gets: AtomicUsize::new(0),
            posts: AtomicUsize::new(0),
            fail_get: false,
        });
        let journal = Arc::new(
            ResetCoordinator::new(RedemptionJournal::new(home.path().join("redemptions.json")))
                .unwrap(),
        );
        let mut provider = CodexProvider::new_for_test(
            CodexConfig::default(),
            None,
            transport.clone(),
            journal,
            VaultHandleLoader::default(),
            home.path().to_path_buf(),
        );
        provider.http = crate::http::client_builder().proxy(proxy).build().unwrap();
        let handle = CredentialHandle::implicit();
        assert_eq!(
            provider
                .resolve_reset_request(&handle, "synthetic-account", None)
                .await
                .unwrap()
                .base_url,
            DEFAULT_BASE,
        );

        std::fs::create_dir(home.path().join("config.toml")).unwrap();
        let reading = provider.fetch_handle(&handle).await;
        let result = provider
            .use_saved_reset(
                &handle,
                "synthetic-account",
                None,
                "synthetic-request",
                None,
            )
            .await;
        server.abort();
        assert!(matches!(
            reading.usage,
            Err(error) if error.is_legacy(crate::causes::Legacy::LocalUnavailable)
        ));
        assert_eq!(
            result.result,
            Err(crate::codex_resets::SavedResetError::LocalSourceUnavailable)
        );
        assert!(!result.consume_attempted);
        assert_eq!(routed.load(Ordering::SeqCst), 0);
        assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_local_config_link_is_not_an_absent_config() {
        let home = crate::tests::ResetTempDir::with_prefix("ck-codex-local", "dangling-config");
        std::os::unix::fs::symlink("missing.toml", home.path().join("config.toml")).unwrap();
        assert!(matches!(
            read_local_config(home.path()),
            Err(error) if error.is_legacy(crate::causes::Legacy::LocalUnavailable)
        ));
    }

    /// The workspace credit limit travels the provider's real fetch path into
    /// the published entry's `spend`, reset included, and the published entry
    /// passes the wire rules.
    ///
    /// SYNTHETIC-FROM-TYPED-DESCRIPTION (insula#28): the `spend_control` value is
    /// built from the reporter's typed record of a team account, since no live
    /// instance exists anywhere now.
    #[tokio::test]
    async fn the_individual_limit_reaches_the_published_spend() {
        // The window resets an hour from now so the wire rules judge a live
        // window rather than one whose reset has already passed.
        let window_reset = chrono::Utc::now().timestamp() + 3600;
        let usage_body = format!(
            r#"{{
            "plan_type": "team",
            "rate_limit": {{
                "primary_window": {{"used_percent": 41.0, "reset_at": {window_reset}, "limit_window_seconds": 18000}}
            }},
            "spend_control": {{ "reached": false, "individual_limit": {{
                "source": "workspace_spend_controls", "unit": "credit",
                "limit": "1000", "used": "250.5", "remaining": "749.5",
                "used_percent": 25, "remaining_percent": 75, "reset_at": 1790812800 }} }}
        }}"#
        );
        let usage_response = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            usage_body.len(),
            usage_body
        );
        let usage_base = serve_one_raw_response(usage_response.into_bytes()).await;
        let home = std::env::temp_dir().join(format!(
            "ck-quota-codex-individual-limit-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join("auth.json"),
            br#"{"tokens":{"access_token":"oauth-token","account_id":"acct-limit"}}"#,
        )
        .unwrap();
        std::fs::write(
            home.join("config.toml"),
            context_config(&usage_base).unwrap(),
        )
        .unwrap();

        let transport = Arc::new(CountingResetTransport {
            gets: AtomicUsize::new(0),
            posts: AtomicUsize::new(0),
            fail_get: false,
        });
        let coordinator = Arc::new(
            ResetCoordinator::new(RedemptionJournal::new(
                home.join("state").join("redemptions.json"),
            ))
            .unwrap(),
        );
        let provider = CodexProvider::new_for_test(
            CodexConfig::default(),
            None,
            Arc::clone(&transport) as Arc<dyn ResetTransport>,
            coordinator,
            VaultHandleLoader::default(),
            home.clone(),
        );
        let registry = crate::Registry::new(vec![Box::new(provider)]);
        registry
            .refresh_tick(&tokio_util::sync::CancellationToken::new())
            .await;
        let entries = registry.get_usage(None).await;
        let _ = std::fs::remove_dir_all(&home);

        assert_eq!(entries.len(), 1);
        assert!(entries[0].error.is_none(), "{:?}", entries[0].error);
        let spend = entries[0].spend.as_ref().expect("the pool is published");
        let pool = spend
            .iter()
            .find(|pool| pool.id == "individual_limit")
            .unwrap_or_else(|| panic!("no individual_limit pool: {spend:?}"));
        assert_eq!(pool.resets_at.as_deref(), Some("2026-10-01T00:00:00Z"));
        assert_eq!(
            pool.remaining,
            Some(Amount {
                minor: 7495,
                exponent: 1,
                unit: "credit".to_string()
            })
        );
        // The window is published beside it, not replaced by it.
        assert_eq!(
            entries[0]
                .usage
                .as_ref()
                .unwrap()
                .primary
                .as_ref()
                .unwrap()
                .used_percent,
            41.0
        );
        let report = crate::wire_sanity::check_entries(&entries, crate::wire_sanity::now());
        assert_eq!(report.pool_comparisons, 1, "remaining was bounded by total");
        assert_eq!(
            report.pool_resets_checked, 1,
            "the stated reset was checked"
        );
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    #[tokio::test]
    async fn unarmed_registry_http_gets_credits_without_consume_post() {
        let usage_body = br#"{
            "plan_type": "pro",
            "rate_limit": {"primary_window": {"used_percent": 41.0}}
        }"#
        .to_vec();
        let credits_body = br#"{
            "credits": [{
                "id": "credit-http",
                "status": "available",
                "expires_at": "2026-07-15T12:00:00Z"
            }],
            "available_count": 1
        }"#
        .to_vec();
        let (base_url, usage_gets, credits_gets, consume_posts, server) =
            serve_codex_metadata_routes(usage_body, credits_body).await;
        let home = std::env::temp_dir().join(format!(
            "ck-quota-codex-http-unarmed-{}-{}",
            std::process::id(),
            usage_gets.as_ref() as *const _ as usize
        ));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join("auth.json"),
            br#"{"tokens":{"access_token":"oauth-token","account_id":"acct-http-unarmed"}}"#,
        )
        .unwrap();
        std::fs::write(home.join("config.toml"), context_config(&base_url).unwrap()).unwrap();
        let coordinator = Arc::new(
            ResetCoordinator::new(RedemptionJournal::new(home.join("redemptions.json"))).unwrap(),
        );
        let provider = CodexProvider::new_for_test(
            CodexConfig::default(),
            None,
            Arc::new(ReqwestResetTransport::new(reqwest::Client::new())),
            coordinator,
            VaultHandleLoader::default(),
            home.clone(),
        );
        let registry = crate::Registry::new(vec![Box::new(provider)]);
        registry
            .refresh_tick(&tokio_util::sync::CancellationToken::new())
            .await;
        let usage = registry.get_usage(None).await;
        server.await.unwrap();

        assert_eq!(usage.len(), 1);
        assert_eq!(usage[0].account.as_deref(), Some("acct-http-unarmed"));
        assert_eq!(
            usage[0].account_info.as_ref().unwrap().plan_type.as_deref(),
            Some("pro")
        );
        assert_eq!(usage[0].saved_resets.as_ref().unwrap().available_count, 1);
        assert_eq!(usage_gets.load(Ordering::SeqCst), 1);
        assert_eq!(credits_gets.load(Ordering::SeqCst), 1);
        // An unarmed registry reads the credits and never redeems one.
        assert_eq!(consume_posts.load(Ordering::SeqCst), 0);
        let _ = std::fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn credits_get_failure_keeps_codex_usage_healthy() {
        let usage_body = br#"{
            "plan_type": "pro",
            "rate_limit": {
                "primary_window": {"used_percent": 41.0}
            }
        }"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            usage_body.len(),
            String::from_utf8_lossy(usage_body)
        );
        let base_url = serve_one_raw_response(response.into_bytes()).await;
        let transport = Arc::new(CountingResetTransport {
            gets: AtomicUsize::new(0),
            posts: AtomicUsize::new(0),
            fail_get: true,
        });
        let state_dir = std::env::temp_dir().join(format!(
            "ck-quota-codex-credits-failure-{}",
            std::process::id()
        ));
        let coordinator = Arc::new(
            ResetCoordinator::new(RedemptionJournal::new(state_dir.join("redemptions.json")))
                .unwrap(),
        );
        let provider = CodexProvider::new_for_test(
            CodexConfig::default(),
            None,
            Arc::clone(&transport) as Arc<dyn ResetTransport>,
            coordinator,
            VaultHandleLoader::default(),
            state_dir.clone(),
        );
        let attempt = provider
            .fetch_context(
                ServedCodexContext {
                    bearer: "oauth-token".to_string(),
                    canonical_account_id: Some("acct-credits-failure".to_string()),
                    person_id: None,
                    record_version: None,
                    email: None,
                    org_name: None,
                    vault_handle: None,
                    is_oauth: true,
                    source: "oauth",
                },
                base_url,
                Moment::now(),
            )
            .await;

        assert!(attempt.usage.is_ok());
        assert!(attempt.saved_resets.is_none());
        assert_eq!(transport.gets.load(Ordering::SeqCst), 1);
        assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    #[tokio::test]
    async fn i2_local_401_keeps_legacy_error_while_vault_preserves_status() {
        let response =
            b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
        let local_url = serve_one_raw_response(response.to_vec()).await;
        let provider = CodexProvider::default();
        let local = provider
            .fetch_context(
                ServedCodexContext::local(CodexCredentials {
                    bearer: "local-secret".to_string(),
                    account_id: None,
                    email: None,
                    is_oauth: true,
                }),
                local_url,
                Moment::now(),
            )
            .await;
        assert!(matches!(
            local.usage,
            Err(FetchError::Unauthorized(message)) if message.starts_with("HTTP 401")
        ));

        let vault_url = serve_one_raw_response(response.to_vec()).await;
        let vault = provider
            .fetch_context(
                ServedCodexContext {
                    bearer: "vault-secret".to_string(),
                    canonical_account_id: None,
                    person_id: None,
                    email: None,
                    org_name: None,
                    record_version: Some(4),
                    vault_handle: Some(CredentialHandle::scoped("chatgpt:openai", "oauth")),
                    is_oauth: true,
                    source: "vault",
                },
                vault_url,
                Moment::now(),
            )
            .await;
        assert!(matches!(
            vault.usage,
            Err(FetchError::ProviderStatus(401, _))
        ));
    }

    #[tokio::test]
    async fn i4_truncated_401_preserves_status_and_reports_auth_failure() {
        let response =
            b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 100\r\nconnection: close\r\n\r\nshort";
        let base_url = serve_one_raw_response(response.to_vec()).await;
        let reports = Arc::new(Mutex::new(Vec::new()));
        let source: Arc<dyn CredentialSource> = Arc::new(ReportingSource {
            reports: Arc::clone(&reports),
        });
        let provider = CodexProvider::new(CodexConfig::default(), Some(source));
        let attempt = provider
            .fetch_context(
                ServedCodexContext {
                    bearer: "vault-secret".to_string(),
                    canonical_account_id: None,
                    person_id: None,
                    email: None,
                    org_name: None,
                    record_version: Some(44),
                    vault_handle: Some(CredentialHandle::scoped("chatgpt:openai", "oauth")),
                    is_oauth: true,
                    source: "vault",
                },
                base_url,
                Moment::now(),
            )
            .await;
        assert!(matches!(
            attempt.usage,
            Err(FetchError::ProviderStatus(401, _))
        ));
        for _ in 0..20 {
            if !reports.lock().unwrap().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(*reports.lock().unwrap(), vec![(401, 44)]);
    }

    /// A vault credential stays on the provider's own origin, whatever the
    /// local Codex CLI's `config.toml` names as `chatgpt_base_url`.
    ///
    /// The override belongs to the local login: it says where that one CLI
    /// install talks. Vault credentials can belong to other accounts entirely,
    /// so following it hands their bearers to whatever host the file names.
    /// The local lane is fetched first as a control: its bearer does reach the
    /// stub, which shows the stub records `Authorization` headers and that the
    /// assertion about the vault bearer is not vacuous.
    ///
    #[tokio::test]
    async fn external_audit_vault_bearer_never_reaches_the_local_base_url_override() {
        const LOCAL_BEARER: &str = "synthetic-local-bearer";
        const VAULT_BEARER: &str = "synthetic-vault-bearer";
        struct VaultSource;
        #[async_trait]
        impl CredentialSource for VaultSource {
            async fn get_scoped(
                &self,
                _credential_id: &str,
                _min_ttl_ms: u64,
            ) -> Result<VaultCredential, crate::credential_source::VaultGetError> {
                Ok(VaultCredential {
                    person_id: None,
                    payload: VAULT_BEARER.as_bytes().to_vec(),
                    expires_at_ms: None,
                    record_version: 1,
                    account_id: Some("synthetic-vault-account".to_string()),
                    project_id: None,
                    email: None,
                    org_name: None,
                })
            }
        }

        // The host the override names: a loopback stub that records every
        // request and answers each with a small usage body.
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let override_host = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded = Arc::clone(&received);
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = crate::loopback::read_request(&mut stream).await;
                recorded.lock().unwrap().push(request);
                let body = br#"{"rate_limit":{"primary_window":{"used_percent":5}}}"#;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body).await;
            }
        });

        let home = crate::tests::ResetTempDir::with_prefix("ck-quota-codex", "vault-override");
        std::fs::write(
            home.path().join("auth.json"),
            format!(
                r#"{{"tokens":{{"access_token":"{LOCAL_BEARER}","account_id":"synthetic-local-account"}}}}"#
            ),
        )
        .unwrap();
        std::fs::write(
            home.path().join("config.toml"),
            context_config(&format!("http://{override_host}/backend-api")).unwrap(),
        )
        .unwrap();
        let coordinator = Arc::new(
            ResetCoordinator::new(RedemptionJournal::new(home.path().join("redemptions.json")))
                .unwrap(),
        );
        let provider = CodexProvider::new_for_test(
            CodexConfig::default(),
            Some(Arc::new(VaultSource)),
            Arc::new(ReqwestResetTransport::new(crate::http::provider_client())),
            coordinator,
            VaultHandleLoader::default(),
            home.path().to_path_buf(),
        );

        assert_eq!(provider.vault_base(), "https://chatgpt.com/backend-api");
        let (vault_base, vault_usage, vault_credits, _, vault_server) =
            serve_codex_metadata_routes(
                br#"{"rate_limit":{"primary_window":{"used_percent":6}}}"#.to_vec(),
                br#"{"credits":[],"available_count":0}"#.to_vec(),
            )
            .await;
        let provider = provider.with_vault_base_for_test(vault_base);
        let local = provider.fetch_handle(&CredentialHandle::implicit()).await;
        assert!(local.usage.is_ok());
        let vault = provider
            .fetch_handle(&CredentialHandle::scoped(
                "chatgpt:openai:synthetic",
                "oauth",
            ))
            .await;
        assert!(vault.usage.is_ok());
        assert_eq!(vault_usage.load(Ordering::SeqCst), 1);
        assert_eq!(vault_credits.load(Ordering::SeqCst), 1);
        vault_server.abort();
        server.abort();

        let received = received.lock().unwrap().clone();
        let carrying = |bearer: &str| {
            let header = format!("authorization: bearer {bearer}\r\n");
            received
                .iter()
                .filter(|request| request.to_ascii_lowercase().contains(&header))
                .map(|request| request.lines().next().unwrap_or("").to_string())
                .collect::<Vec<_>>()
        };
        assert!(
            !carrying(LOCAL_BEARER).is_empty(),
            "control: the local login's own override must still be followed"
        );
        let leaked = carrying(VAULT_BEARER);
        assert!(
            leaked.is_empty(),
            "the vault bearer reached the override host {override_host}: {leaked:?}"
        );
    }

    /// The local login of `home`, answered by ChatGPT with `reply`.
    async fn local_attempt(reply: &str) -> FetchAttempt {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-codex-local", "refused");
        let base = serve_one_raw_response(reply.as_bytes().to_vec()).await;
        crate::tests::write_owner_only_test_file(
            &temp.path().join("auth.json"),
            br#"{"tokens":{"access_token":"local-token"}}"#,
        );
        crate::tests::write_owner_only_test_file(
            &temp.path().join("config.toml"),
            context_config(&base).unwrap().as_bytes(),
        );
        CodexProvider::default()
            .with_codex_home_for_test(temp.path().to_path_buf())
            .fetch_handle(&CredentialHandle::implicit())
            .await
    }

    fn refusal(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// An account that was removed from the vault can come back as the Codex CLI's
    /// own old login, so its refusal says where it is and how to end it.
    #[tokio::test]
    async fn a_refused_codex_cli_login_names_its_file_and_the_way_out() {
        let attempt = local_attempt(&refusal("401 Unauthorized", "{}")).await;
        assert!(attempt.sign_in_rejected);
        let error = attempt.usage.unwrap_err();
        assert_eq!(error.error_class(), "credential_rejected");
        for words in ["auth.json", "`codex login`", "`codex logout`"] {
            assert!(error.to_string().contains(words), "{error}");
        }

        // A 403 can refuse just this request. Another sign-in wouldn't help.
        let forbidden = local_attempt(&refusal("403 Forbidden", "{}")).await;
        let error = forbidden.usage.unwrap_err();
        assert!(!error.to_string().contains("codex login"), "{error}");
    }

    /// The old figures of a workspace that is gone must not stay, while a 402 for
    /// another reason can pass.
    #[tokio::test]
    async fn only_a_closed_workspace_ends_the_reading_of_a_402() {
        let closed = r#"{"detail":{"code":"deactivated_workspace"}}"#;
        let other = r#"{"detail":{"code":"payment_required"}}"#;
        for vault in [true, false] {
            for (body, class) in [(closed, "credential_unusable"), (other, "upstream_failed")] {
                let base = serve_one_raw_response(refusal("402 Payment", body).into_bytes()).await;
                let request = JsonRequest::get(format!("{base}{USAGE_PATH}"));
                let error = send_codex_request(request, &reqwest::Client::new(), vault)
                    .await
                    .unwrap_err();
                assert_eq!(error.error_class(), class, "vault: {vault}, {error}");
            }
        }
    }

    /// A refusal whose body echoes the rejected bearer must not publish it.
    ///
    /// The failure's `Display` text is what becomes a degraded entry's `error`
    /// and, cut down, the health check's `lastStaleEpisode`. The non-2xx
    /// excerpt is copied into it unredacted, so an upstream that quotes the
    /// credential back in its refusal puts the credential on both surfaces.
    #[tokio::test]
    async fn external_audit_a_refusal_echoing_the_bearer_does_not_publish_it() {
        const BEARER: &str = "synthetic-echoed-bearer";
        let body = format!(r#"{{"error":"invalid bearer {BEARER}"}}"#);
        let response = format!(
            "HTTP/1.1 401 Unauthorized\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let base_url = serve_one_raw_response(response.into_bytes()).await;
        let attempt = CodexProvider::default()
            .fetch_context(
                ServedCodexContext {
                    bearer: BEARER.to_string(),
                    canonical_account_id: None,
                    person_id: None,
                    email: None,
                    org_name: None,
                    record_version: Some(1),
                    vault_handle: Some(CredentialHandle::scoped("chatgpt:openai", "oauth")),
                    is_oauth: true,
                    source: "vault",
                },
                base_url,
                Moment::now(),
            )
            .await;
        let published = attempt
            .usage
            .as_ref()
            .expect_err("a 401 is a failed attempt")
            .to_string();
        assert!(
            published.contains("HTTP 401") && published.contains("invalid bearer"),
            "{published}"
        );
        assert!(
            !published.contains(BEARER),
            "the published error carries the echoed bearer: {published}"
        );
    }

    #[test]
    fn secret_bearing_codex_debug_is_redacted() {
        let secret = "codex-debug-secret";
        let credentials = CodexCredentials {
            bearer: secret.to_string(),
            account_id: Some("acct".to_string()),
            email: None,
            is_oauth: true,
        };
        let auth: AuthFile = serde_json::from_value(serde_json::json!({
            "OPENAI_API_KEY": secret,
            "tokens": { "access_token": secret, "account_id": "acct" }
        }))
        .unwrap();
        for debug in [format!("{credentials:?}"), format!("{auth:?}")] {
            assert!(!debug.contains(secret));
            assert!(debug.contains("redacted"));
        }
    }

    #[test]
    fn vault_context_resolves_trimmed_account_once_with_jwt_fallback() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "chatgpt_account_id": "  jwt-account  "
            }))
            .unwrap(),
        );
        let token = format!("header.{payload}.signature");
        let context = ServedCodexContext::vault(
            CredentialHandle::scoped("chatgpt:openai", "oauth"),
            VaultCredential {
                person_id: None,
                payload: token.into_bytes(),
                expires_at_ms: None,
                record_version: 17,
                account_id: None,
                email: Some("vault@example.com".to_string()),
                org_name: None,
                project_id: None,
            },
        )
        .unwrap();
        assert_eq!(context.canonical_account_id.as_deref(), Some("jwt-account"));
        assert_eq!(context.observation().record_version, Some(17));
        assert_eq!(
            context.account_info(None).unwrap().email.as_deref(),
            Some("vault@example.com")
        );
    }

    #[test]
    fn i5_organization_claim_is_not_an_account_identity() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"organizations":[{"id":"shared-org"}]}"#);
        let token = format!("header.{payload}.signature");
        assert_eq!(chatgpt_account_id(&token), None);
    }

    #[tokio::test]
    async fn usage_auth_failure_report_uses_served_record_version() {
        let reports = Arc::new(Mutex::new(Vec::new()));
        let source: Arc<dyn CredentialSource> = Arc::new(ReportingSource {
            reports: Arc::clone(&reports),
        });
        let provider = CodexProvider::new(CodexConfig::default(), Some(source));
        let context = ServedCodexContext {
            bearer: "secret".to_string(),
            canonical_account_id: Some("acct".to_string()),
            person_id: None,
            email: None,
            org_name: None,
            record_version: Some(23),
            vault_handle: Some(CredentialHandle::scoped("chatgpt:openai", "oauth")),
            is_oauth: true,
            source: "vault",
        };
        provider.report_auth_failure(&context, &FetchError::ProviderStatus(401, String::new()));
        tokio::task::yield_now().await;
        assert_eq!(*reports.lock().unwrap(), vec![(401, 23)]);
    }

    /// A test provider reading `auth.json` from `home`, with `vault_rows`
    /// synthetic codex credentials in its vault snapshot (0 means an empty vault).
    fn provider_for_lane_test(home: &std::path::Path, vault_rows: usize) -> CodexProvider {
        let loader = VaultHandleLoader::default();
        if vault_rows > 0 {
            let ids: Vec<String> = (0..vault_rows)
                .map(|n| {
                    if n == 0 {
                        "chatgpt:openai".to_string()
                    } else {
                        format!("chatgpt:openai:acct{n}")
                    }
                })
                .collect();
            let rows: Vec<(&str, &str)> = ids.iter().map(|id| (id.as_str(), "oauth")).collect();
            loader.install_rows_for_test(&rows);
        }
        let source: Arc<dyn CredentialSource> = Arc::new(ReportingSource {
            reports: Arc::new(Mutex::new(Vec::new())),
        });
        let transport = Arc::new(CountingResetTransport {
            gets: AtomicUsize::new(0),
            posts: AtomicUsize::new(0),
            fail_get: false,
        });
        let coordinator = Arc::new(
            ResetCoordinator::new(RedemptionJournal::new(
                home.join("state").join("redemptions.json"),
            ))
            .unwrap(),
        );
        CodexProvider::new_for_test(
            CodexConfig::default(),
            Some(source),
            transport as Arc<dyn ResetTransport>,
            coordinator,
            loader,
            home.to_path_buf(),
        )
    }

    /// A scratch codex home, unique per test, with `auth.json` when `login`.
    /// Removed when the returned guard drops (kept if the test panicked).
    fn lane_test_home(name: &str, login: bool) -> crate::tests::ResetTempDir {
        let home = crate::tests::ResetTempDir::with_prefix("ck-quota-codex-lane", name);
        if login {
            std::fs::write(
                home.path().join("auth.json"),
                br#"{"tokens":{"access_token":"t","account_id":"acct-a"}}"#,
            )
            .unwrap();
        }
        home
    }

    /// With codex accounts in the vault and no local login at all, the local
    /// lane is left out: its only possible result, an identity-less `NoSession`,
    /// would keep codex out of `completeProviders` for good.
    #[test]
    fn no_local_login_beside_vault_handles_enumerates_no_local_lane() {
        let scratch = lane_test_home("absent-with-vault", false);
        let home = scratch.path();
        let handles = provider_for_lane_test(home, 2).handles().unwrap();
        assert!(
            !handles.contains(&CredentialHandle::implicit()),
            "{handles:?}"
        );
        assert_eq!(handles.len(), 2, "{handles:?}");
    }

    /// A local login that exists is the backup for a vault outage and stays.
    #[test]
    fn a_local_login_beside_vault_handles_keeps_the_local_lane() {
        let scratch = lane_test_home("present-with-vault", true);
        let home = scratch.path();
        let handles = provider_for_lane_test(home, 1).handles().unwrap();
        assert!(
            handles.contains(&CredentialHandle::implicit()),
            "{handles:?}"
        );
    }

    /// A home directory that cannot be listed is "could not look", not "no
    /// login": the lane stays so its own fetch reports what went wrong.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_codex_home_beside_vault_handles_keeps_the_local_lane() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = lane_test_home("unreadable-with-vault", false);
        let home = scratch.path();
        // Built before `home` loses its permissions below, because the
        // provider's redemption journal is created under `home`.
        let provider = provider_for_lane_test(home, 1);
        std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o000)).unwrap();
        let probe = std::fs::symlink_metadata(home.join("auth.json"));
        let handles = provider.handles().unwrap();
        std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Root ignores directory permissions; there the fixture cannot build the
        // case, and the assertion would be about nothing.
        if !matches!(&probe, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied) {
            eprintln!("skipping: permissions not enforced here ({probe:?})");
            return;
        }
        assert!(
            handles.contains(&CredentialHandle::implicit()),
            "{handles:?}"
        );
    }

    /// With no vault handles the local lane is the only lane, so an unconfigured
    /// host still reports `credential_absent` rather than nothing.
    #[test]
    fn no_local_login_and_no_vault_keeps_the_local_lane() {
        let scratch = lane_test_home("absent-no-vault", false);
        let home = scratch.path();
        let handles = provider_for_lane_test(home, 0).handles().unwrap();
        assert_eq!(handles, vec![CredentialHandle::implicit()]);
    }

    #[test]
    fn an_unresolved_codex_home_is_not_a_missing_login() {
        assert_eq!(
            require_codex_home(None).unwrap_err().error_class(),
            "local_source_unavailable"
        );
    }

    fn jwt_with_payload(payload: serde_json::Value) -> String {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).unwrap());
        format!("header.{encoded}.signature")
    }

    #[test]
    fn local_id_token_profile_email_is_trimmed_and_lowercased() {
        let id_token = jwt_with_payload(serde_json::json!({
            "https://api.openai.com/profile": {"email": "  User@Example.COM "}
        }));
        let raw = serde_json::to_vec(&serde_json::json!({
            "tokens": {
                "access_token": "oauth",
                "account_id": "acct",
                "id_token": id_token
            }
        }))
        .unwrap();
        let credentials = parse_credentials(&raw).unwrap();
        assert_eq!(credentials.email.as_deref(), Some("user@example.com"));
        assert_eq!(
            ServedCodexContext::local(credentials)
                .account_info(None)
                .unwrap()
                .email
                .as_deref(),
            Some("user@example.com")
        );
    }

    /// The standard OIDC `email` claim is read when the namespaced one is absent.
    ///
    /// SHAPE FROM A LIVE TOKEN, 2026-08-16: this host's `~/.codex/auth.json`
    /// holds a 16-claim id token with a top-level `email` and NO
    /// `https://api.openai.com/profile`. Before this, that account published
    /// with no email at all while its own credential carried one.
    #[test]
    fn a_standard_oidc_email_claim_is_read_when_the_namespaced_one_is_absent() {
        assert_eq!(
            id_token_email("eyJhbGciOiJub25lIn0.eyJlbWFpbCI6ICJwZXJzb25AZXhhbXBsZS50ZXN0IiwgImVtYWlsX3ZlcmlmaWVkIjogdHJ1ZSwgImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6IHsiY2hhdGdwdF9wbGFuX3R5cGUiOiAicHJvIn19.sig"),
            Some("person@example.test".to_string())
        );
    }

    /// The namespaced claim still wins where both exist.
    ///
    /// Order matters for tokens that carry both: the OpenAI-namespaced value is
    /// the one this provider has always used, and a fallback must not silently
    /// change which address an existing account renders under.
    #[test]
    fn the_namespaced_email_claim_takes_precedence_over_the_standard_one() {
        assert_eq!(
            id_token_email("eyJhbGciOiJub25lIn0.eyJlbWFpbCI6ICJzdGFuZGFyZEBleGFtcGxlLnRlc3QiLCAiaHR0cHM6Ly9hcGkub3BlbmFpLmNvbS9wcm9maWxlIjogeyJlbWFpbCI6ICJOYW1lc3BhY2VkQEV4YW1wbGUuVEVTVCJ9fQ.sig"),
            Some("namespaced@example.test".to_string()),
            "an existing account must not change the address it renders under"
        );
    }

    #[test]
    fn malformed_or_missing_id_token_email_is_not_a_credential_error() {
        for id_token in [None, Some("not-a-jwt")] {
            let mut tokens = serde_json::json!({"access_token": "oauth"});
            if let Some(id_token) = id_token {
                tokens["id_token"] = serde_json::Value::String(id_token.to_string());
            }
            let raw = serde_json::to_vec(&serde_json::json!({"tokens": tokens})).unwrap();
            let credentials = parse_credentials(&raw).unwrap();
            assert_eq!(credentials.email, None);
        }
    }

    #[test]
    fn prefers_oauth_token_over_api_key() {
        let raw = br#"{
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": "sk-should-not-win",
            "tokens": { "access_token": "oauth-wins", "account_id": "acct-1" }
        }"#;
        let creds = parse_credentials(raw).unwrap();
        assert_eq!(creds.bearer, "oauth-wins");
        assert_eq!(creds.account_id.as_deref(), Some("acct-1"));
        assert!(creds.is_oauth);
    }

    #[test]
    fn local_account_id_falls_back_to_the_access_token_claim() {
        // auth.json's account_id duplicates a claim the access token already
        // carries, and it is not guaranteed to be written. Losing the identity
        // disarms account-scoped banked resets, and because the read path emits a
        // single unlabeled entry unless EVERY handle resolves an account, one
        // identity-less lane collapses all Codex accounts into one row.
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"https://api.openai.com/auth":{"chatgpt_account_id":"acct-from-jwt"}}"#);
        let raw = format!(r#"{{ "tokens": {{ "access_token": "hdr.{claims}.sig" }} }}"#);

        let creds = parse_credentials(raw.as_bytes()).unwrap();
        assert_eq!(creds.account_id.as_deref(), Some("acct-from-jwt"));
        assert!(creds.is_oauth);
    }

    #[test]
    fn an_explicit_local_account_id_wins_over_the_token_claim() {
        // The fallback must not override an explicit value: the file is the
        // authority when it states one, and a token can outlive a re-login.
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"https://api.openai.com/auth":{"chatgpt_account_id":"acct-from-jwt"}}"#);
        let raw = format!(
            r#"{{ "tokens": {{ "access_token": "hdr.{claims}.sig", "account_id": "acct-explicit" }} }}"#
        );

        let creds = parse_credentials(raw.as_bytes()).unwrap();
        assert_eq!(creds.account_id.as_deref(), Some("acct-explicit"));
    }

    #[test]
    fn an_opaque_local_token_still_resolves_no_account() {
        // A token carrying no claim must stay None rather than acquiring a
        // fabricated identity — the fallback recovers identity, never invents it.
        let raw = br#"{ "tokens": { "access_token": "opaque-not-a-jwt" } }"#;
        let creds = parse_credentials(raw).unwrap();
        assert_eq!(creds.account_id, None);
        assert!(creds.is_oauth);
    }

    #[test]
    fn a_local_account_id_containing_the_seat_separator_has_no_identity() {
        let raw = br#"{"tokens":{"access_token":"synthetic-token","account_id":"acct person=x"}}"#;
        let context = ServedCodexContext::local(parse_credentials(raw).unwrap());
        assert_eq!(context.observation().account_id, None);
    }

    #[test]
    fn falls_back_to_api_key_when_no_oauth_token() {
        let raw = br#"{ "OPENAI_API_KEY": "sk-fallback" }"#;
        let creds = parse_credentials(raw).unwrap();
        assert_eq!(creds.bearer, "sk-fallback");
        assert_eq!(creds.account_id, None);
        assert!(!creds.is_oauth);
    }

    #[test]
    fn banked_resets_require_enabled_oauth_with_account_id() {
        let enabled = CodexConfig {
            auto_use_resets: 60,
            ..CodexConfig::default()
        };
        let oauth = CodexCredentials {
            bearer: "oauth".to_string(),
            account_id: Some("acct".to_string()),
            email: None,
            is_oauth: true,
        };
        assert!(reset_credentials_eligible(&enabled, &oauth));

        let mut api_key = oauth.clone();
        api_key.is_oauth = false;
        assert!(!reset_credentials_eligible(&enabled, &api_key));

        let mut no_account = oauth.clone();
        no_account.account_id = None;
        assert!(!reset_credentials_eligible(&enabled, &no_account));
        assert!(!reset_credentials_eligible(&CodexConfig::default(), &oauth));
    }

    #[test]
    fn f7_legacy_whitespace_account_id_is_preserved_but_cannot_arm_resets() {
        let raw = br#"{
            "auth_mode": "chatgpt",
            "tokens": { "access_token": "oauth", "account_id": "   " }
        }"#;
        let credentials = parse_credentials(raw).unwrap();
        assert_eq!(credentials.account_id.as_deref(), Some("   "));
        assert!(!reset_credentials_eligible(
            &CodexConfig {
                auto_use_resets: 60,
                ..CodexConfig::default()
            },
            &credentials
        ));
    }

    /// An auth.json that exists and parses but carries no token is a credential
    /// that was found and cannot be used -- not an absent one. The distinction
    /// is published, and reporting this as absent would file a broken login
    /// under "never configured", where nobody looks.
    #[test]
    fn an_auth_file_with_no_token_is_unusable_not_absent() {
        let raw = br#"{ "auth_mode": "chatgpt", "tokens": {} }"#;
        let error = parse_credentials(raw).expect_err("an empty token set cannot authenticate");
        assert!(
            error.is_legacy(crate::causes::Legacy::Unusable),
            "{error:?}"
        );
        assert_eq!(error.error_class(), "credential_unusable");
    }

    #[test]
    fn duration_only_windows_stay_unnamed() {
        // Shaped exactly like the live HTTP 200 we captured.
        let body = br#"{
            "plan_type": "pro",
            "rate_limit": {
                "primary_window": { "used_percent": 41, "limit_window_seconds": 18000, "reset_at": 1782135879 },
                "secondary_window": { "used_percent": 28, "limit_window_seconds": 604800, "reset_at": 1782667719 }
            }
        }"#;
        let snapshot = normalize_usage_snapshot(body).unwrap();
        assert_eq!(snapshot.plan_type.as_deref(), Some("pro"));
        let usage = snapshot.usage;
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 41.0);
        assert_eq!(primary.window_kind, None);
        assert_eq!(primary.window_minutes, Some(300)); // 18000s / 60 = 300m (5h)
        assert_eq!(primary.resets_at.as_deref(), Some("2026-06-22T13:44:39Z"));
        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.window_kind, None);
        assert_eq!(secondary.window_minutes, Some(10080)); // weekly
        assert_eq!(
            [
                primary.model_scope.as_deref(),
                secondary.model_scope.as_deref()
            ],
            [Some("all"), Some("all")],
        );
        assert!(usage.tertiary.is_none());
    }

    #[test]
    fn usage_snapshot_preserves_explicit_limit_reached() {
        let snapshot = normalize_usage_snapshot(
            br#"{
                "rate_limit": {
                    "limit_reached": true,
                    "primary_window": { "used_percent": 12 }
                }
            }"#,
        )
        .unwrap();
        assert_eq!(snapshot.limit_reached, Some(true));
        assert_eq!(snapshot.usage.primary.unwrap().used_percent, 12.0);
    }

    #[test]
    fn window_with_percent_but_no_reset_is_kept_resetless() {
        // CodexBar-faithful: a window reporting a percent with no reset (e.g. an
        // idle window) is emitted with resetsAt omitted, not dropped. The reset is
        // never fabricated.
        let body = br#"{ "rate_limit": { "primary_window": { "used_percent": 50 } } }"#;
        let usage = normalize_usage_snapshot(body).unwrap().usage;
        let primary = usage.primary.expect("window kept with percent, reset-less");
        assert_eq!(primary.used_percent, 50.0);
        assert_eq!(primary.resets_at, None);
    }

    #[test]
    fn a_window_reset_at_or_below_zero_is_no_reset() {
        for reset in [0, -1] {
            let body = format!(
                r#"{{"rate_limit":{{"primary_window":{{"used_percent":50,"reset_at":{reset}}}}}}}"#
            );
            let usage = normalize_usage_snapshot(body.as_bytes()).unwrap().usage;
            let primary = usage.primary.expect("the percent keeps the window");
            assert_eq!(primary.used_percent, 50.0, "{reset}");
            assert_eq!(primary.resets_at, None, "{reset}");
        }
    }

    #[test]
    fn window_without_used_percent_is_dropped() {
        // The percent is the load-bearing field; without it there is no window.
        let body = br#"{ "rate_limit": { "primary_window": { "reset_at": 1782135879 } } }"#;
        let usage = normalize_usage_snapshot(body).unwrap().usage;
        assert!(usage.primary.is_none());
    }

    #[test]
    fn resolve_local_base_default_and_override() {
        assert_eq!(resolve_base_url(None), "https://chatgpt.com/backend-api");
        assert_eq!(
            resolve_base_url(Some(
                "chatgpt_base_url = \"https://proxy.local/backend-api\"\n"
            )),
            "https://proxy.local/backend-api"
        );
    }
}

#[cfg(test)]
mod credit_pool_tests {
    use super::*;

    /// Live-captured from this host's `/wham/usage`, an individual Pro account
    /// with no credit product. The `balance: "0"` beside `has_credits: false`
    /// is the shape the emission rule turns on.
    const NO_CREDIT_PRODUCT: &[u8] = br#"{
        "plan_type": "pro",
        "rate_limit": { "primary_window": { "used_percent": 0, "limit_window_seconds": 604800 } },
        "credits": { "has_credits": false, "unlimited": false,
                     "overage_limit_reached": false, "balance": "0" }
    }"#;

    /// Same shape with credit present. Synthetic: no account on this host holds
    /// codex credit, so the populated branch cannot be captured here.
    const WITH_CREDIT: &[u8] = br#"{
        "plan_type": "pro",
        "rate_limit": { "primary_window": { "used_percent": 12.5, "limit_window_seconds": 604800 } },
        "credits": { "has_credits": true, "unlimited": false,
                     "overage_limit_reached": false, "balance": "24.02" }
    }"#;

    /// The credits pool carries wham's `unlimited` exactly as stated: `true` and
    /// `false` pass through, and an absent key stays absent rather than being
    /// read as "finite".
    #[test]
    fn the_credits_pool_carries_unlimited_as_wham_states_it() {
        let pool_for = |body: &str| {
            let response: UsageResponse = serde_json::from_str(body).unwrap();
            credit_pools(response.credits.as_ref())
                .into_iter()
                .find(|pool| pool.id == "credits")
                .expect("has_credits is true, so a credits pool is published")
        };
        let base = std::str::from_utf8(WITH_CREDIT).unwrap();
        assert_eq!(pool_for(base).unlimited, Some(false));
        let unlimited = base.replacen(r#""unlimited": false"#, r#""unlimited": true"#, 1);
        assert_ne!(base, unlimited);
        assert_eq!(pool_for(&unlimited).unlimited, Some(true));
        let unstated = base.replacen(r#""unlimited": false,"#, "", 1);
        assert_ne!(base, unstated);
        assert_eq!(pool_for(&unstated).unlimited, None);
    }

    /// A key added to the live usage body is reported by name, and it is the
    /// only name the addition contributes. The key is unique to this test, so
    /// no other test decoding codex bodies in parallel can report it first.
    #[test]
    fn an_extra_key_in_the_live_usage_body_is_reported_by_name() {
        const EXTRA: &str = "insula_probe_unread_key";
        let base = std::str::from_utf8(NO_CREDIT_PRODUCT).unwrap();
        let extended = base.replacen(
            r#""plan_type": "pro","#,
            &format!(r#""plan_type": "pro", "{EXTRA}": {{ "limit": 5 }},"#),
            1,
        );
        assert_ne!(base, extended, "the fixture must gain the key");

        let (_, before) =
            crate::unread_keys::decode_collecting_unread::<UsageResponse>(base.as_bytes());
        let (_, after) =
            crate::unread_keys::decode_collecting_unread::<UsageResponse>(extended.as_bytes());
        let added: Vec<&String> = after.iter().filter(|name| !before.contains(name)).collect();
        assert_eq!(added, [EXTRA]);

        normalize_usage_snapshot(extended.as_bytes()).expect("live shape must parse");
        assert!(
            crate::unread_keys::was_reported(PROVIDER_NAME, EXTRA),
            "the codex usage decode must report the unread key"
        );
    }

    /// An account with no credit product publishes NO pool, not a zero one.
    ///
    /// Both cases report `balance: "0"`, so the balance alone cannot separate
    /// "spent it all" from "never had one". A zero-balance pool would state an
    /// exhausted pool that does not exist -- and an exhausted pool implies a
    /// refill that will never come.
    #[test]
    fn an_account_without_a_credit_product_publishes_no_pool() {
        let snapshot = normalize_usage_snapshot(NO_CREDIT_PRODUCT).expect("live shape must parse");
        assert!(
            snapshot.pools.is_empty(),
            "has_credits false must publish no pool: {:?}",
            snapshot.pools
        );
        // The windows must be unaffected -- this is the same payload.
        assert!(snapshot.usage.primary.is_some(), "windows must still parse");
    }

    /// A funded account publishes its balance in minor units.
    #[test]
    fn a_funded_account_publishes_its_balance() {
        let snapshot = normalize_usage_snapshot(WITH_CREDIT).expect("parses");
        assert_eq!(snapshot.pools.len(), 1, "{:?}", snapshot.pools);
        let pool = &snapshot.pools[0];
        assert_eq!(pool.id, "credits");
        assert_eq!(
            pool.remaining,
            Some(Amount {
                minor: 2402,
                exponent: 2,
                unit: "credit".to_string()
            })
        );
        assert_eq!(pool.basis, PoolBasis::Reported);
        // Upstream states a balance without saying how it was funded.
        assert_eq!(pool.funding, PoolFunding::Unknown);
    }

    /// `has_credits: true` beside `balance: null` publishes the pool with no
    /// amount and an unstated basis: the account has credits, and the provider
    /// did not say how many.
    ///
    /// The `credits` object is verbatim from a team account's `wham/usage`
    /// (insula#28, 2026-09-25); the reporter saw `balance: null` on every sample.
    #[test]
    fn a_null_balance_publishes_a_pool_with_no_amount_and_no_basis() {
        let body = br#"{ "rate_limit": { "primary_window": { "used_percent": 1 } },
                         "credits": {"has_credits":true,"unlimited":false,"overage_limit_reached":false,"balance":null,"approx_local_messages":null,"approx_cloud_messages":null} }"#;
        let snapshot = normalize_usage_snapshot(body).expect("parses");
        assert_eq!(snapshot.pools.len(), 1, "{:?}", snapshot.pools);
        let pool = &snapshot.pools[0];
        assert_eq!(pool.remaining, None);
        assert_eq!(pool.basis, PoolBasis::Unstated);
        assert_eq!(pool.spendable, None);
    }

    /// Absent `has_credits` is not treated as true.
    ///
    /// Inventing a pool is the direction that puts a figure in front of a
    /// router that might spend against it, so silence must not create one.
    #[test]
    fn an_absent_has_credits_publishes_no_pool() {
        let body = br#"{ "rate_limit": { "primary_window": { "used_percent": 1 } },
                         "credits": { "balance": "50.00" } }"#;
        let snapshot = normalize_usage_snapshot(body).expect("parses");
        assert!(
            snapshot.pools.is_empty(),
            "an unstated has_credits must not publish a pool: {:?}",
            snapshot.pools
        );
    }

    /// Only the blocking direction of the overage flag reaches the pool.
    ///
    /// `overage_limit_reached: true` means no further spend is accepted, which
    /// is true of the pool. False says the overage allowance is intact and is
    /// not a claim that this pool may be drawn on, so it states nothing.
    #[test]
    fn only_a_reached_overage_limit_marks_the_pool_unspendable() {
        let blocked = br#"{ "rate_limit": { "primary_window": { "used_percent": 1 } },
            "credits": { "has_credits": true, "balance": "5.00",
                         "overage_limit_reached": true } }"#;
        let snapshot = normalize_usage_snapshot(blocked).expect("parses");
        assert_eq!(snapshot.pools[0].spendable, Some(false));

        let open = normalize_usage_snapshot(WITH_CREDIT).expect("parses");
        assert_eq!(
            open.pools[0].spendable, None,
            "an intact overage allowance is not a per-pool spendability claim"
        );
    }

    /// A balance sent as a JSON number is read without going through a float.
    ///
    /// The reference implementation accepts both shapes. Scaling a float by a
    /// power of ten is what introduces the representation error that minor
    /// units exist to avoid, so the number is rendered and parsed as text.
    #[test]
    fn a_numeric_balance_is_read_without_scaling_a_float() {
        let body = br#"{ "rate_limit": { "primary_window": { "used_percent": 1 } },
            "credits": { "has_credits": true, "balance": 24.02 } }"#;
        let snapshot = normalize_usage_snapshot(body).expect("parses");
        assert_eq!(
            snapshot.pools[0].remaining,
            Some(Amount {
                minor: 2402,
                exponent: 2,
                unit: "credit".to_string()
            })
        );
    }

    /// An unreadable balance leaves the pool published with no remaining rather
    /// than dropping it: the account HAS credit, and saying so with an unknown
    /// amount is more honest than reporting no credit product at all.
    #[test]
    fn an_unreadable_balance_keeps_the_pool_without_an_amount() {
        let body = br#"{ "rate_limit": { "primary_window": { "used_percent": 1 } },
            "credits": { "has_credits": true, "balance": "1,024.00" } }"#;
        let snapshot = normalize_usage_snapshot(body).expect("parses");
        assert_eq!(snapshot.pools.len(), 1);
        assert_eq!(snapshot.pools[0].remaining, None);
    }
}

#[cfg(test)]
mod individual_limit_tests {
    use super::*;

    /// A `/wham/usage` body carrying the given `spend_control` value (raw JSON)
    /// beside one ordinary window and no credit product.
    fn body_with_spend_control(spend_control: &str) -> Vec<u8> {
        format!(
            r#"{{ "plan_type": "team",
                 "rate_limit": {{ "primary_window": {{ "used_percent": 12.5, "limit_window_seconds": 18000 }} }},
                 "credits": {{ "has_credits": false, "balance": "0" }},
                 "spend_control": {spend_control} }}"#
        )
        .into_bytes()
    }

    /// SYNTHETIC-FROM-TYPED-DESCRIPTION (insula#28): no live instance exists
    /// anywhere now. Built from the reporter's typed record of a team account on
    /// 2026-09-18: decimal-string amounts, integer percents, epoch-second
    /// `reset_at` (this one is 2026-10-01T00:00:00Z, the value recorded).
    const POPULATED_LIMIT: &str = r#"{ "reached": false, "individual_limit": {
        "source": "workspace_spend_controls", "unit": "credit",
        "limit": "1000", "used": "250.5", "remaining": "749.5",
        "used_percent": 25, "remaining_percent": 75, "reset_at": 1790812800 } }"#;

    fn limit_pool(snapshot: &CodexUsageSnapshot) -> Option<&Pool> {
        snapshot
            .pools
            .iter()
            .find(|pool| pool.id == "individual_limit")
    }

    fn credit(minor: i64, exponent: u8) -> Amount {
        Amount {
            minor,
            exponent,
            unit: "credit".to_string(),
        }
    }

    /// A populated limit publishes a reported pool with its amounts, its own
    /// unit, and the provider's stated period end on the wire as `resetsAt`.
    #[test]
    fn a_populated_individual_limit_publishes_a_pool_with_its_reset() {
        let snapshot =
            normalize_usage_snapshot(&body_with_spend_control(POPULATED_LIMIT)).expect("parses");
        let pool = limit_pool(&snapshot).expect("the limit is published");
        assert_eq!(pool.label, "Workspace credit limit");
        // 1000 and 749.5, restated at the finer of the two precisions so the
        // remainder and the limit can be compared.
        assert_eq!(pool.total, Some(credit(10000, 1)));
        assert_eq!(pool.remaining, Some(credit(7495, 1)));
        assert_eq!(pool.basis, PoolBasis::Reported);
        assert_eq!(pool.funding, PoolFunding::Unknown);
        assert_eq!(pool.spendable, None, "reached: false states nothing");
        assert_eq!(pool.resets_at.as_deref(), Some("2026-10-01T00:00:00Z"));

        let wire = serde_json::to_string(pool).unwrap();
        assert!(
            wire.contains(r#""resetsAt":"2026-10-01T00:00:00Z""#),
            "{wire}"
        );
    }

    /// `reached: true` is the workspace refusing further spend, so the pool is
    /// marked unspendable, also when its amounts can't be read.
    #[test]
    fn a_reached_limit_marks_the_pool_unspendable() {
        let reached = POPULATED_LIMIT.replace(r#""reached": false"#, r#""reached": true"#);
        let unreadable = reached.replace(r#", "remaining": "749.5""#, "");
        for (spend_control, left) in [(reached, Some(credit(7495, 1))), (unreadable, None)] {
            let snapshot = settle(&budget_provider(), "acct-a", &spend_control);
            let attempt = usage_attempt(None, "vault", snapshot, Utc::now());
            let pools = attempt.pools.unwrap();
            let pool = pools.iter().find(|pool| pool.id == "individual_limit");
            let pool = pool.expect("the limit is published");
            assert_eq!(pool.spendable, Some(false), "{spend_control}");
            assert_eq!(pool.remaining, left);
        }
    }

    /// The live sample from the reporter's account after it left the team plan
    /// (insula#28, 2026-09-25), verbatim: no pool, and the windows still parse.
    #[test]
    fn a_null_individual_limit_publishes_no_pool_and_keeps_the_windows() {
        let snapshot = normalize_usage_snapshot(&body_with_spend_control(
            r#"{"reached":false,"individual_limit":null}"#,
        ))
        .expect("a null limit must not fail the fetch");
        assert!(limit_pool(&snapshot).is_none(), "{:?}", snapshot.pools);
        assert_eq!(snapshot.usage.primary.as_ref().unwrap().used_percent, 12.5);
    }

    /// Shapes this cannot read publish no pool and never fail the fetch.
    ///
    /// SYNTHETIC-FROM-TYPED-DESCRIPTION (insula#28): each is the populated
    /// record with one field broken or removed.
    #[test]
    fn an_unreadable_individual_limit_publishes_no_pool_and_keeps_the_windows() {
        let cases = [
            (
                "unreadable limit",
                POPULATED_LIMIT.replace(r#""limit": "1000""#, r#""limit": "1,000""#),
            ),
            (
                "missing remaining",
                POPULATED_LIMIT.replace(r#", "remaining": "749.5""#, ""),
            ),
            (
                "missing unit",
                POPULATED_LIMIT.replace(r#""unit": "credit","#, ""),
            ),
            (
                "limit not an object",
                r#"{"reached":false,"individual_limit":"1000"}"#.to_string(),
            ),
            ("spend_control not an object", r#"[1, 2]"#.to_string()),
        ];
        for (case, spend_control) in cases {
            assert_ne!(
                spend_control, POPULATED_LIMIT,
                "{case}: the fixture edit must apply"
            );
            let snapshot = normalize_usage_snapshot(&body_with_spend_control(&spend_control))
                .unwrap_or_else(|error| panic!("{case}: must not fail the fetch: {error:?}"));
            assert!(
                limit_pool(&snapshot).is_none(),
                "{case}: {:?}",
                snapshot.pools
            );
            assert_eq!(
                snapshot.usage.primary.as_ref().unwrap().used_percent,
                12.5,
                "{case}: windows intact"
            );
            assert!(
                snapshot.spend_control_unreadable,
                "{case}: a stated but unreadable budget must be marked, or it reads as none"
            );
        }
    }

    /// A null limit and a missing `spend_control` both mean "no budget", and are
    /// not marked unreadable: wham sends null for an account without one.
    #[test]
    fn no_budget_is_not_marked_unreadable() {
        for spend_control in [r#"{"reached":false,"individual_limit":null}"#, "null"] {
            let snapshot =
                normalize_usage_snapshot(&body_with_spend_control(spend_control)).expect("parses");
            assert!(!snapshot.spend_control_unreadable, "{spend_control}");
        }
    }

    fn budget_provider() -> CodexProvider {
        CodexProvider::new_with_handle_loader(
            CodexConfig::default(),
            None,
            Arc::new(VaultHandleLoader::default()),
        )
    }

    fn settle(provider: &CodexProvider, account: &str, spend_control: &str) -> CodexUsageSnapshot {
        let snapshot =
            normalize_usage_snapshot(&body_with_spend_control(spend_control)).expect("parses");
        let person = monthly_limit::SeatPerson::new(account, Some("person-a"), "");
        provider.settle_budget(&person, snapshot)
    }

    /// An unreadable budget keeps the account's last readable pool, so a
    /// consumer that clears its budget on an absent pool doesn't clear a real
    /// one. A later null (no budget) does clear it.
    #[test]
    fn an_unreadable_budget_keeps_the_last_pool_until_wham_says_none() {
        let provider = budget_provider();
        let unreadable = POPULATED_LIMIT.replace(r#""limit": "1000""#, r#""limit": "1,000""#);

        assert!(limit_pool(&settle(&provider, "acct-a", POPULATED_LIMIT)).is_some());
        let kept = settle(&provider, "acct-a", &unreadable);
        assert_eq!(
            limit_pool(&kept).map(|pool| pool.total.clone()),
            Some(Some(credit(10000, 1))),
            "{:?}",
            kept.pools
        );

        let none = settle(
            &provider,
            "acct-a",
            r#"{"reached":false,"individual_limit":null}"#,
        );
        assert!(limit_pool(&none).is_none());
        let after_none = settle(&provider, "acct-a", &unreadable);
        assert_eq!(
            limit_pool(&after_none),
            Some(&unstated_individual_limit_pool()),
            "after an explicit none there's no amount to keep, but the budget still exists"
        );
    }

    /// A stated budget that can't be read, with nothing remembered (a first
    /// reading, or after a restart), publishes the pool with its amount unstated
    /// rather than no pool, which a consumer would read as "no budget" (insula#35).
    #[test]
    fn an_unreadable_first_budget_publishes_an_unstated_pool() {
        let provider = budget_provider();
        let unreadable = POPULATED_LIMIT.replace(r#""limit": "1000""#, r#""limit": "1,000""#);
        let settled = settle(&provider, "acct-a", &unreadable);
        let pool = limit_pool(&settled).expect("a stated budget is never dropped");
        assert_eq!(pool.basis, PoolBasis::Unstated);
        assert_eq!((pool.remaining.clone(), pool.total.clone()), (None, None));
    }

    /// wham renders credit amounts from floats, with 12 to 14 fractional digits.
    /// The live shape from insula#35 (2026-10-21): an integer `limit` and a
    /// `remaining` with 12 fractional digits. It publishes, floored to nine places,
    /// so the remainder is never overstated.
    #[test]
    fn an_over_long_wham_fraction_publishes_the_limit_floored() {
        let live = POPULATED_LIMIT
            .replace(r#""used": "250.5""#, r#""used": "250.50000000000003""#)
            .replace(
                r#""remaining": "749.5""#,
                r#""remaining": "749.499999999999""#,
            );
        let snapshot = normalize_usage_snapshot(&body_with_spend_control(&live)).expect("parses");
        let pool = limit_pool(&snapshot).expect("a readable limit with a long fraction publishes");
        assert_eq!(pool.total, Some(credit(1_000_000_000_000, 9)));
        assert_eq!(pool.remaining, Some(credit(749_499_999_999, 9)));
        assert!(!snapshot.spend_control_unreadable);
    }

    /// The cut is a floor in both signs: a negative (overspent) remainder moves
    /// away from zero, never toward it.
    #[test]
    fn the_fraction_cut_never_raises_a_figure() {
        assert_eq!(
            amount_from_json(&serde_json::json!("1.0000000009999")),
            Some((1_000_000_000, 9))
        );
        assert_eq!(
            amount_from_json(&serde_json::json!("-1.0000000001")),
            Some((-1_000_000_001, 9))
        );
        assert_eq!(
            amount_from_json(&serde_json::json!("-1.0000000000")),
            Some((-1_000_000_000, 9)),
            "dropped zeros are exact, so nothing moves"
        );
        assert_eq!(
            amount_from_json(&serde_json::json!("1,000.0000000001")),
            None,
            "the strict parser still refuses what isn't a plain decimal"
        );
    }

    #[test]
    fn external_audit_finding_18_tiny_negative_balance_stays_negative() {
        assert_eq!(
            amount_from_json(&serde_json::json!("-0.0000000001")),
            Some((-1, 9)),
            "an inexact negative balance must floor below zero even when truncation yields zero"
        );
    }

    /// One account's budget is never lent to another.
    #[test]
    fn a_remembered_budget_belongs_to_its_own_account() {
        let provider = budget_provider();
        let unreadable = POPULATED_LIMIT.replace(r#""limit": "1000""#, r#""limit": "1,000""#);
        settle(&provider, "acct-a", POPULATED_LIMIT);
        let other = settle(&provider, "acct-b", &unreadable);
        assert_eq!(
            limit_pool(&other),
            Some(&unstated_individual_limit_pool()),
            "acct-b gets no amount from acct-a, only an unstated pool"
        );
    }

    /// An absent or unreadable `reset_at` leaves the reset unstated and still
    /// publishes the pool.
    #[test]
    fn an_unreadable_reset_publishes_the_pool_without_one() {
        for (case, spend_control) in [
            (
                "absent",
                POPULATED_LIMIT.replace(r#", "reset_at": 1790812800"#, ""),
            ),
            ("string", POPULATED_LIMIT.replace("1790812800", r#""soon""#)),
            ("zero", POPULATED_LIMIT.replace("1790812800", "0")),
            ("negative", POPULATED_LIMIT.replace("1790812800", "-1")),
        ] {
            assert_ne!(
                spend_control, POPULATED_LIMIT,
                "{case}: the fixture edit must apply"
            );
            let snapshot =
                normalize_usage_snapshot(&body_with_spend_control(&spend_control)).expect("parses");
            let pool = limit_pool(&snapshot).expect("the pool is still published");
            assert_eq!(pool.resets_at, None, "{case}");
            assert!(
                !serde_json::to_string(pool).unwrap().contains("resetsAt"),
                "{case}"
            );
        }
    }

    /// The limit sits beside the prepaid `credits` pool rather than replacing it.
    #[test]
    fn the_limit_is_published_beside_the_credits_pool() {
        let body = String::from_utf8(body_with_spend_control(POPULATED_LIMIT))
            .unwrap()
            .replace(
                r#""has_credits": false, "balance": "0""#,
                r#""has_credits": true, "balance": "24.02""#,
            );
        let snapshot = normalize_usage_snapshot(body.as_bytes()).expect("parses");
        let ids: Vec<&str> = snapshot.pools.iter().map(|pool| pool.id.as_str()).collect();
        assert_eq!(ids, ["credits", "individual_limit"]);
        assert_eq!(snapshot.pools[0].remaining, Some(credit(2402, 2)));
        assert_eq!(snapshot.pools[0].resets_at, None, "credits state no period");
    }
}
