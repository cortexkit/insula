//! Claude saved resets: what each one restores, and the pieces of spending one.
//!
//! Anthropic documents none of this. The shapes and rules below were read from
//! Claude Code 2.1.318's bundled client, which reads the same `cedar_ember`
//! block from `/api/oauth/usage` and redeems through
//! `POST /api/organizations/{organization}/reset_rate_limits`.
//!
//! A grant's `id` is a redemption handle: whoever holds it can spend the
//! reset. The journal keeps it while its request has no final answer, so that a
//! repeat names the same reset, and drops it with the answer. It never reaches a
//! log line or insula's own replies. `label` (the account's own text) and the
//! block's `next_grant_id` stay in memory only.

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::codex_resets::{
    ConsumeOutcome, SavedResetError, CREDIT_SAFETY_MARGIN_SECS, USED_FLOOR_PERCENT,
};
use crate::model::{saved_reset_kind, RateWindow, Usage};
use crate::provider::FetchError;

/// The window keys Claude Code keeps from a grant's `clears` and `blocking`
/// lists. Anything else in those lists is dropped before a kind is chosen.
const WINDOW_KEYS: [&str; 8] = [
    "five_hour",
    "seven_day",
    "seven_day_overage_included",
    "seven_day_opus",
    "seven_day_sonnet",
    "seven_day_cowork",
    "seven_day_omelette",
    "seven_day_oauth_apps",
];

/// The kinds a caller may ask to spend, in the order they are published.
pub const KINDS: [&str; 4] = [
    saved_reset_kind::SESSION,
    saved_reset_kind::WEEKLY,
    saved_reset_kind::FULL,
    saved_reset_kind::MODEL_WEEKLY,
];

/// The published kind named `kind`, or `None` for a word this module does not
/// spend.
pub fn known_kind(kind: &str) -> Option<&'static str> {
    KINDS.iter().copied().find(|known| *known == kind)
}

/// What one grant restores, by Claude Code's own rule.
///
/// A grant that gives back the weekly model limit is Claude Code's "fable"
/// kind, published as `model_weekly`. Otherwise a stated `type` decides.
/// Without one, the windows it clears do: only the five-hour window is a
/// session reset, weekly windows without the five-hour one are a weekly reset,
/// and anything else (both, or nothing recognisable) is a full reset. A `type`
/// this module does not know falls through to the `clears` rule rather than
/// becoming a kind nobody can spend.
pub(crate) fn grant_kind(grant: &Value) -> &'static str {
    if grant.get("gives_back_weekly").and_then(Value::as_bool) == Some(true) {
        return saved_reset_kind::MODEL_WEEKLY;
    }
    match grant.get("type").and_then(Value::as_str) {
        Some("session") => return saved_reset_kind::SESSION,
        Some("weekly") => return saved_reset_kind::WEEKLY,
        Some("full") => return saved_reset_kind::FULL,
        _ => {}
    }
    let clears: Vec<&str> = grant
        .get("clears")
        .and_then(Value::as_array)
        .map(|keys| {
            keys.iter()
                .filter_map(Value::as_str)
                .filter(|key| WINDOW_KEYS.contains(key))
                .collect()
        })
        .unwrap_or_default();
    let has_five_hour = clears.contains(&"five_hour");
    if !clears.is_empty() && clears.iter().all(|key| *key == "five_hour") {
        saved_reset_kind::SESSION
    } else if !clears.is_empty() && !has_five_hour {
        saved_reset_kind::WEEKLY
    } else {
        saved_reset_kind::FULL
    }
}

/// Claude's grant and next-grant ids: `^[a-z0-9_-]{1,40}$`.
fn valid_grant_id(id: &str) -> bool {
    (1..=40).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Claude's redemption request ids: `^[A-Za-z0-9_-]{1,64}$`.
pub fn valid_request_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// One grant as held for redemption. Its `Debug` leaves the id out.
#[derive(Clone)]
pub(crate) struct HeldGrant {
    pub(crate) id: String,
    pub(crate) kind: &'static str,
    pub(crate) resets_left: i64,
    pub(crate) starts_at: Option<DateTime<Utc>>,
    pub(crate) ends_at: Option<DateTime<Utc>>,
    pub(crate) paused: bool,
    pub(crate) usable_now: bool,
    pub(crate) use_requires_limit: bool,
    pub(crate) unavailable_reason: Option<String>,
}

impl std::fmt::Debug for HeldGrant {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HeldGrant")
            .field("id", &"<redacted>")
            .field("kind", &self.kind)
            .field("resets_left", &self.resets_left)
            .field("starts_at", &self.starts_at)
            .field("ends_at", &self.ends_at)
            .field("paused", &self.paused)
            .field("usable_now", &self.usable_now)
            .field("use_requires_limit", &self.use_requires_limit)
            .field("unavailable_reason", &self.unavailable_reason)
            .finish()
    }
}

impl HeldGrant {
    /// Whether Claude said, at the last poll, that this grant can be spent now.
    fn available(&self, now: DateTime<Utc>) -> bool {
        !self.paused
            && self.resets_left > 0
            && self.usable_now
            && self.unavailable_reason.is_none()
            && self.starts_at.is_none_or(|start| start <= now)
            && self.ends_at.is_none_or(|end| end > now)
    }
}

/// One account's grants as its latest poll stated them.
#[derive(Clone, Debug, Default)]
pub(crate) struct HeldResets {
    pub(crate) grants: Vec<HeldGrant>,
    /// Claude refuses any grant but this one with `not_next_grant` when set.
    pub(crate) next_grant_id: Option<String>,
    unread: UnreadGrants,
}

impl HeldResets {
    pub(crate) fn proves_no_reset_left(&self, now: DateTime<Utc>) -> bool {
        !self.unread.unnamed
            && self.unread.ids.is_empty()
            && self.grants.iter().all(|grant| !grant.available(now))
    }

    /// These grants of `account_id` for the shared rule. `count` is how many
    /// resets the account has, as published.
    pub(crate) fn inventory(
        &self,
        account_id: &str,
        count: Option<u32>,
        now: DateTime<Utc>,
    ) -> crate::saved_resets::reading::Inventory {
        crate::saved_resets::reading::Inventory {
            resets: self
                .grants
                .iter()
                .map(|grant| {
                    let request_id = auto_request_id(account_id, grant, grant.ends_at);
                    crate::saved_resets::HeldReset {
                        id: grant.id.clone(),
                        kind: Some(grant.kind),
                        ends_at: grant.ends_at,
                        // Claude refuses any grant but the one it names next,
                        // and an id that's too long.
                        usable: grant.available(now)
                            && !refused_as_not_next(self, grant)
                            && valid_request_id(&request_id),
                        left: grant.resets_left,
                        first_request_id: Some(request_id),
                    }
                })
                .collect(),
            unread_ids: self.unread.ids.clone(),
            unnamed: self.unread.unnamed,
            count,
        }
    }
}

/// Grants that Claude listed and this module could not read. They are never
/// chosen, but they are not gone either.
#[derive(Clone, Default)]
struct UnreadGrants {
    ids: Vec<String>,
    /// A row without a readable id, or rows past the limit: any grant that is
    /// not in the list may be one of them.
    unnamed: bool,
}

impl std::fmt::Debug for UnreadGrants {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} by id, unnamed: {}",
            self.ids.len(),
            self.unnamed
        )
    }
}

/// The most grants read from one answer.
const MAX_GRANTS: usize = 200;

/// The grants of a readable, eligible `cedar_ember` block. A grant whose id or
/// shape is not what Claude Code accepts is left out, so it can never be
/// spent; an ineligible or unreadable block holds nothing.
pub(crate) fn held_resets(raw: Option<&Value>) -> Option<HeldResets> {
    let raw = raw?;
    if raw.get("eligible").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let rows = raw.get("grants").and_then(Value::as_array)?;
    let mut grants = Vec::new();
    let mut unread = UnreadGrants {
        ids: Vec::new(),
        unnamed: rows.len() > MAX_GRANTS,
    };
    for row in rows.iter().take(MAX_GRANTS) {
        match (held_grant(row), readable_id(row)) {
            (Some(grant), _) => grants.push(grant),
            (None, Some(id)) => unread.ids.push(id.to_string()),
            (None, None) => unread.unnamed = true,
        }
    }
    let next_grant_id = raw
        .get("next_grant_id")
        .and_then(Value::as_str)
        .filter(|id| valid_grant_id(id))
        .map(str::to_string);
    Some(HeldResets {
        grants,
        next_grant_id,
        unread,
    })
}

fn readable_id(row: &Value) -> Option<&str> {
    row.get("id")
        .and_then(Value::as_str)
        .filter(|id| valid_grant_id(id))
}

fn held_grant(raw: &Value) -> Option<HeldGrant> {
    let grant = raw.as_object()?;
    let id = readable_id(raw)?;
    let bound = |field: &str| match grant.get(field) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(raw)) => DateTime::parse_from_rfc3339(raw)
            .ok()
            .map(|date| Some(date.with_timezone(&Utc))),
        Some(_) => None,
    };
    let unavailable_reason = match grant.get("unavailable_reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(reason)) => Some(bounded_word(reason)),
        Some(_) => Some("unreadable".to_string()),
    };
    Some(HeldGrant {
        id: id.to_string(),
        kind: grant_kind(raw),
        resets_left: grant
            .get("resets_left")
            .and_then(Value::as_i64)
            .filter(|left| *left >= 0)?,
        starts_at: bound("starts_at")?,
        ends_at: bound("ends_at")?,
        paused: grant.get("paused").and_then(Value::as_bool)?,
        // An absent `usable_now` is not a promise that the grant is usable.
        usable_now: grant
            .get("usable_now")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        use_requires_limit: grant
            .get("use_requires_limit")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        unavailable_reason,
    })
}

/// The grant to spend for `kind`: of the grants of that kind available now,
/// `next_grant_id` when it is one of them, since Claude refuses any other with
/// `not_next_grant`; otherwise the one that expires soonest, a grant with no
/// expiry last. `None` when no grant of that kind is available.
pub(crate) fn choose_grant<'a>(
    held: &'a HeldResets,
    kind: &str,
    now: DateTime<Utc>,
) -> Option<&'a HeldGrant> {
    let mut candidates: Vec<&HeldGrant> = held
        .grants
        .iter()
        .filter(|grant| grant.kind == kind && grant.available(now))
        .collect();
    if let Some(next) = held.next_grant_id.as_deref() {
        if let Some(grant) = candidates.iter().find(|grant| grant.id == next) {
            return Some(grant);
        }
    }
    // Sorted by id after expiry only so the choice is the same every time.
    candidates.sort_by(|left, right| {
        let expiry = |grant: &HeldGrant| (grant.ends_at.is_none(), grant.ends_at);
        expiry(left)
            .cmp(&expiry(right))
            .then_with(|| left.id.cmp(&right.id))
    });
    candidates.first().copied()
}

/// The grant `claude.auto_use_resets` picked from one poll, and why it is not
/// sent, if it is not. It has no `Debug`: `grant_id` must not be printed.
pub(crate) struct AutoUse {
    pub(crate) grant_id: String,
    pub(crate) kind: &'static str,
    pub(crate) ends_at: DateTime<Utc>,
    /// The id of the first request for this use, the same after a restart. The
    /// journal decides which number is sent; see [`request_id_after`].
    pub(crate) request_id: String,
    pub(crate) withheld: Option<&'static str>,
}

/// The end of a grant that ends within `limit_secs`, but not so soon that the
/// request could arrive too late.
fn expiring_end(grant: &HeldGrant, limit_secs: u64, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let limit = chrono::Duration::seconds(i64::try_from(limit_secs).ok()?);
    grant.ends_at.filter(|end| {
        let left = *end - now;
        left <= limit && left > chrono::Duration::seconds(CREDIT_SAFETY_MARGIN_SECS)
    })
}

/// Whether a window that a reset of `kind` restores is used at all.
fn restores_a_used_window(kind: &str, usage: &Usage) -> bool {
    let used = |window: &RateWindow| window.used_percent >= USED_FLOOR_PERCENT;
    let five_hour = usage.primary.as_ref().is_some_and(used);
    let weekly = usage.secondary.as_ref().is_some_and(used);
    match kind {
        saved_reset_kind::SESSION => five_hour,
        saved_reset_kind::WEEKLY => weekly,
        saved_reset_kind::FULL => five_hour || weekly,
        saved_reset_kind::MODEL_WEEKLY => usage
            .extra_rate_windows
            .iter()
            .flatten()
            .filter_map(|extra| extra.window.as_ref())
            .any(used),
        _ => false,
    }
}

/// Why a grant inside the time limit does not qualify, or `None` if it does.
fn disqualified(grant: &HeldGrant, usage: &Usage, now: DateTime<Utc>) -> Option<&'static str> {
    if !grant.available(now) {
        Some("not_usable_now")
    } else if !restores_a_used_window(grant.kind, usage) {
        Some("window_not_used")
    } else {
        None
    }
}

fn refused_as_not_next(held: &HeldResets, grant: &HeldGrant) -> bool {
    held.next_grant_id
        .as_ref()
        .is_some_and(|next| *next != grant.id)
}

/// The id of the first request for one automatic use of `grant`.
///
/// Kind, end and resets left can be equal for two grants of one promotion, in
/// one account or in two. Claude or the journal would then take the second use
/// for the first, already answered. The digest tells them apart and shows
/// neither the account id nor the grant id.
fn auto_request_id(account_id: &str, grant: &HeldGrant, ends_at: Option<DateTime<Utc>>) -> String {
    let digest = Sha256::new()
        .chain_update(account_id)
        .chain_update([0])
        .chain_update(&grant.id)
        .finalize();
    let digest: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "auto-{}-{}-{}-{digest}",
        grant.kind,
        // A grant that never ends is used only because work would stop.
        ends_at.map_or(0, |end| end.timestamp()),
        grant.resets_left
    )
}

/// Which request for the use whose first id is `first_id` has the id `id`, or
/// `None` when it is a request for something else.
pub(crate) fn request_number(first_id: &str, id: &str) -> Option<u32> {
    match id.strip_prefix(first_id)? {
        "" => Some(1),
        rest => rest.strip_prefix('-')?.parse().ok(),
    }
}

/// The id of the request after request `number` for the same use, or `None`
/// when Claude would refuse it as too long.
///
/// Claude and the journal both keep the answer to an id, so a use that Claude
/// answered with `not_limited` needs a new one to be asked for again.
pub(crate) fn request_id_after(first_id: &str, number: u32) -> Option<String> {
    let id = format!("{first_id}-{}", number.checked_add(1)?);
    valid_request_id(&id).then_some(id)
}

/// The grant to use automatically, of those of `account_id` that end within
/// `limit_secs`: the qualifying one that Claude names next, else the
/// qualifying one that ends first. If none qualifies, one of them with its
/// reason. `None` when no grant with resets left ends so soon.
///
/// Unlike [`choose_grant`] this never moves on to a next grant that does not
/// qualify: that one may end much later, and nobody asked to spend it.
pub(crate) fn auto_use(
    account_id: &str,
    held: &HeldResets,
    usage: &Usage,
    limit_secs: u64,
    now: DateTime<Utc>,
) -> Option<AutoUse> {
    let (withheld, ends_at, grant) = held
        .grants
        .iter()
        .filter(|grant| grant.resets_left > 0)
        .filter_map(|grant| {
            let end = expiring_end(grant, limit_secs, now)?;
            Some((disqualified(grant, usage, now), end, grant))
        })
        .min_by_key(|(withheld, end, grant)| {
            (
                withheld.is_some(),
                refused_as_not_next(held, grant),
                *end,
                &grant.id,
            )
        })?;
    let request_id = auto_request_id(account_id, grant, Some(ends_at));
    // Only an absurd count of resets makes an id that Claude would refuse.
    if !valid_request_id(&request_id) {
        return None;
    }
    Some(AutoUse {
        grant_id: grant.id.clone(),
        kind: grant.kind,
        ends_at,
        request_id,
        withheld: withheld.or(refused_as_not_next(held, grant).then_some("not_next_grant")),
    })
}

/// Whether the grant named `grant_id` ends within `limit_secs` and qualifies.
pub(crate) fn qualifies(
    held: &HeldResets,
    grant_id: &str,
    usage: &Usage,
    limit_secs: u64,
    now: DateTime<Utc>,
) -> bool {
    held.grants.iter().any(|grant| {
        grant.id == grant_id
            && expiring_end(grant, limit_secs, now).is_some()
            && disqualified(grant, usage, now).is_none()
    })
}

/// Whether the automatic rule may repeat an unfinished request that names
/// `grant_id`.
///
/// The first send may never have arrived, so a repeat can use the grant. That
/// is allowed when the grant qualifies itself, and harmless when it is used up,
/// ended or no longer listed: Claude then only states the first answer. A grant
/// that is listed but could not be read is none of these. The repeat is
/// also allowed when Claude names another grant next. An undecided request
/// blocks that grant too, and the worst answer is a refusal.
pub(crate) fn may_repeat(
    held: &HeldResets,
    grant_id: &str,
    usage: &Usage,
    limit_secs: u64,
    now: DateTime<Utc>,
) -> bool {
    if held.unread.ids.iter().any(|id| id == grant_id) {
        return false;
    }
    let listed = held.grants.iter().find(|grant| grant.id == grant_id);
    if listed.is_none() && held.unread.unnamed {
        return false;
    }
    let nothing_left = listed
        .is_none_or(|grant| grant.resets_left == 0 || grant.ends_at.is_some_and(|end| end <= now));
    nothing_left || qualifies(held, grant_id, usage, limit_secs, now)
}

/// The log line for a saved reset that is not used automatically, in the form
/// of the Codex lines. The reason codes are listed in the consumer contract.
pub(crate) fn withheld_line(account_id: &str, reason: &str, what: &str) -> String {
    format!("claude reset withheld for account_id={account_id} reason={reason}: {what} is not used")
}

/// The answer to a use that failed, as one log word. Claude's own text is left
/// out: it can quote the account's label or email.
pub(crate) fn failure_word(error: &SavedResetError) -> &'static str {
    match error {
        SavedResetError::ProviderCooldown(_) => "cooldown",
        SavedResetError::ProviderDeclined { .. } => "declined",
        SavedResetError::ProviderRefused(_) | SavedResetError::UndecidedRefusal(_) => "refused",
        _ => "unavailable",
    }
}

/// The JSON body of a redemption request.
pub(crate) fn redeem_body(grant_id: &str, request_id: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "program": "cedar_ember",
        "grant_id": grant_id,
        "request_id": request_id,
    }))
    .expect("a JSON object of strings always encodes")
}

#[derive(Deserialize)]
struct RedeemReply {
    result: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    cooldown_until: Option<String>,
}

/// A reason word as published: Claude's codes are short snake_case words, and
/// anything else is replaced rather than echoed.
fn bounded_word(word: &str) -> String {
    let readable = (1..=40).contains(&word.len())
        && word
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if readable {
        word.to_string()
    } else {
        "unrecognized".to_string()
    }
}

/// Map a 2xx redemption reply to the published outcome.
///
/// `already_used` is the same request id answered before; `not_limited` means
/// the grant only works while its limit is hit, which it is not, so nothing
/// was reset. `cooldown` is the account having reset recently. `ineligible`
/// and `unavailable` are decided refusals and carry Claude's reason code. A
/// reply this module cannot read is a refusal quoting its excerpt.
pub(crate) fn map_reply(body: &[u8]) -> Result<ConsumeOutcome, SavedResetError> {
    let Ok(reply) = serde_json::from_slice::<RedeemReply>(body) else {
        return Err(SavedResetError::UndecidedRefusal(
            crate::http::refusal_excerpt(body),
        ));
    };
    match reply.result.as_str() {
        "reset" => Ok(ConsumeOutcome::Reset),
        "already_used" => Ok(ConsumeOutcome::AlreadyRedeemed),
        "not_limited" => Ok(ConsumeOutcome::NothingToReset),
        "cooldown" => Err(SavedResetError::ProviderCooldown(
            reply
                .cooldown_until
                .as_deref()
                .and_then(|until| DateTime::parse_from_rfc3339(until).ok())
                .map(|until| until.with_timezone(&Utc)),
        )),
        result @ ("ineligible" | "unavailable") => Err(SavedResetError::ProviderDeclined {
            result: result.to_string(),
            reason: reply.reason.as_deref().map(bounded_word),
        }),
        _ => Err(SavedResetError::UndecidedRefusal(
            crate::http::refusal_excerpt(body),
        )),
    }
}

/// Map a failed redemption request. A 429, a 5xx or a transport failure may
/// clear on a retry of the same request id; any other refusal (401 and 403
/// included) is the provider's answer.
pub(crate) fn map_failure(error: FetchError) -> SavedResetError {
    match error {
        FetchError::ProviderStatus(429, excerpt) => {
            SavedResetError::UnavailableRefusal(format!("HTTP 429: {excerpt}"))
        }
        FetchError::ProviderStatus(status, excerpt)
            if (400..500).contains(&status) && !matches!(status, 408 | 409 | 425) =>
        {
            SavedResetError::ProviderRefused(excerpt)
        }
        FetchError::ProviderStatus(status, excerpt) if status < 500 => {
            SavedResetError::UndecidedRefusal(excerpt)
        }
        FetchError::Unauthorized(excerpt) => SavedResetError::ProviderRefused(excerpt),
        error => SavedResetError::ResetAnswerMissing(error.to_string()),
    }
}

#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
#[path = "claude_resets/mock.rs"]
pub mod mock;

#[cfg(test)]
#[path = "claude_resets/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "claude_resets/auto_use_tests.rs"]
mod auto_use_tests;
