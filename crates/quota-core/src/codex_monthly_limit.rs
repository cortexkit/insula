//! One person's monthly credit limit in a Codex workspace, for seats whose
//! `/wham/usage` reply doesn't state it.
//!
//! `GET {base}/accounts/{id}/spend-controls/current-user/monthly-usage` returns
//! `current_month_usage` and `effective_monthly_limit: {limit, enforcement_mode,
//! limit_mode}`. The rule for when to ask and the reading of the reply follow
//! CodexBar v0.88.0's `CodexSpendControlsMonthlyUsage.swift` and
//! `CodexOAuthUsageFetcher.swift`, tested with the sample data of
//! `CodexSpendControlsMonthlyUsageTests.swift`; no workspace account was
//! available when this was written.
//!
//! Deliberate differences from upstream:
//! - `prolite` and `promax` (also spelled with an underscore) count as personal
//!   plans. Upstream's list predates both and would ask for them as unknown ones.
//! - A limit without a readable `current_month_usage` isn't published as unused.
//!   Upstream reads a missing usage as zero, which shows a full allowance nobody
//!   stated.
//! - A limit in a unit other than credits is unreadable. Upstream labels it as
//!   credits.
//! - Spend without a limit isn't published: it is spend, not capacity.
//!
//! The request is optional. It runs beside the usage poll, so its answer shows
//! on the next one, and no outcome of it can delay or fail the usage reading,
//! reach the vault, or feed the saved-reset decision.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use base64::Engine as _;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use super::{
    amount_from_json, unstated_individual_limit_pool, usage_request, CodexCredentials, CREDIT_UNIT,
    REQUEST_TIMEOUT,
};
use crate::{
    model::{Amount, Pool, PoolBasis},
    money::common_exponent,
    LOG_TAG,
};

/// The shortest time between two requests for one account and person, whether
/// or not the first one succeeded.
const INTERVAL: Duration = Duration::from_secs(15 * 60);

/// A seat not asked about for this long is no longer being polled for its
/// limit. Its answer is dropped, so it can't be shown as current later, and so
/// that entries keyed by a replaced token are eventually removed.
const FORGET_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// Plans held by one person, which have no workspace spend controls. The first
/// five are upstream's list; any other name, or none, is asked about.
const PERSONAL_PLANS: [&str; 9] = [
    "guest", "free", "go", "plus", "pro", "prolite", "pro_lite", "promax", "pro_max",
];

/// Enforcement modes under which a stated limit isn't applied.
const INACTIVE_MODES: [&str; 4] = ["none", "off", "disabled", "no_limit"];

/// A usage reply that leaves the monthly limit to be asked for separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonthlyLimitLookup {
    /// The usage reply's own `spend_control.reached`.
    pub limit_reached: bool,
}

/// Whether the monthly endpoint should be asked, from the raw `/wham/usage`
/// body: the reply has a `spend_control` field (even null), names no positive
/// limit in any place upstream looks, and the plan isn't a personal one.
///
/// Read apart from the typed response so that an unexpected shape here can
/// never fail the decode the rate windows depend on.
pub(super) fn lookup_wanted(body: &[u8]) -> Option<MonthlyLimitLookup> {
    let root: Value = serde_json::from_slice(body).ok()?;
    let root = root.as_object()?;
    let controls = [root.get("spend_control"), root.get("spendControl")];
    if controls.iter().all(Option::is_none) {
        return None;
    }
    if root
        .get("plan_type")
        .and_then(Value::as_str)
        .is_some_and(|plan| PERSONAL_PLANS.contains(&plan))
    {
        return None;
    }
    let control = controls.into_iter().flatten().find_map(Value::as_object);
    let limit = individual_limit(root)
        .or_else(|| individual_limit(root.get("rate_limit")?.as_object()?))
        .or_else(|| individual_limit(control?));
    if limit
        .and_then(|limit| limit.get("limit"))
        .and_then(number)
        .is_some_and(|limit| limit > 0.0)
    {
        return None;
    }
    Some(MonthlyLimitLookup {
        limit_reached: control
            .and_then(|control| control.get("reached"))
            .and_then(Value::as_bool)
            == Some(true),
    })
}

fn individual_limit(holder: &Map<String, Value>) -> Option<&Map<String, Value>> {
    ["individual_limit", "individualLimit"]
        .iter()
        .find_map(|key| holder.get(*key)?.as_object())
}

/// A JSON number or numeric string, for comparing only. Published amounts are
/// read from the decimal text instead.
fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// The endpoint's URL under `base_url`, or `None` where it can't be asked: a
/// configured base that isn't a ChatGPT backend has no such path, and an
/// account id of dots would change the path instead of naming a segment.
pub(super) fn url(base_url: &str, account_id: &str) -> Option<String> {
    if !base_url.contains("/backend-api") || matches!(account_id, "." | "..") {
        return None;
    }
    let mut url = url::Url::parse(base_url).ok()?;
    url.path_segments_mut().ok()?.pop_if_empty().extend([
        "accounts",
        account_id,
        "spend-controls",
        "current-user",
        "monthly-usage",
    ]);
    Some(url.into())
}

/// What a monthly-usage reply says.
#[derive(Debug, PartialEq)]
enum Reply {
    /// A limit in force, with exact amounts.
    Limit(Pool),
    /// The seat has no limit: null, zero, or not enforced.
    NoLimit,
    /// A limit is stated, but its amounts or its enforcement can't be read.
    UnreadableLimit,
}

/// Read a monthly-usage reply. `None` is a body that isn't one at all, which
/// says nothing about the limit.
fn read_reply(body: &[u8]) -> Option<Reply> {
    let root: Value = serde_json::from_slice(body).ok()?;
    let root = root.as_object()?;
    let monthly = match root.get("effective_monthly_limit") {
        // Absent means "no limit" only in a reply that is recognisably about
        // this month's usage, not in some other JSON object.
        None if !root.contains_key("current_month_usage") => return None,
        None | Some(Value::Null) => return Some(Reply::NoLimit),
        Some(monthly) => monthly.as_object()?,
    };
    let stated = |holder: &Map<String, Value>, key: &str| {
        holder.get(key).filter(|value| !value.is_null()).cloned()
    };

    let Some(limit) = stated(monthly, "limit") else {
        return Some(Reply::NoLimit);
    };
    let positive = number(&limit).filter(|limit| limit.is_finite());
    if positive.is_some_and(|limit| limit <= 0.0) {
        return Some(Reply::NoLimit);
    }
    match stated(monthly, "enforcement_mode") {
        None => {}
        Some(Value::String(mode)) => {
            if INACTIVE_MODES.contains(&mode.to_lowercase().as_str()) {
                return Some(Reply::NoLimit);
            }
        }
        Some(_) => return Some(Reply::UnreadableLimit),
    }
    let in_credits = match stated(root, "balance_unit") {
        None => true,
        Some(unit) => unit
            .as_str()
            .is_some_and(|unit| unit.eq_ignore_ascii_case(CREDIT_UNIT)),
    };
    let pool = in_credits
        .then(|| limit_pool(&limit, &stated(root, "current_month_usage")?))
        .flatten();
    Some(pool.map_or(Reply::UnreadableLimit, Reply::Limit))
}

/// The pool for a positive `limit` with `used` spent from it this month.
fn limit_pool(limit: &Value, used: &Value) -> Option<Pool> {
    let credits = |(minor, exponent): (i64, u8)| Amount {
        minor,
        exponent,
        unit: CREDIT_UNIT.to_string(),
    };
    let limit = amount_from_json(&Value::String(plain_decimal(limit)?))?;
    let used = if number(used).filter(|used| used.is_finite())? <= 0.0 {
        (0, 0)
    } else {
        // Digits past the published precision are rounded down by the shared
        // reader, which would overstate what is left if applied to the amount
        // used. Reading the negated text rounds the amount used up instead.
        let (minor, exponent) =
            amount_from_json(&Value::String(format!("-{}", plain_decimal(used)?)))?;
        (minor.checked_neg()?, exponent)
    };
    let (total, used) = common_exponent(credits(limit), credits(used))?;
    // A limit that floors to nothing at the published precision would read as
    // an exhausted allowance.
    if total.minor <= 0 {
        return None;
    }
    let remaining = Amount {
        // A soft limit can be overspent; an allowance never goes below empty.
        minor: total.minor.checked_sub(used.minor)?.max(0),
        ..total.clone()
    };
    Some(Pool {
        remaining: Some(remaining),
        total: Some(total),
        // The reply states a limit and what was used, not what is left. It
        // states no reset either, so none is published.
        basis: PoolBasis::Derived,
        ..unstated_individual_limit_pool()
    })
}

/// The plain decimal text of a positive number, with any exponent written out.
/// Small amounts render as `4e-6`, which the money parser refuses.
fn plain_decimal(value: &Value) -> Option<String> {
    let text = match value {
        Value::String(text) => text.trim().to_string(),
        Value::Number(number) => number.to_string(),
        _ => return None,
    };
    let text = text.strip_prefix('+').unwrap_or(&text);
    let Some((mantissa, exponent)) = text.split_once(['e', 'E']) else {
        return Some(text.to_string());
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let exponent: i32 = exponent.parse().ok()?;
    // Past the range of a finite double, so not a figure this endpoint states.
    if digits.is_empty()
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || exponent.unsigned_abs() > 400
    {
        return None;
    }
    let point = i32::try_from(whole.len()).ok()?.checked_add(exponent)?;
    Some(match usize::try_from(point) {
        Ok(point) if point >= digits.len() => format!("{digits:0<point$}"),
        Ok(point) => format!("{}.{}", &digits[..point], &digits[point..]),
        Err(_) => {
            let zeros = "0".repeat(point.unsigned_abs() as usize);
            format!("0.{zeros}{digits}")
        }
    })
}

/// Whose limit an answer is. The limit belongs to one person in a workspace,
/// so the account alone can't key it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct SeatPerson {
    account_id: String,
    person: String,
}

impl SeatPerson {
    /// The person is the one the vault names for the served credential, or the
    /// user the token itself names. A token that names nobody stands for itself
    /// (by digest, never by value), so whoever signs in next starts afresh.
    pub(super) fn new(account_id: &str, person_id: Option<&str>, bearer: &str) -> Self {
        let person = match person_id.map(str::to_string).or_else(|| token_user(bearer)) {
            Some(person) => format!("person {person}"),
            None => format!("token {:x}", Sha256::digest(bearer.as_bytes())),
        };
        Self {
            account_id: account_id.to_string(),
            person,
        }
    }
}

fn token_user(token: &str) -> Option<String> {
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1)?)
        .ok()?;
    let claims: Value = serde_json::from_slice(&payload).ok()?;
    let auth = claims.get("https://api.openai.com/auth")?;
    ["chatgpt_user_id", "user_id"].iter().find_map(|claim| {
        let user = auth.get(*claim)?.as_str()?.trim();
        (!user.is_empty()).then(|| user.to_string())
    })
}

struct Seat {
    asked_at: Instant,
    /// The pool the last readable reply led to; `None` when that reply said
    /// there is no limit, or when there has been none.
    pool: Option<Pool>,
    /// Why the last request gave no readable answer, so that a change is
    /// logged once instead of every quarter of an hour.
    trouble: Option<&'static str>,
}

/// Each seat's last readable monthly limit. Process memory only.
#[derive(Default)]
pub(super) struct MonthlyLimits {
    seats: Mutex<HashMap<SeatPerson, Seat>>,
}

impl MonthlyLimits {
    /// The seat's limit as last read, and the request started to refresh it
    /// when one is due at `now`.
    ///
    /// Never waits: the caller holds a finished usage reading. The task is
    /// returned only so that tests can await it.
    pub(super) fn read(
        self: &Arc<Self>,
        seat: SeatPerson,
        url: String,
        credentials: &CodexCredentials,
        http: &reqwest::Client,
        now: Instant,
    ) -> (Option<Pool>, Option<tokio::task::JoinHandle<()>>) {
        let mut seats = self.seats.lock().unwrap_or_else(PoisonError::into_inner);
        seats.retain(|_, seat| now.saturating_duration_since(seat.asked_at) < FORGET_AFTER);
        let pool = match seats.get_mut(&seat) {
            Some(known) => {
                if now.saturating_duration_since(known.asked_at) < INTERVAL {
                    return (known.pool.clone(), None);
                }
                known.asked_at = now;
                known.pool.clone()
            }
            None => {
                seats.insert(
                    seat.clone(),
                    Seat {
                        asked_at: now,
                        pool: None,
                        trouble: None,
                    },
                );
                None
            }
        };
        drop(seats);

        let request = usage_request(url, credentials, REQUEST_TIMEOUT);
        let http = http.clone();
        let this = Arc::clone(self);
        let task = tokio::spawn(async move {
            // Only the error's class is kept: a refusal can echo the bearer. A
            // 401 here is not reported to the vault either, because the usage
            // request just succeeded with the same token.
            let reply = match request.send(&http).await {
                Ok(body) => read_reply(&body).ok_or("the reply is not a monthly usage report"),
                Err(error) => Err(error.error_class()),
            };
            this.settle(&seat, reply);
        });
        (pool, Some(task))
    }

    fn settle(&self, seat: &SeatPerson, reply: Result<Reply, &'static str>) {
        let mut seats = self.seats.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(known) = seats.get_mut(seat) else {
            return;
        };
        let trouble = match reply {
            Ok(Reply::Limit(pool)) => {
                known.pool = Some(pool);
                None
            }
            Ok(Reply::NoLimit) => {
                known.pool = None;
                None
            }
            // A limit exists, so the row must not look as if there were none.
            Ok(Reply::UnreadableLimit) => {
                known
                    .pool
                    .get_or_insert_with(unstated_individual_limit_pool);
                Some("the stated limit is unreadable")
            }
            // Nothing was learned about whether a limit exists.
            Err(reason) => Some(reason),
        };
        if known.trouble != trouble {
            let account_id = &seat.account_id;
            match trouble {
                Some(reason) => eprintln!(
                    "{LOG_TAG} codex monthly credit limit not read account_id={account_id}: {reason}"
                ),
                None => eprintln!(
                    "{LOG_TAG} codex monthly credit limit readable again account_id={account_id}"
                ),
            }
            known.trouble = trouble;
        }
    }
}

/// Put a separately read limit into the pools of a usage reading.
///
/// The usage reply may have stated a limit that can't be read, in which case
/// its remembered or unstated pool is already there. Only a limit with amounts
/// is better than that one.
pub(super) fn publish(pools: &mut Vec<Pool>, lookup: MonthlyLimitLookup, limit: Option<Pool>) {
    let Some(mut limit) = limit else {
        return;
    };
    if lookup.limit_reached {
        limit.spendable = Some(false);
    }
    match pools.iter_mut().find(|pool| pool.id == limit.id) {
        Some(stated) if limit.total.is_some() => *stated = limit,
        Some(_) => {}
        None => pools.push(limit),
    }
}

#[cfg(test)]
#[path = "codex_monthly_limit_tests.rs"]
mod tests;
