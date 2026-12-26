//! Internal-consistency checks over a published `usage.get` array.
//!
//! Some defects cannot be caught by a parser test: they need real upstream data,
//! and they are only visible by comparing fields of one window against each
//! other. A 300-minute window claiming it resets in 36 hours is well-formed,
//! parses cleanly, and is wrong — the reset belonged to a different window. That
//! shipped once and was found by a person reading the output.
//!
//! Every check compares fields that must agree, so none of them needs to know
//! what any provider's correct number is. That is what lets them run against
//! live data whose values change hourly.
//!
//! These live in the crate rather than in a diagnostic binary so that both the
//! local-lane and the deployed-module checkers run the *same* checks, and so the
//! checks themselves can be unit-tested. A checker whose logic exists only
//! inside an example is the one piece of the pipeline nothing verifies.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use cortexkit_provider_usage::{ProviderUsage, RateWindow};

/// How far ahead of the reader's clock a `fetchedAt` may sit before it is
/// treated as wrong rather than as clock skew.
///
/// The producer stamps this from its own clock and a consumer reads it from
/// another, so a small lead is ordinary. A large one is not skew: it means the
/// timestamp was derived rather than observed, and an entry stamped in the
/// future ages backwards.
const FUTURE_TOLERANCE_SECS: i64 = 120;

/// How old an UNDISCLOSED reading may be before it stops being current data.
///
/// An entry serving usage with no `stale` disclosure is claiming the reading is
/// current. That claim used to be self-enforcing: every lane read its value at
/// the moment it polled, so an old `fetchedAt` could only mean stale-serving,
/// which always carries a disclosure. A lane serving a value from a source it
/// does not poll broke that, and the shape -- old reading, no disclosure, real
/// usage -- became legal for the first time.
///
/// Legal within a bound, which lives in the lane that produces it: antigravity
/// refuses a plugin cache older than an hour. Nothing outside that provider
/// checked the bound was still enforced, so this is the check. Set at twice it
/// so an ordinary reading never approaches the rule -- measured live at 527s
/// against this 7200 -- and a lane that stopped bounding itself still trips it.
///
/// Deliberately NOT applied to entries carrying a `stale` disclosure: a transient
/// failure serves its last healthy window with no upper age bound BY DESIGN, and
/// the disclosure is how a consumer learns the age is unbounded. Firing on those
/// would report the contract working as a violation.
const UNDISCLOSED_AGE_LIMIT_SECS: i64 = 7200;

/// How far past a window's own length its reset may sit before the reset is
/// treated as belonging to a different window.
///
/// A window resets at most one window-length from now, so anything beyond that
/// is either a misattributed timestamp or a mis-stated length. A 300-minute
/// window claiming a reset 36 hours out is the shape: both fields are
/// well-formed and only their pairing is impossible, which is why no check of
/// either field alone would notice.
///
/// The allowance is proportional plus fixed: the ratio absorbs rounding on long
/// cadences, and the fixed minutes keep a short window from being judged by a
/// margin too small to cover an upstream that rounds up to the next hour.
const RESET_SLACK_RATIO: f64 = 1.05;
const RESET_SLACK_MINUTES: f64 = 60.0;

/// How far in the past a reset may sit before it is stale rather than
/// just-crossed. A window whose reset has passed is normal for a few minutes:
/// the upstream has rolled and the cached copy has not been refetched yet.
const PAST_RESET_GRACE_MINUTES: f64 = 60.0;

/// Longest window length treated as a real quota cadence, in minutes.
///
/// Deliberately far above any cadence a provider publishes -- the longest here
/// is monthly -- because the point is not to police plausible values but to
/// catch a length that is not a duration at all. A year of slack costs nothing
/// and keeps this from firing on some future quarterly plan.
pub const MAX_WINDOW_MINUTES: i64 = 366 * 24 * 60;

/// How far the count pair may drift from the reported percent. The two are often
/// computed from different precisions upstream, so this is loose enough to
/// ignore rounding and tight enough to catch a mismatched pairing.
const COUNT_PERCENT_TOLERANCE: f64 = 2.0;

/// The current instant, so callers need not depend on `chrono` themselves just
/// to supply one.
///
/// The checks take an explicit `now` because a caller that passed the wall clock
/// implicitly could not be unit-tested against fixed timestamps.
pub fn now() -> DateTime<Utc> {
    Utc::now()
}

/// What a sweep examined, alongside what it found.
///
/// The counts are part of the result rather than an afterthought: a sweep that
/// finds nothing because it examined nothing reports exactly like a clean one,
/// and that has already happened here. A caller must be able to tell "everything
/// agrees" from "there was nothing to compare".
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SanityReport {
    pub entries: usize,
    pub degraded: usize,
    pub windows_checked: usize,
    /// Pool amounts examined by the unit and exponent rules.
    ///
    /// A pool may state a remaining balance, a total, both, or neither, and the
    /// amount rules only run where one is present — so `pools_checked` is an
    /// honest denominator for the rules with no precondition (duplicate and
    /// empty ids) and an overstatement for these.
    pub pool_amounts_checked: usize,
    /// Remaining-against-total comparisons the bound rule actually made.
    ///
    /// The narrowest population here and the easiest to assume: it needs BOTH
    /// amounts on one pool, and a provider publishing only a remaining balance
    /// never reaches it. Reported separately because this is the rule that
    /// catches a balance stated wrongly against its own cap, so a zero here is
    /// worth seeing rather than inferring from the pool count.
    pub pool_comparisons: usize,
    /// Pool `resetsAt` values the parse rule examined.
    ///
    /// Only pools that state a reset reach that rule, and almost none do: an
    /// absent reset means the provider did not state one. Counted on its own so
    /// a sweep over pools with no reset is visibly one that never ran the rule.
    pub pool_resets_checked: usize,
    /// Spend pools examined by the pool rules.
    ///
    /// Counted separately from windows because the two populations are
    /// independent: most providers publish windows and no pools, so a sweep can
    /// check dozens of windows while every pool rule sits idle. Without its own
    /// denominator a run that examined no pool reports the same `findings: none`
    /// as one that examined hundreds, and the six pool rules are indistinguishable
    /// from rules that never fire.
    pub pools_checked: usize,
    /// Breakdown `sharePercent` values the range rule examined.
    ///
    /// Only a window that publishes a consumption split carries any, and today
    /// that is Claude's weekly window alone, so most sweeps examine none.
    /// Counted on its own so a sweep that never met a split is visibly one that
    /// never ran the rule, rather than one where every share was in range.
    pub shares_checked: usize,
    /// How many providers had their sibling entries compared against each other.
    ///
    /// Separate from `windows_checked` because the two can diverge sharply: an
    /// array of entirely degraded entries examines no window while still
    /// admitting every cross-entry check, and a single-account host admits the
    /// within-provider checks while never exercising a multi-account one.
    pub providers_compared: usize,
    pub findings: Vec<String>,
}

impl SanityReport {
    /// True when the sweep examined no window at all, whatever the reason.
    ///
    /// Distinct from having no findings: this is the answer being unavailable
    /// rather than favourable.
    ///
    /// Only about windows. The cross-entry checks run over degraded entries too,
    /// so a caller must report `findings` before acting on this — otherwise the
    /// condition that says "nothing was examined" also discards what was found.
    pub fn examined_nothing(&self) -> bool {
        self.windows_checked == 0
    }
}

/// Check every window of every healthy entry, optionally filtered to one
/// provider.
pub fn check_entries(entries: &[ProviderUsage], now: DateTime<Utc>) -> SanityReport {
    // Accumulated outside the report because the entry walk borrows
    // `report.findings` mutably for the duration.
    let mut tally = PoolTally::default();
    let mut report = SanityReport {
        entries: entries.len(),
        ..SanityReport::default()
    };

    for entry in entries {
        check_entry_shape(entry, now, &mut report.findings, &mut tally);
        if entry.error.is_some() {
            report.degraded += 1;
            continue;
        }
        for (label, window) in windows_of(entry) {
            report.windows_checked += 1;
            let where_ = format!(
                "{}/{}/{label}",
                entry.provider,
                entry.account.as_deref().unwrap_or("unlabeled")
            );
            let permits_overage = entry.provider == crate::mimo::PROVIDER_NAME
                && entry
                    .usage
                    .as_ref()
                    .and_then(|usage| usage.primary.as_ref())
                    .is_some_and(|primary| std::ptr::eq(window, primary));
            check_window(&where_, window, now, permits_overage, &mut report.findings);
            report.shares_checked += check_breakdown(&where_, window, &mut report.findings);
        }
    }

    check_across_entries(entries, &mut report);

    report.pools_checked = tally.pools;
    report.pool_amounts_checked = tally.amounts;
    report.pool_comparisons = tally.comparisons;
    report.pool_resets_checked = tally.resets;
    report
}

/// Check one entry against the promise that it says something.
/// Check the prepaid pools on one entry.
///
/// Every window field on this wire has a range rule; money had none until these,
/// which is backwards. A percent that is wrong by a factor of a hundred is a
/// misrouted request, and a BALANCE wrong by a factor of a hundred is a spend
/// decision made against a figure nobody can reconcile.
///
/// These check internal consistency only, exactly like the window rules: nothing
/// here knows what any provider's credit is worth, and no rule fires on a value
/// merely because it is large.
/// What the pool rules actually examined, so a zero is visible rather than
/// inferred from a neighbouring count.
///
/// **A NEW RULE WITH A PRECONDITION NEEDS A NEW FIELD HERE.** Four populations
/// exist because the rules divide into four: every pool reaches the id rules,
/// only pools stating an amount reach the unit and exponent rules, only pools
/// stating BOTH a remaining and a total reach the bound rule, and only pools
/// stating a reset reach the reset parse rule. A fifth precondition without a
/// fifth count is invisible in exactly the way this
/// struct exists to prevent — the neighbouring numbers keep reporting, and the
/// new rule is indistinguishable from one that never fires.
///
/// **This is a note and nothing enforces it, and that is not a shortcut.** A
/// check would need the checker to know which of its own branches are
/// preconditions — and whatever decided that would itself be a rule with no
/// denominator, needing a count of the branches it examined. The regress is
/// real, so the requirement stops here on purpose rather than for want of
/// effort.
///
/// The live figures make the case: `pools checked: 2 (2 amounts, 0 bound
/// comparisons)`. The bound rule has never evaluated on real data, because the
/// only provider publishing pools states a balance and no total. Before these
/// fields, `pools checked: 2` read as coverage for all six rules.
#[derive(Debug, Default)]
struct PoolTally {
    pools: usize,
    amounts: usize,
    comparisons: usize,
    resets: usize,
}

fn check_pools(
    entry: &ProviderUsage,
    where_: &str,
    findings: &mut Vec<String>,
    tally: &mut PoolTally,
) {
    let Some(pools) = entry.spend.as_ref() else {
        return;
    };
    tally.pools += pools.len();

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for pool in pools {
        // A consumer selecting "only granted credit" keys on the id. Two pools
        // sharing one leaves that selection ambiguous, and the ambiguity is
        // silent: whichever the consumer happens to reach first decides how much
        // money it believes is available.
        if !seen.insert(pool.id.as_str()) {
            findings.push(format!(
                "{where_}: publishes two pools with id '{}', so a policy naming it selects arbitrarily",
                pool.id
            ));
        }

        // An empty id cannot be keyed on at all, which makes the pool
        // unselectable while still contributing to any total a consumer sums.
        if pool.id.trim().is_empty() {
            findings.push(format!("{where_}: publishes a pool with an empty id"));
        }

        for (field, amount) in [("remaining", &pool.remaining), ("total", &pool.total)] {
            let Some(amount) = amount else { continue };
            tally.amounts += 1;

            // An amount with no denomination states a quantity of nothing, and a
            // consumer rendering it will invent a unit for it.
            if amount.unit.trim().is_empty() {
                findings.push(format!(
                    "{where_}: pool '{}' states a {field} with no unit",
                    pool.id
                ));
            }

            // The exponent scales the figure by a power of ten, so an implausible
            // one is not a cosmetic error: at exponent 9 a balance of 24.02 would
            // have been published as 24020000000 minor units, and a consumer
            // dividing correctly still gets the right answer while one that
            // ignores the exponent is off by a billion. Nine decimal places is
            // past any real money or credit precision.
            if amount.exponent > 9 {
                findings.push(format!(
                    "{where_}: pool '{}' states a {field} with exponent {}, which no currency or credit uses",
                    pool.id, amount.exponent
                ));
            }
        }

        // A stated period end that does not parse gives a consumer a renewal it
        // cannot place in time, which reads as either "never" or "now". Only
        // parseability is checked: unlike a window, a pool has no length to
        // bound its reset against.
        if let Some(text) = pool.resets_at.as_deref() {
            tally.resets += 1;
            if DateTime::parse_from_rfc3339(text).is_err() {
                findings.push(format!(
                    "{where_}: pool '{}' states an unparseable resetsAt: {text}",
                    pool.id
                ));
            }
        }

        // A pool whose total is smaller than what remains in it describes an
        // account holding more than its own ceiling. One of the two figures is
        // wrong and this cannot say which, which is why it reports rather than
        // picks.
        if let (Some(remaining), Some(total)) = (&pool.remaining, &pool.total) {
            tally.comparisons += 1;
            if remaining.unit == total.unit && remaining.exponent == total.exponent {
                if remaining.minor > total.minor {
                    findings.push(format!(
                        "{where_}: pool '{}' has more remaining ({}) than its total ({})",
                        pool.id, remaining.minor, total.minor
                    ));
                }
            } else {
                // Comparing across units or scales would require converting one
                // to the other, and inventing a rate is worse than declining.
                findings.push(format!(
                    "{where_}: pool '{}' states remaining and total in different terms ({} e-{} vs {} e-{}), so neither bounds the other",
                    pool.id, remaining.unit, remaining.exponent, total.unit, total.exponent
                ));
            }
        }
    }
}

fn check_entry_shape(
    entry: &ProviderUsage,
    now: DateTime<Utc>,
    findings: &mut Vec<String>,
    tally: &mut PoolTally,
) {
    let where_ = format!(
        "{}/{}",
        entry.provider,
        entry.account.as_deref().unwrap_or("unlabeled")
    );

    // A RELAXED READING MUST NAME THE CREDITS THAT BOUGHT IT.
    //
    // `rawUsedPercent` is present only when this module zeroed a real percent
    // because a banked reset credit is available -- so it is a claim about credits,
    // and `savedResets` is where that claim is evidenced. The producer cannot emit
    // one without the other: every path that marks a slot relax-eligible also
    // attaches the credit inventory, and the path where the inventory is missing
    // returns before eligibility is ever set.
    //
    // Which is exactly why it is worth checking here. The invariant holds by
    // CONSTRUCTION, and construction is what a refactor changes: the two are set on
    // adjacent lines today and nothing but this rule would notice them parting.
    // A consumer that met a zeroed percent with no credits behind it would route
    // work to an account that is actually full.
    //
    // Presence is asserted, not credit COUNT: a credit consumed in the same tick
    // that produced the reading can legitimately leave the count at zero, and a
    // checker that cries wolf on a real sequence stops being read.
    if entry.saved_resets.is_none() {
        if let Some(relaxed) = entry.usage.as_ref().and_then(|usage| {
            crate::model::windows(usage).find(|window| window.raw_used_percent.is_some())
        }) {
            findings.push(format!(
                "{where_}: usedPercent {} is relaxed (rawUsedPercent {:?}) but no \
                 savedResets states the credits that bought it",
                relaxed.used_percent, relaxed.raw_used_percent
            ));
        }
    }

    // An entry is a capacity reading or a stated failure. Carrying neither says
    // nothing at all while still occupying a row, so a consumer counting
    // published providers counts it and a consumer reading capacity finds none:
    // the two disagree about the same entry.
    // Pools count as something stated. A provider can sell credit and publish no
    // rate limits at all, and such an entry has no usage and no error while
    // being entirely healthy -- its whole answer is the balance.
    check_pools(entry, &where_, findings, tally);

    if entry.usage.is_none() && entry.error.is_none() && !states_a_pool(entry) {
        findings.push(format!("{where_}: entry carries neither usage nor error"));
    }

    // A usage object with no window in it is the same defect one level in: it
    // reads as a successful capacity reading and carries no capacity. It is what
    // an entry becomes when every window it had was dropped for carrying a
    // percent that could not be published, and the result is worse than an
    // absent entry, because a consumer reducing an account to its most
    // constrained window silently gets a smaller answer from the accounts that
    // survived -- or, if this was the only account, another account's standing
    // reported as this one's.
    //
    // Unless the entry also publishes a non-empty pool list, which is a capacity
    // statement of a different kind: a provider selling credit with no rate
    // limits has nothing to put in a window and its whole answer is the balance.
    //
    // Checked here rather than trusted to the emission path: the drop and the
    // shape rule are far apart, and the wire is where the two have to agree.
    if entry.usage.is_some() && windows_of(entry).is_empty() && !states_a_pool(entry) {
        findings.push(format!(
            "{where_}: carries a usage object with no window, which reads as a reading and states nothing"
        ));
    }

    // The same defect one level further in, and it survives the check above
    // whenever a sibling window remains. An extra window is a NAMED pool, and
    // dropping only its percent leaves the name published with nothing behind
    // it -- a consumer keying on that id finds an entry and no capacity, which
    // reads as a pool that exists and is unmeasured rather than one whose figure
    // could not be published.
    //
    // It matters most where the extras ARE the account's real limits: some
    // providers publish pooled windows there and leave the slots for a headline,
    // so an emptied extra is a whole pool silently absent from anything summing
    // them.
    for extra in entry
        .usage
        .as_ref()
        .and_then(|usage| usage.extra_rate_windows.as_ref())
        .into_iter()
        .flatten()
    {
        if extra.window.is_none() {
            let named = extra
                .id
                .as_deref()
                .or(extra.title.as_deref())
                .unwrap_or("unnamed");
            findings.push(format!(
                "{where_}: extra window {named:?} is published with no window behind it"
            ));
        }
    }

    // Consumers are told to age every entry on `fetchedAt` and never on their own
    // poll time, so usage without it leaves them no honest way to decide how old
    // the reading is. Both available answers are wrong: treat it as current and a
    // window from hours ago prices as live, or discard it and a healthy provider
    // vanishes.
    //
    // Unreachable by construction -- a slot serving usage has always succeeded at
    // least once, and the one path that clears that timestamp also suppresses the
    // entry -- which is exactly why it is worth asserting against the published
    // array rather than against the code that builds it.
    if entry.usage.is_some() && entry.fetched_at.is_none() {
        findings.push(format!(
            "{where_}: carries usage but no fetchedAt, leaving consumers no way to age it"
        ));
    }

    let Some(text) = entry.fetched_at.as_deref() else {
        return;
    };
    let Ok(fetched_at) = DateTime::parse_from_rfc3339(text) else {
        findings.push(format!("{where_}: fetchedAt is unparseable: {text}"));
        return;
    };

    // A timestamp ahead of now makes an entry age backwards: it reads as fresher
    // the longer it sits, so a stale window never crosses any threshold a
    // consumer sets. The tolerance covers ordinary clock movement between the
    // module stamping the value and this reading it; anything beyond that means
    // the timestamp was computed rather than observed.
    let ahead = fetched_at.with_timezone(&Utc).signed_duration_since(now);
    if ahead > chrono::Duration::seconds(FUTURE_TOLERANCE_SECS) {
        findings.push(format!(
            "{where_}: fetchedAt is {}s in the future",
            ahead.num_seconds()
        ));
    }

    // An undisclosed reading claims to be current. Past the bound it is not, and
    // no consumer can tell: there is no field on a healthy entry that discloses
    // age other than this timestamp, which is exactly why the age has to be
    // bounded rather than merely published.
    let age = now.signed_duration_since(fetched_at.with_timezone(&Utc));
    if entry.stale.is_none()
        && entry.usage.is_some()
        && age > chrono::Duration::seconds(UNDISCLOSED_AGE_LIMIT_SECS)
    {
        findings.push(format!(
            "{where_}: serving a {}s-old reading with no stale disclosure",
            age.num_seconds()
        ));
    }

    check_staleness_disclosure(entry, &where_, fetched_at.with_timezone(&Utc), findings);
}

/// A staleness disclosure must be orderable against the reading it describes.
///
/// `since` says when this module first failed to refresh the entry, and
/// `fetchedAt` says when the served reading was obtained, so the failure
/// necessarily begins AFTER the read. A `since` at or before `fetchedAt` claims
/// the refresh failed before the value it is refreshing existed, which no clock
/// can support -- and the gap between the two is the blind duration consumers
/// compute, so an inverted pair yields a negative or zero one.
///
/// Checked here because this module is the only place that can catch it before
/// it ships. A consumer can refuse the row, and one does, but by then the
/// impossible pair is already on the wire and every other consumer has decided
/// independently what to do with it.
fn check_staleness_disclosure(
    entry: &ProviderUsage,
    where_: &str,
    fetched_at: DateTime<Utc>,
    findings: &mut Vec<String>,
) {
    let Some(stale) = entry.stale.as_ref() else {
        return;
    };
    let Ok(since) = DateTime::parse_from_rfc3339(&stale.since) else {
        findings.push(format!(
            "{where_}: stale.since is unparseable: {}",
            stale.since
        ));
        return;
    };
    // Equal instants are refused rather than tolerated: the reading completed
    // and the next attempt failed, which are different moments however coarse
    // the clock, and admitting equality publishes a zero blind duration that
    // reads as "failing for no time at all".
    if since.with_timezone(&Utc) <= fetched_at {
        findings.push(format!(
            "{where_}: stale.since ({}) is not after fetchedAt ({}), so the blind duration is not positive",
            stale.since,
            fetched_at.to_rfc3339()
        ));
    }
}

/// Check the invariants that hold between sibling entries of one provider.
///
/// These are promises the emission path makes and consumers rely on, and they
/// are invisible to any check that reads one entry at a time. They are asserted
/// against the published array rather than against the code that builds it,
/// because that is the artifact consumers actually receive.
fn check_across_entries(entries: &[ProviderUsage], report: &mut SanityReport) {
    let mut by_provider: BTreeMap<&str, Vec<&ProviderUsage>> = BTreeMap::new();
    for entry in entries {
        by_provider
            .entry(entry.provider.as_str())
            .or_default()
            .push(entry);
    }

    for (provider, siblings) in &by_provider {
        report.providers_compared += 1;

        // TWO ACCOUNTS OF ONE PROVIDER MUST NOT SHARE A DISPLAY IDENTITY.
        //
        // `account` is a verified id and `accountInfo` is unverified display text,
        // and their independence is the point: the wire carries both so a consumer
        // can key on one and show the other. That independence is exactly what lets
        // them CROSS -- an email resolved from one credential and attached to
        // another's usage renders a row that is wrong in the one field a human
        // reads, while every id-keyed check downstream stays green.
        //
        // Scoped per provider because one person legitimately holds the same email
        // across products (one person's Codex and Claude logins often share
        // it), so a fleet-wide uniqueness rule would fire on the normal case.
        //
        // One Claude login in several organizations is several accounts,
        // `<account uuid>:<organization uuid>`, all showing the login's email.
        // Those rows share a login, so they are compared by it.
        fn login<'a>(provider: &str, account: &'a str) -> &'a str {
            if provider == "claude" {
                account.split_once(':').map_or(account, |(login, _)| login)
            } else {
                account
            }
        }
        let mut seen_emails: BTreeMap<&str, &str> = BTreeMap::new();
        for sibling in siblings.iter() {
            let (Some(account), Some(email)) = (
                sibling.account.as_deref(),
                sibling
                    .account_info
                    .as_ref()
                    .and_then(|info| info.email.as_deref()),
            ) else {
                continue;
            };
            match seen_emails.get(email) {
                Some(first) if login(provider, first) != login(provider, account) => {
                    report.findings.push(format!(
                        "{provider}: accounts {first} and {account} both display \
                     {email} -- one account's identity is attached to another's usage"
                    ))
                }
                _ => {
                    seen_emails.insert(email, account);
                }
            }
        }

        let labelled = siblings.iter().filter(|e| e.account.is_some()).count();
        let mut deposits = BTreeMap::<&str, usize>::new();
        let mut unlabelled = 0;
        let mut unlabelled_serving = 0;
        for entry in siblings.iter().filter(|e| e.account.is_none()) {
            let id = entry.credential_ref.as_deref();
            match crate::vault_handles::vault_id_identity(provider, id) {
                crate::vault_handles::LaneIdentity::SignIn => {
                    unlabelled += 1;
                    unlabelled_serving += usize::from(entry.usage.is_some());
                }
                _ => *deposits.entry(id.unwrap()).or_default() += 1,
            }
        }
        for (id, count) in deposits {
            if count > 1 {
                report
                    .findings
                    .push(format!("{provider}/{id}: {count} entries for one deposit"));
            }
        }

        // One provider may publish several labelled accounts, or exactly one
        // unlabelled entry when identity could not be resolved for all of its
        // credentials. Two unlabelled entries are indistinguishable from each
        // other, so a consumer keying on (provider, account) cannot tell which
        // is which and has no basis for preferring either.
        if unlabelled > 1 {
            report.findings.push(format!(
                "{provider}: {unlabelled} unlabelled entries, which are indistinguishable to a consumer"
            ));
        }

        // Mixing the two is worse than either alone: the unlabelled row may be
        // the same account as one of the labelled ones, so a consumer summing
        // per-account capacity can count one account twice without any duplicate
        // key to notice.
        //
        // Only an unlabelled row that SERVES USAGE can be double-counted, and the
        // producer draws the same line: the emission gate collapses labels only
        // when an identity-less handle is actively serving. A handle that failed
        // -- a credential needing re-auth, say -- publishes its own degraded row
        // beside healthy labelled siblings ON PURPOSE, so that one broken account
        // does not strip the labels off the working ones. That shape is correct
        // and firing on it would report the fix as the defect.
        //
        // This rule was written before that narrowing and did not receive it. A
        // checker that disagrees with its producer about a designed shape cries
        // wolf on correct behaviour, and gets ignored by its third firing.
        if unlabelled_serving > 0 && labelled > 0 {
            report.findings.push(format!(
                "{provider}: {labelled} labelled and {unlabelled_serving} unlabelled entries \
                 serving usage in the same array"
            ));
        }

        // Two people in one ChatGPT workspace are two rows with one `account`,
        // so a Codex row is one of its kind by account and person. A person on
        // any other provider's row must not hide a duplicate account.
        fn person<'a>(provider: &str, entry: &'a ProviderUsage) -> Option<&'a str> {
            if provider == crate::codex::PROVIDER_NAME {
                entry.person_id.as_deref()
            } else {
                None
            }
        }
        let mut seen: BTreeMap<&str, BTreeMap<Option<&str>, usize>> = BTreeMap::new();
        for entry in siblings {
            if let Some(account) = entry.account.as_deref() {
                *seen
                    .entry(account)
                    .or_default()
                    .entry(person(provider, entry))
                    .or_default() += 1;
            }
        }
        for (account, people) in seen {
            for (person, count) in &people {
                if *count > 1 {
                    let whose = if person.is_some() {
                        "person of the account"
                    } else {
                        "account"
                    };
                    report.findings.push(format!(
                        "{provider}/{account}: {count} entries for one {whose}"
                    ));
                }
            }
            // The row without a person is the whole workspace merged, so beside a
            // person's row it counts that person's allowance twice.
            if people.len() > 1 && people.keys().any(Option::is_none) {
                report.findings.push(format!(
                    "{provider}/{account}: entries with and without a personId for one account"
                ));
            }
        }

        // Named accounts of a provider share its pricing slug. Accountless
        // deposits can vary by family, as the two regions of MiMo do.
        let distinct: BTreeSet<Option<&str>> = siblings
            .iter()
            .filter(|entry| entry.account.is_some())
            .map(|entry| entry.api_provider.as_deref())
            .collect();
        if distinct.len() > 1 {
            let mut rendered: Vec<&str> = distinct
                .iter()
                .map(|value| value.unwrap_or("(absent)"))
                .collect();
            rendered.sort_unstable();
            report.findings.push(format!(
                "{provider}: sibling entries disagree on apiProvider: {}",
                rendered.join(", ")
            ));
        }
    }
}

/// Whether an entry publishes at least one prepaid balance or credit pool.
///
/// Used by the shape rules above, which exist to catch an entry that occupies a
/// row and states nothing. A non-empty `spend` list is a statement about the
/// account's prepaid pools, and that is the whole answer for a provider selling
/// credit with no rate limits to report.
///
/// Presence is all this asks. Whether a pool's `remaining` is known, or whether
/// it may currently be drawn on, are separate questions with their own fields --
/// a pool whose balance the provider will not state still tells a consumer the
/// pool exists, which is more than an empty entry says.
///
/// An EMPTY pool list is deliberately not a statement. `spend: []` says the
/// producer looked and found no pools, which leaves the same hole as no usage at
/// all, so an entry carrying only an empty list still fails those rules.
fn states_a_pool(entry: &ProviderUsage) -> bool {
    entry.spend.as_ref().is_some_and(|pools| !pools.is_empty())
        // A pool the provider doesn't measure is stated, just without a window.
        || entry
            .usage
            .as_ref()
            .and_then(|usage| usage.unmetered_pools.as_ref())
            .is_some_and(|pools| !pools.is_empty())
}

/// Every window an entry publishes.
///
/// Built by destructuring `Usage` rather than by naming slots, so a slot added to
/// the wire type fails to compile here instead of being silently skipped. A
/// checker that quietly examines fewer windows than it appears to reports a clean
/// result for the wrong reason.
fn windows_of(entry: &ProviderUsage) -> Vec<(String, &RateWindow)> {
    let Some(usage) = entry.usage.as_ref() else {
        return Vec::new();
    };
    let cortexkit_provider_usage::Usage {
        primary,
        secondary,
        tertiary,
        extra_rate_windows,
        // Unmetered pools carry no window: nothing to walk.
        unmetered_pools: _,
    } = usage;

    let mut out = Vec::new();
    for (name, slot) in [
        ("primary", primary),
        ("secondary", secondary),
        ("tertiary", tertiary),
    ] {
        if let Some(window) = slot {
            out.push((name.to_string(), window));
        }
    }
    for extra in extra_rate_windows.iter().flatten() {
        if let Some(window) = extra.window.as_ref() {
            let name = extra
                .title
                .as_deref()
                .or(extra.id.as_deref())
                .unwrap_or("extra");
            out.push((name.to_string(), window));
        }
    }
    out
}

/// Whether a window length is a duration at all, rather than a value that has
/// lost its meaning on the way here.
///
/// Some providers derive this from an upstream number, and the conversion to an
/// integer saturates rather than failing: a nonsense float arrives as a
/// nonsense length instead of an error.
///
/// Shared with the normalizers that derive a length, so the value a provider is
/// willing to emit and the value this checker accepts cannot drift apart --
/// which would leave one of them reporting on a shape the other never produces.
pub fn plausible_window_length(minutes: i64) -> bool {
    minutes > 0 && minutes <= MAX_WINDOW_MINUTES
}

fn check_window(
    where_: &str,
    window: &RateWindow,
    now: DateTime<Utc>,
    permits_overage: bool,
    findings: &mut Vec<String>,
) {
    let percent = window.used_percent;
    if let Some(kind) = window.window_kind.as_deref() {
        if !matches!(
            kind,
            cortexkit_provider_usage::window_kind::HOURLY
                | cortexkit_provider_usage::window_kind::FIVE_HOUR
                | cortexkit_provider_usage::window_kind::DAILY
                | cortexkit_provider_usage::window_kind::WEEKLY
                | cortexkit_provider_usage::window_kind::MONTHLY
        ) {
            findings.push(format!(
                "{where_}: windowKind is not in the producer vocabulary: {kind}"
            ));
        }
    }

    // Checked in its own right, not only where it is used as a bound. A window
    // length is a claim about cadence that consumers read directly -- and it is
    // also the ceiling for the reset check below, so a nonsense length silently
    // disables that check for this window rather than making it fail.
    if let Some(length) = window.window_minutes {
        if !plausible_window_length(length) {
            findings.push(format!(
                "{where_}: windowMinutes is not a plausible duration: {length}"
            ));
        }
    }
    if !percent.is_finite() || !(0.0..=100.0).contains(&percent) {
        findings.push(format!("{where_}: usedPercent out of range: {percent}"));
    }
    if let Some(raw) = window.raw_used_percent {
        if !raw.is_finite() || !(0.0..=100.0).contains(&raw) {
            findings.push(format!("{where_}: rawUsedPercent out of range: {raw}"));
        }
    }

    if let Some(text) = window.resets_at.as_deref() {
        match DateTime::parse_from_rfc3339(text) {
            Err(_) => findings.push(format!("{where_}: resetsAt is unparseable: {text}")),
            Ok(reset) => {
                let minutes_ahead = (reset.with_timezone(&Utc) - now).num_seconds() as f64 / 60.0;
                if minutes_ahead < -PAST_RESET_GRACE_MINUTES {
                    findings.push(format!(
                        "{where_}: resetsAt is {:.0}m in the past",
                        -minutes_ahead
                    ));
                }
                // The check the misattributed-reset defect would have failed: a
                // reset further out than the window is long belongs to a
                // different window.
                //
                // Skipped for an implausible length, which is reported on its own
                // below. Deriving the ceiling from a nonsense length would put it
                // beyond any reachable reset time, so the check would pass in
                // silence for the one window whose data is known to be wrong.
                if let Some(length) = window
                    .window_minutes
                    .filter(|length| plausible_window_length(*length))
                {
                    let ceiling = length as f64 * RESET_SLACK_RATIO + RESET_SLACK_MINUTES;
                    if minutes_ahead > ceiling {
                        findings.push(format!(
                            "{where_}: resets in {minutes_ahead:.0}m but the window is only {length}m long"
                        ));
                    }
                }
            }
        }
    }

    // A count is a quantity of things -- requests, messages, tokens -- so a
    // fractional one is not a rounding blemish, it is evidence the number was
    // COMPUTED rather than measured. The wire type is f64 for range, not to
    // permit fractions, and a consumer storing counts as integers rejects the
    // whole response over one such value.
    //
    // This rule exists because the note that used to stand here observed that
    // the agreement check below cannot fire on a derived count, and stopped
    // there. That was the wrong conclusion: an unfalsifiable check is a reason
    // to find a check that DOES bite, not a limitation to document. A live
    // fractional count then reached a consumer and cost it every provider's
    // capacity on the response.
    for (field, value) in [
        ("usedCount", window.used_count),
        ("totalCount", window.total_count),
    ] {
        if let Some(value) = value {
            if value.is_finite() && value.fract() != 0.0 {
                findings.push(format!(
                    "{where_}: {field} {value} is not a whole number, so it was                      derived rather than reported"
                ));
            }
        }
    }

    // Where a provider recovers `used_count` from the percentage and the cap,
    // this comparison returns the reported percentage by construction and
    // cannot fire. It holds for any provider that publishes an absolute count
    // the upstream measured, and catches a producer that computed one of the
    // three from the other two incorrectly.
    if let (Some(used), Some(total)) = (window.used_count, window.total_count) {
        if used > total && !permits_overage {
            findings.push(format!(
                "{where_}: usedCount {used} exceeds totalCount {total}"
            ));
        }
        // Only meaningful against the raw percent: a relaxed window reports an
        // effective zero that the counts are not expected to match.
        let reported = window.raw_used_percent.unwrap_or(percent);
        if total > 0.0 {
            // MiMo preserves the reported counts in overage, but still caps
            // the percent at 100, just like any other window on the wire.
            let numerator = if permits_overage {
                used.min(total)
            } else {
                used
            };
            let implied = numerator / total * 100.0;
            if (implied - reported).abs() > COUNT_PERCENT_TOLERANCE {
                findings.push(format!(
                    "{where_}: counts imply {implied:.1}% but the window reports {reported:.1}%"
                ));
            }
        }
    }
}

/// Check each published breakdown share is a percentage, and return how many
/// shares were examined.
///
/// A share is a category's part of what the window consumed, so it lives in
/// 0..=100 like a used-percent. A consumer multiplies it into `usedPercent` to
/// attribute usage to a surface, so a value outside that range attributes more
/// (or less) than the window has. An absent share is not checked: it means the
/// upstream stated no figure for that category.
fn check_breakdown(where_: &str, window: &RateWindow, findings: &mut Vec<String>) -> usize {
    let Some(breakdown) = window.breakdown.as_ref() else {
        return 0;
    };
    let mut checked = 0;
    for row in &breakdown.rows {
        let Some(share) = row.share_percent else {
            continue;
        };
        checked += 1;
        if !share.is_finite() || !(0.0..=100.0).contains(&share) {
            findings.push(format!(
                "{where_}: breakdown {} sharePercent out of range: {share}",
                row.key
            ));
        }
    }
    checked
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_provider_usage::{Amount, ExtraWindow, Pool, PoolBasis, PoolFunding, Usage};

    fn window(percent: f64) -> RateWindow {
        RateWindow {
            window_kind: None,
            used_percent: percent,
            raw_used_percent: None,
            window_minutes: Some(300),
            resets_at: None,
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: None,
        }
    }

    fn pool(id: &str, remaining: Option<(i64, u8, &str)>, total: Option<(i64, u8, &str)>) -> Pool {
        Pool {
            id: id.to_string(),
            label: id.to_string(),
            funding: PoolFunding::Unknown,
            remaining: remaining.map(|(minor, exponent, unit)| Amount {
                minor,
                exponent,
                unit: unit.to_string(),
            }),
            total: total.map(|(minor, exponent, unit)| Amount {
                minor,
                exponent,
                unit: unit.to_string(),
            }),
            basis: PoolBasis::Reported,
            spendable: None,
            resets_at: None,
            expires_at: None,
            unlimited: None,
        }
    }

    fn entry_with_pools(pools: Vec<Pool>) -> ProviderUsage {
        let mut entry =
            ProviderUsage::healthy("deepseek", Some("acct-A".into()), "api", Usage::default());
        entry.fetched_at = Some(stamped_at());
        entry.spend = Some(pools);
        entry
    }

    /// Two pools sharing an id make a spend policy that names it select
    /// arbitrarily, and the arbitrariness is silent.
    #[test]
    fn duplicate_pool_ids_are_a_finding() {
        let entry = entry_with_pools(vec![
            pool("granted", Some((100, 2, "USD")), None),
            pool("granted", Some((250, 2, "USD")), None),
        ]);
        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("two pools with id 'granted'")),
            "{:?}",
            report.findings
        );
    }

    /// A pool with no id cannot be selected, only summed.
    ///
    /// The worse half of the pair: a duplicate id makes a spend policy pick
    /// arbitrarily between two real pools, while an empty one leaves a pool that
    /// no policy can name at all -- excluded from every selection while still
    /// contributing to any total a consumer adds up. An account then appears to
    /// hold money that "only granted credit" and "only purchased credit" both
    /// decline to touch.
    #[test]
    fn an_empty_pool_id_is_a_finding() {
        let entry = entry_with_pools(vec![pool("   ", Some((100, 2, "USD")), None)]);
        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("pool with an empty id")),
            "{:?}",
            report.findings
        );
    }

    /// A pool holding more than its own ceiling has one wrong figure, and the
    /// checker reports rather than picking which.
    #[test]
    fn remaining_above_total_is_a_finding() {
        let entry = entry_with_pools(vec![pool(
            "credits",
            Some((5_000, 2, "USD")),
            Some((1_000, 2, "USD")),
        )]);
        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));
        assert!(
            report.findings.iter().any(|f| f.contains("more remaining")),
            "{:?}",
            report.findings
        );
    }

    /// Remaining and total in different units do not bound each other, and
    /// converting between them would mean inventing a rate.
    #[test]
    fn a_total_in_other_terms_is_a_finding() {
        let entry = entry_with_pools(vec![pool(
            "credits",
            Some((100, 2, "USD")),
            Some((100, 2, "CNY")),
        )]);
        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("different terms")),
            "{:?}",
            report.findings
        );
    }

    /// An exponent past any real precision scales the figure by a power of ten,
    /// so a consumer ignoring it is wrong by that factor.
    #[test]
    fn an_implausible_exponent_is_a_finding() {
        let entry = entry_with_pools(vec![pool("credits", Some((1, 12, "USD")), None)]);
        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));
        assert!(
            report.findings.iter().any(|f| f.contains("exponent 12")),
            "{:?}",
            report.findings
        );
    }

    /// An amount with no denomination states a quantity of nothing.
    #[test]
    fn an_amount_without_a_unit_is_a_finding() {
        let entry = entry_with_pools(vec![pool("credits", Some((100, 2, "  ")), None)]);
        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));
        assert!(
            report.findings.iter().any(|f| f.contains("no unit")),
            "{:?}",
            report.findings
        );
    }

    /// The control: a well-formed pool set must fire NONE of the rules above.
    ///
    /// Holds a healthy instance of every shape they inspect -- two distinct ids,
    /// a remaining below its total in matching terms, an ordinary exponent, and
    /// a stated unit -- so an over-wide rule cannot pass by examining nothing.
    #[test]
    fn a_well_formed_pool_set_is_silent() {
        let entry = entry_with_pools(vec![
            pool(
                "granted_balance",
                Some((0, 2, "CNY")),
                Some((1_000, 2, "CNY")),
            ),
            pool("topped_up_balance", Some((2_402, 2, "CNY")), None),
        ]);
        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));
        assert!(
            report.findings.is_empty(),
            "a well-formed pool set must be silent: {:?}",
            report.findings
        );
    }

    /// A pool's stated reset must parse as RFC 3339, and the rule counts what it
    /// examined so a sweep of pools stating no reset shows it never ran.
    #[test]
    fn an_unparseable_pool_reset_is_a_finding() {
        let mut bad = pool("individual_limit", Some((7_495, 1, "credit")), None);
        bad.resets_at = Some("October 1st".to_string());
        let report = check_entries(&[entry_with_pools(vec![bad])], at("2026-07-28T10:00:00Z"));
        assert_eq!(report.pool_resets_checked, 1);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("unparseable resetsAt: October 1st")),
            "{:?}",
            report.findings
        );

        let mut good = pool("individual_limit", Some((7_495, 1, "credit")), None);
        good.resets_at = Some("2026-10-01T00:00:00Z".to_string());
        let unstated = pool("credits", Some((2_402, 2, "credit")), None);
        let report = check_entries(
            &[entry_with_pools(vec![good, unstated])],
            at("2026-07-28T10:00:00Z"),
        );
        assert_eq!(
            report.pool_resets_checked, 1,
            "a pool without a reset states nothing and is not examined"
        );
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    /// A provider selling only credit publishes no window, and that is healthy.
    ///
    /// The shape rules above exist to catch an entry that occupies a row and
    /// states nothing. A pool is a statement -- it says what the account can
    /// still spend -- so an entry whose whole answer is a balance must pass,
    /// even though it has no usage and no error.
    ///
    /// Without this the first balance-only provider would be reported as
    /// malformed by our own checker on every run, which is how a real signal
    /// gets trained away.
    #[test]
    fn an_entry_whose_only_answer_is_a_pool_is_not_a_finding() {
        let mut entry = ProviderUsage::degraded("deepseek", "placeholder");
        entry.error = None;
        entry.error_class = None;
        entry.spend = Some(vec![Pool {
            id: "granted_balance".to_string(),
            label: "Granted".to_string(),
            funding: PoolFunding::Granted,
            remaining: Some(Amount {
                minor: 1000,
                exponent: 2,
                unit: "CNY".to_string(),
            }),
            total: None,
            basis: PoolBasis::Reported,
            spendable: None,
            resets_at: None,
            expires_at: None,
            unlimited: None,
        }]);

        entry.fetched_at = Some(stamped_at());
        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));
        assert!(
            report.findings.is_empty(),
            "a balance-only entry must not be a finding: {:?}",
            report.findings
        );
    }

    /// An EMPTY pool list states nothing, and must still be a finding.
    ///
    /// The distinction is the same one this wire draws everywhere else: absent
    /// means the producer has nothing to say, empty means it looked and found
    /// none. An entry carrying neither usage, nor error, nor any actual pool
    /// leaves exactly the hole the rule exists to catch -- so tolerating pools
    /// must not become tolerating the field.
    #[test]
    fn an_empty_pool_list_does_not_rescue_an_empty_entry() {
        let mut entry = ProviderUsage::degraded("deepseek", "placeholder");
        entry.error = None;
        entry.error_class = None;
        entry.spend = Some(Vec::new());

        entry.fetched_at = Some(stamped_at());
        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("neither usage nor error")),
            "an empty pool list must not count as a statement: {:?}",
            report.findings
        );
    }

    /// The checker's walk must reach every window the decision paths reach.
    ///
    /// `windows_of` here and `model::windows` are separate implementations of
    /// one rule: the first names windows for a report, the second feeds the
    /// at-wall test that spends a banked credit and the transform that rewrites
    /// what consumers pace on. Nothing but this keeps them in step.
    ///
    /// A disagreement is invisible in the direction that matters. If this walk
    /// reaches fewer windows, the checker examines a smaller denominator than
    /// exists and reports a clean sweep over the part it happened to look at --
    /// the windows it skipped are exactly the ones no check ever runs against.
    #[test]
    fn the_checker_walks_the_same_windows_as_the_decision_paths() {
        // Every shape at once: a hole between slots, an extra window, and an
        // extra entry naming a limit whose figure could not be read.
        let usage = Usage {
            unmetered_pools: None,
            primary: Some(window(10.0)),
            secondary: None,
            tertiary: Some(window(99.0)),
            extra_rate_windows: Some(vec![
                ExtraWindow {
                    title: Some("named".into()),
                    id: None,
                    window: Some(window(50.0)),
                },
                ExtraWindow {
                    title: Some("unreadable".into()),
                    id: None,
                    window: None,
                },
            ]),
        };
        let mut published =
            ProviderUsage::healthy("codex", Some("acct".into()), "oauth", usage.clone());
        published.fetched_at = Some(stamped_at());

        let checker: Vec<f64> = windows_of(&published)
            .into_iter()
            .map(|(_, window)| window.used_percent)
            .collect();
        let decisions: Vec<f64> = crate::model::windows(&usage)
            .map(|window| window.used_percent)
            .collect();

        assert_eq!(checker, decisions);
        // Not vacuous: both must actually span the hole and the unreadable
        // extra, rather than agreeing on a truncated list.
        assert_eq!(checker, vec![10.0, 99.0, 50.0]);
    }

    /// A published entry, stamped the way the module stamps one.
    ///
    /// `fetched_at` is set because every entry carrying usage has it in
    /// production: a slot serving a window has succeeded at least once. A
    /// fixture without it would model a state the module cannot emit, and would
    /// have quietly disabled the timestamp checks for every test built on it.
    fn entry(window: RateWindow) -> ProviderUsage {
        let mut entry = ProviderUsage::healthy(
            "codex",
            Some("acct".into()),
            "oauth",
            Usage {
                primary: Some(window),
                ..Usage::default()
            },
        );
        entry.fetched_at = Some(stamped_at());
        // A relaxed window carries the credit inventory that bought it, because
        // production cannot emit one without the other: the path that marks a slot
        // relax-eligible attaches the inventory, and the path with no inventory
        // returns before eligibility is set. Attaching it HERE rather than in each
        // relaxation test keeps the fixture reachable by construction -- a helper
        // that can build an impossible entry makes every test written on it a test
        // of a state the program never reaches.
        if crate::model::windows(entry.usage.as_ref().expect("a healthy entry has usage"))
            .any(|window| window.raw_used_percent.is_some())
        {
            entry.saved_resets = Some(cortexkit_provider_usage::SavedResets {
                available_count: 1,
                soonest_expires_at: None,
                credits: Vec::new(),
                kinds: Vec::new(),
            });
        }
        entry
    }

    /// A plausible last-success time, anchored to the clock the tests drive.
    ///
    /// The checks take an explicit `now` so they can be tested against fixed
    /// timestamps; a fixture reading the real clock instead would sit days from
    /// that instant and fail for a reason that has nothing to do with the test.
    fn stamped_at() -> String {
        (at(FIXTURE_NOW) - chrono::Duration::minutes(2)).to_rfc3339()
    }

    /// The instant the fixtures are built around. Tests that care about a
    /// different clock pass their own to `check_entries`.
    const FIXTURE_NOW: &str = "2026-07-28T10:00:00Z";

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&Utc)
    }

    /// The checks must pass a plausible window, or every other assertion here
    /// could be satisfied by a checker that rejects everything.
    #[test]
    fn a_coherent_window_produces_no_findings() {
        let mut w = window(40.0);
        w.resets_at = Some("2026-07-28T13:00:00Z".into());
        w.used_count = Some(400.0);
        w.total_count = Some(1000.0);

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert_eq!(report.findings, Vec::<String>::new());
        // The denominator matters as much as the verdict: this must be a clean
        // result *from having checked*, not from having skipped.
        assert_eq!(report.windows_checked, 1);
        assert!(!report.examined_nothing());
    }

    #[test]
    fn window_kind_vocabulary_rejects_typos() {
        for kind in ["weeky", "fortnightly", "", "MONTHLY"] {
            let mut w = window(40.0);
            w.window_kind = Some(kind.to_string());
            let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));
            assert_eq!(report.findings.len(), 1, "{kind}: {:?}", report.findings);
            assert!(report.findings[0].contains("windowKind"));
        }
    }

    #[test]
    fn window_kind_vocabulary_accepts_named_and_unnamed_windows() {
        for kind in [
            None,
            Some("hourly"),
            Some("five_hour"),
            Some("daily"),
            Some("weekly"),
            Some("monthly"),
        ] {
            let mut w = window(40.0);
            w.window_kind = kind.map(str::to_string);
            let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));
            assert!(
                report.findings.is_empty(),
                "{kind:?}: {:?}",
                report.findings
            );
            assert_eq!(report.windows_checked, 1);
        }
    }

    /// The defect this whole checker exists for: a reset that belongs to a
    /// different, longer window. It is well-formed and parses; only its
    /// relationship to the window's own length gives it away.
    /// A length that is not a duration is reported in its own right.
    ///
    /// Some providers derive this from an upstream number through a conversion
    /// that saturates rather than failing, so a nonsense value arrives looking
    /// like an ordinary length.
    #[test]
    fn a_window_length_that_is_not_a_duration_is_reported() {
        for length in [0, -300, i64::MAX, 400 * 24 * 60] {
            let mut w = window(50.0);
            w.window_minutes = Some(length);

            let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.contains("not a plausible duration")),
                "length {length} produced {:?}",
                report.findings
            );
        }
    }

    /// Real cadences are not reported, including the longest one served.
    ///
    /// Without this, a check that rejected everything would pass the test above
    /// while making every window a finding.
    #[test]
    fn ordinary_window_lengths_are_not_reported() {
        for length in [1, 300, 10080, 43200, MAX_WINDOW_MINUTES] {
            let mut w = window(50.0);
            w.window_minutes = Some(length);

            let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

            assert_eq!(
                report.findings,
                Vec::<String>::new(),
                "length {length} was reported"
            );
        }
    }

    /// An implausible length is reported once, not twice.
    ///
    /// The reset ceiling is derived from the window's own length, so a negative
    /// length yields a negative ceiling and every reset looks too far out. That
    /// second finding is arithmetic on a value already known to be broken, and
    /// it invites reading the reset as the problem when the length is.
    ///
    /// This is the whole of what skipping the ceiling buys. A huge length hides
    /// the reset check instead of tripping it -- the ceiling lands beyond any
    /// reachable time -- and no filter can recover a check whose bound is
    /// nonsense. Reporting the length itself is what covers that case.
    #[test]
    fn an_implausible_length_is_reported_once_without_a_derived_finding() {
        let mut w = window(50.0);
        w.window_minutes = Some(-300);
        w.resets_at = Some("2026-07-30T10:00:00Z".into());

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0].contains("not a plausible duration"),
            "{}",
            report.findings[0]
        );
    }

    #[test]
    fn a_reset_further_out_than_the_window_is_long_is_reported() {
        let mut w = window(50.0);
        w.window_minutes = Some(300);
        w.resets_at = Some("2026-07-29T22:00:00Z".into());

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0].contains("but the window is only 300m long"),
            "{}",
            report.findings[0]
        );
    }

    /// A reset that has already passed means the producer stopped refreshing.
    ///
    /// Every window this module publishes is rebuilt from a fetch, so a reset
    /// timestamp in the past cannot survive a successful one. Seeing it means
    /// the entry is older than it looks and a consumer pacing against that
    /// window believes it is about to be replenished when nothing is coming.
    ///
    /// A grace period covers ordinary clock skew between this host and the
    /// provider, so only a reset well past its due time is reported.
    #[test]
    fn a_reset_already_in_the_past_is_reported() {
        let mut w = window(50.0);
        w.window_minutes = Some(300);
        w.resets_at = Some("2026-07-28T08:00:00Z".into());

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0].contains("in the past"),
            "{}",
            report.findings[0]
        );
    }

    /// Skew smaller than the grace period is not a finding.
    ///
    /// Without this the test above would pass against a rule that reports every
    /// reset at or before the current instant, which would fire constantly on a
    /// host whose clock runs slightly ahead of a provider's.
    #[test]
    fn a_reset_barely_in_the_past_is_tolerated_as_clock_skew() {
        let mut w = window(50.0);
        w.window_minutes = Some(300);
        w.resets_at = Some("2026-07-28T09:59:00Z".into());

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    #[test]
    fn mimo_primary_can_report_exact_overage_but_the_other_bounds_hold() {
        let mut overage = window(100.0);
        overage.used_count = Some(120.0);
        overage.total_count = Some(100.0);
        let now = at("2026-07-28T10:00:00Z");
        let mut mimo = entry(overage.clone());
        mimo.provider = "mimo".to_string();
        let report = check_entries(&[mimo.clone()], now);
        assert!(report.findings.is_empty(), "{:?}", report.findings);

        let report = check_entries(&[entry(overage.clone())], now);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.contains("usedCount 120 exceeds totalCount 100")));

        let usage = mimo.usage.as_mut().unwrap();
        usage.secondary = Some(overage);
        usage.primary.as_mut().unwrap().raw_used_percent = Some(120.0);
        let report = check_entries(&[mimo], now);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.contains("secondary: usedCount 120 exceeds totalCount 100")));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.contains("rawUsedPercent out of range")));
    }

    /// Except where a provider reports overage, a used count cannot exceed its total.
    ///
    /// The two counts come from the same upstream payload, so one exceeding the
    /// other means they were read from fields that do not describe the same
    /// allowance -- a normalizer pairing a lifetime total with a windowed count,
    /// say. The percent beside them can look entirely ordinary, which is why
    /// this is checked separately rather than inferred from the percent.
    #[test]
    fn a_used_count_above_the_total_is_reported() {
        // The counts exceed the total by a hair, and the percent agrees with
        // them. A larger overrun would also trip the counts-versus-percent rule
        // beside this one, and the test would then pass whether or not this
        // rule exists -- so the fixture is chosen to leave this rule as the only
        // explanation for a finding.
        let mut w = window(100.0);
        w.used_count = Some(10_001.0);
        w.total_count = Some(10_000.0);

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0].contains("usedCount 10001 exceeds totalCount 10000"),
            "{}",
            report.findings[0]
        );
    }

    /// A fractional count is reported, because it proves the number was derived.
    ///
    /// The fixture is the live value that caused this rule to exist: qwen-cloud
    /// published 45.052361473854994% against a 40000 cap and multiplied the two,
    /// and a consumer storing counts as integers rejected the entire response --
    /// every provider's capacity, over one provider's arithmetic.
    /// An inverted or equal staleness pair is reported.
    ///
    /// `since` is when the refresh started failing and `fetchedAt` is when the
    /// served reading was obtained, so the failure begins after the read. The
    /// gap between them is the blind duration a consumer computes, and an
    /// inverted pair yields a negative one while an equal pair yields zero --
    /// which reads as "failing for no time at all" rather than as a fault.
    #[test]
    fn a_staleness_disclosure_that_precedes_its_reading_is_reported() {
        let stale_at = |since: &str| {
            let mut e = entry(window(10.0));
            e.fetched_at = Some(stamped_at());
            e.stale = Some(cortexkit_provider_usage::Stale {
                since: since.to_string(),
                class: Some("upstream_failed".into()),
            });
            e
        };

        let fetched = DateTime::parse_from_rfc3339(&stamped_at())
            .expect("the fixture stamp parses")
            .with_timezone(&Utc);

        let before = stale_at(&(fetched - chrono::Duration::seconds(30)).to_rfc3339());
        let report = check_entries(&[before], at(FIXTURE_NOW));
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(report.findings[0].contains("not after fetchedAt"));

        // Equal is refused too: the read completed and the next attempt failed,
        // which are different moments however coarse the clock.
        let same = stale_at(&fetched.to_rfc3339());
        assert_eq!(
            check_entries(&[same], at(FIXTURE_NOW)).findings.len(),
            1,
            "an equal pair publishes a zero blind duration"
        );

        // Must not fire on the ordinary shape, or every preserved reading on the
        // wire becomes a finding.
        let after = stale_at(&(fetched + chrono::Duration::seconds(60)).to_rfc3339());
        assert!(
            check_entries(&[after], at(FIXTURE_NOW)).findings.is_empty(),
            "a disclosure after its reading is the normal case"
        );

        // And an unparseable since is reported rather than skipped: a
        // comparison with nothing to compare against must not pass by default.
        let unparseable = stale_at("not-a-timestamp");
        let bad = check_entries(&[unparseable], at(FIXTURE_NOW));
        assert_eq!(bad.findings.len(), 1);
        assert!(bad.findings[0].contains("unparseable"));
    }

    /// Each pool rule reports the population it actually examined.
    ///
    /// A pool count is an honest denominator only for the rules with no
    /// precondition — duplicate and empty ids run on every pool. The amount
    /// rules need an amount present, and the bound rule needs BOTH a remaining
    /// and a total on one pool, so a provider publishing only a balance walks
    /// past it entirely.
    ///
    /// That is the live state rather than a hypothetical: the only provider
    /// here publishing pools states a remaining balance and no total, so the
    /// bound rule has never evaluated on real data while the pool count read as
    /// coverage for all six rules.
    #[test]
    fn each_pool_rule_reports_the_population_it_examined() {
        let mut balance_only = entry(window(10.0));
        balance_only.spend = Some(vec![pool("granted", Some((500, 2, "USD")), None)]);

        let report = check_entries(&[balance_only], at(FIXTURE_NOW));
        assert_eq!(report.pools_checked, 1);
        assert_eq!(
            report.pool_amounts_checked, 1,
            "the remaining amount is checked"
        );
        assert_eq!(
            report.pool_comparisons, 0,
            "a pool with no total cannot reach the bound rule, and must say so"
        );

        // A pool carrying both reaches it, or the zero above would be
        // indistinguishable from a counter that never increments.
        let mut bounded = entry(window(10.0));
        bounded.spend = Some(vec![pool(
            "granted",
            Some((500, 2, "USD")),
            Some((1000, 2, "USD")),
        )]);

        let bounded_report = check_entries(&[bounded], at(FIXTURE_NOW));
        assert_eq!(
            bounded_report.pool_amounts_checked, 2,
            "remaining and total"
        );
        assert_eq!(
            bounded_report.pool_comparisons, 1,
            "both amounts present means the bound rule ran"
        );
        assert!(bounded_report.findings.is_empty());

        // Pools are counted across entries, and an entry without pools adds
        // none: windows and pools are independent populations, and most
        // providers publish no pools at all.
        let mut with_pools = entry(window(10.0));
        with_pools.spend = Some(vec![
            pool("granted", Some((500, 2, "USD")), None),
            pool("purchased", Some((250, 2, "USD")), None),
        ]);
        let report = check_entries(&[with_pools, entry(window(10.0))], at(FIXTURE_NOW));
        assert_eq!(
            report.pools_checked, 2,
            "both pools of the one entry that has them must be counted"
        );

        // Zero is reported rather than hidden: a run that examined no pool must
        // be visibly different from one with them, and is still a clean run.
        let none = check_entries(&[entry(window(10.0))], at(FIXTURE_NOW));
        assert_eq!(none.pools_checked, 0);
        assert!(none.findings.is_empty());
    }

    /// A count that is not a whole number is reported, in either field: a cap is
    /// as much a count as the consumption is, and a rule written for one field
    /// is exactly how the other goes unchecked.
    #[test]
    fn a_count_that_is_not_a_whole_number_is_reported() {
        for (percent, used, total, field, only_finding) in [
            (
                45.052_361_473_854_994,
                18_020.944_589_542,
                40_000.0,
                "usedCount",
                true,
            ),
            (10.0, 100.0, 1_000.5, "totalCount", false),
        ] {
            let mut w = window(percent);
            w.used_count = Some(used);
            w.total_count = Some(total);

            let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

            if only_finding {
                assert_eq!(report.findings.len(), 1, "{field}: {:?}", report.findings);
            }
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.contains(field) && f.contains("not a whole number")),
                "{field}: {:?}",
                report.findings
            );
        }
    }

    /// Whole-number counts are silent.
    ///
    /// The must-not-fire control, carrying a healthy instance of the exact shape
    /// the rule inspects: both count fields present and integral, with a
    /// percentage that agrees with them.
    #[test]
    fn whole_number_counts_are_not_reported() {
        let mut w = window(45.0);
        w.used_count = Some(18_000.0);
        w.total_count = Some(40_000.0);

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.contains("not a whole number")),
            "{:?}",
            report.findings
        );
    }

    /// Counts that fill the allowance exactly are not a finding.
    ///
    /// An exhausted window reports its used count equal to its total, and
    /// reporting that would fire on every provider that runs out.
    #[test]
    fn a_used_count_equal_to_the_total_is_not_reported() {
        let mut w = window(100.0);
        w.used_count = Some(10_000.0);
        w.total_count = Some(10_000.0);

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    #[test]
    fn an_out_of_range_percent_is_reported_at_both_ends() {
        for bad in [-1.0, 101.0, f64::NAN] {
            let report = check_entries(&[entry(window(bad))], at("2026-07-28T10:00:00Z"));
            assert!(
                report.findings.iter().any(|f| f.contains("usedPercent")),
                "{bad} accepted"
            );
        }
    }

    fn with_shares(shares: &[Option<f64>]) -> RateWindow {
        let mut w = window(40.0);
        w.breakdown = Some(cortexkit_provider_usage::UsageBreakdown {
            as_of: None,
            window_started_at: None,
            rows: shares
                .iter()
                .enumerate()
                .map(|(index, share)| cortexkit_provider_usage::BreakdownRow {
                    key: format!("surface{index}"),
                    share_percent: *share,
                })
                .collect(),
        });
        w
    }

    /// A breakdown share outside 0..=100 is a finding, at both ends and for a
    /// non-finite value. The window's own percent is in range so the finding has
    /// exactly one cause.
    #[test]
    fn an_out_of_range_share_percent_is_reported() {
        for bad in [-1.0, 100.5, f64::NAN, f64::INFINITY] {
            let report = check_entries(
                &[entry(with_shares(&[Some(50.0), Some(bad)]))],
                at(FIXTURE_NOW),
            );
            assert_eq!(
                report.findings,
                vec![format!(
                    "codex/acct/primary: breakdown surface1 sharePercent out of range: {bad}"
                )],
                "{bad} accepted"
            );
            assert_eq!(report.shares_checked, 2);
        }
    }

    /// The paired silent case: shares at both edges of the range and an absent
    /// share stay quiet, and the count shows the rule examined the stated ones.
    #[test]
    fn in_range_and_absent_share_percents_are_not_reported() {
        let report = check_entries(
            &[entry(with_shares(&[
                Some(100.0),
                Some(0.0),
                Some(37.5),
                None,
            ]))],
            at(FIXTURE_NOW),
        );
        assert_eq!(report.findings, Vec::<String>::new());
        assert_eq!(report.shares_checked, 3);
        assert_eq!(report.windows_checked, 1);
    }

    /// `rawUsedPercent` needs its own bound, and its own test.
    ///
    /// It is a separate field with a separate source: where `usedPercent` can be
    /// zeroed by the read-time relaxation, this carries the figure the provider
    /// actually reported, so a consumer showing a user their real standing reads
    /// this one. A rule guarding the neighbouring field says nothing about it.
    ///
    /// The bad value is paired with an in-range `usedPercent` so the finding has
    /// exactly one cause: a fixture with both out of range would pass while this
    /// rule did nothing.
    #[test]
    fn an_out_of_range_raw_percent_is_reported_at_both_ends() {
        for bad in [-1.0, 101.0, f64::NAN] {
            let mut w = window(40.0);
            w.raw_used_percent = Some(bad);

            let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

            assert_eq!(
                report.findings,
                vec![format!(
                    "codex/acct/primary: rawUsedPercent out of range: {bad}"
                )],
                "{bad} accepted"
            );
        }
    }

    /// A reset timestamp that will not parse is a finding.
    ///
    /// Around a dozen providers carry the upstream's own reset string through
    /// rather than formatting one from an epoch, so this is the field most
    /// exposed to an upstream changing shape. A consumer parses it to decide
    /// when capacity returns; one that cannot be parsed is either dropped or
    /// treated as absent, and both readings are wrong in the same direction as
    /// a missing window.
    ///
    /// This rule sits in a `match` arm rather than behind an `if`, which is why
    /// it wants an explicit test: a mechanical sweep that mutates conditions
    /// skips it, and a skipped rule reads exactly like a covered one in the
    /// sweep's output.
    #[test]
    fn an_unparseable_reset_is_reported() {
        let mut w = window(40.0);
        w.resets_at = Some("not-a-timestamp".to_string());

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert_eq!(
            report.findings,
            vec!["codex/acct/primary: resetsAt is unparseable: not-a-timestamp".to_string()]
        );
    }

    /// The paired silent case: a well-formed reset must stay quiet.
    ///
    /// Without it, a version reporting every reset as unparseable passes, since
    /// the neighbouring rules on this field only run once parsing has succeeded.
    #[test]
    fn a_parseable_reset_is_not_reported() {
        let mut w = window(40.0);
        w.resets_at = Some("2026-07-28T12:00:00Z".to_string());

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert_eq!(report.findings, Vec::<String>::new());
        // Not vacuous: the window was examined, so the silence is the rule
        // declining to fire rather than the sweep skipping it.
        assert_eq!(report.windows_checked, 1);
    }

    /// The paired silent case, carrying a HEALTHY `rawUsedPercent`.
    ///
    /// Without a healthy instance of the field the rule inspects, an over-wide
    /// version -- one firing whenever the field is present at all -- passes
    /// every other test in this file, since no other fixture sets it.
    ///
    /// The value is deliberately not equal to `usedPercent`: this field exists
    /// precisely because the two differ when a relaxation is in effect, and a
    /// fixture where they agree would also pass a rule that compared them.
    #[test]
    fn a_raw_percent_inside_the_range_is_not_reported() {
        let mut w = window(0.0);
        w.raw_used_percent = Some(58.0);

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert_eq!(report.findings, Vec::<String>::new());
        // Not vacuous: the window really was examined, so the silence is the
        // rule declining to fire rather than the sweep skipping it.
        assert_eq!(report.windows_checked, 1);
    }

    #[test]
    fn counts_disagreeing_with_the_percent_are_reported() {
        let mut w = window(40.0);
        w.used_count = Some(900.0);
        w.total_count = Some(1000.0);

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert!(
            report.findings.iter().any(|f| f.contains("counts imply")),
            "{:?}",
            report.findings
        );
    }

    /// A relaxed window reports an effective zero beside the provider's real
    /// percent, and the counts describe the real one. Comparing them against the
    /// effective zero would report every banked-reset account as inconsistent.
    #[test]
    fn a_relaxed_window_is_checked_against_its_raw_percent() {
        let mut w = window(0.0);
        w.raw_used_percent = Some(70.0);
        w.used_count = Some(700.0);
        w.total_count = Some(1000.0);

        let report = check_entries(&[entry(w)], at("2026-07-28T10:00:00Z"));

        assert_eq!(report.findings, Vec::<String>::new());
    }

    /// A relaxed reading with no credit inventory behind it is reported.
    ///
    /// `rawUsedPercent` exists only because this module zeroed a real percent
    /// against a banked reset credit, so it is a CLAIM ABOUT CREDITS and
    /// `savedResets` is where that claim is evidenced. A consumer meeting a zeroed
    /// percent with nothing behind it routes work to an account that is actually
    /// 70% spent.
    ///
    /// The producer cannot currently emit this: every path that marks a slot
    /// relax-eligible attaches the inventory on the adjacent line, and the path
    /// without an inventory returns before eligibility is set. That is the reason
    /// to check it rather than a reason not to -- an invariant held by construction
    /// is held by whatever the next refactor does to those two lines, and nothing
    /// else would notice them parting.
    #[test]
    fn a_relaxed_window_without_its_credits_is_reported() {
        let mut w = window(0.0);
        w.raw_used_percent = Some(70.0);
        let mut e = entry(w);
        // The helper attaches the inventory for exactly this shape, so strip it:
        // the point of this test is the state the producer must never reach.
        e.saved_resets = None;

        let report = check_entries(&[e], at(FIXTURE_NOW));

        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0].contains("no savedResets"),
            "{:?}",
            report.findings
        );
    }

    /// A degraded entry has no windows, so a sweep over nothing but degraded
    /// entries must report that it examined nothing rather than that it agreed.
    #[test]
    fn an_all_degraded_array_reports_that_nothing_was_examined() {
        let report = check_entries(
            &[ProviderUsage::degraded(
                "codex",
                "no session: not configured",
            )],
            at("2026-07-28T10:00:00Z"),
        );

        assert!(report.examined_nothing());
        assert_eq!(report.degraded, 1);
        assert_eq!(report.findings, Vec::<String>::new());
        // The cross-entry checks do not need a window, so they still ran.
        assert_eq!(report.providers_compared, 1);
    }

    /// An entry can lose every window it had and still look like a reading.
    ///
    /// The percent is the load-bearing field, so a window carrying one that
    /// cannot be published is dropped. Drop them all and what remains is a
    /// `usage` object with nothing in it: not a failure, not an absence, and
    /// indistinguishable from a successful fetch of an account with no limits.
    ///
    /// It has to be caught here because it is worse than an absent entry. A
    /// consumer reducing an account to its most constrained window gets a
    /// smaller answer from whichever accounts survived -- and if this was the
    /// only account of its provider, another account's standing is reported as
    /// this one's.
    #[test]
    fn a_usage_object_with_no_window_is_a_finding() {
        let mut entry =
            ProviderUsage::healthy("claude", Some("acct-A".into()), "vault", Usage::default());
        entry.fetched_at = Some(stamped_at());

        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));

        assert_eq!(
            report.findings,
            vec![
                "claude/acct-A: carries a usage object with no window, which reads as a reading and states nothing"
                    .to_string()
            ]
        );
    }

    /// An extra window whose percent was dropped leaves its NAME published with
    /// nothing behind it.
    ///
    /// This survives the empty-usage rule whenever a sibling window remains, so
    /// it needs its own check. The consequence is worse than a missing entry: a
    /// consumer keying on that id finds a pool that exists and is unmeasured,
    /// rather than one whose figure could not be published — and for the
    /// providers whose real limits live in extras rather than slots, it is a
    /// whole pool silently absent from anything summing them.
    #[test]
    fn an_extra_window_with_nothing_behind_it_is_a_finding() {
        let mut entry = ProviderUsage::healthy(
            "antigravity",
            Some("acct-A".into()),
            "vault",
            Usage {
                primary: Some(window(10.0)),
                extra_rate_windows: Some(vec![ExtraWindow {
                    id: Some("claude-and-gpt-weekly".into()),
                    title: Some("Claude and GPT models".into()),
                    window: None,
                }]),
                ..Usage::default()
            },
        );
        entry.fetched_at = Some(stamped_at());

        let report = check_entries(&[entry], at("2026-07-28T10:00:00Z"));

        assert_eq!(
            report.findings,
            vec![
                "antigravity/acct-A: extra window \"claude-and-gpt-weekly\" is published with no window behind it"
                    .to_string()
            ]
        );
        // Not vacuous: the sibling slot really is intact, so the entry passed the
        // empty-usage rule and this finding came from the extras check alone.
        assert_eq!(report.windows_checked, 1);
    }

    /// The paired must-not-fire case: the two shapes that legitimately carry no
    /// window must stay silent, or the rule above becomes noise and is ignored.
    ///
    /// A degraded entry has no `usage` at all -- it states a failure instead --
    /// and an entry with a real window is the ordinary case.
    #[test]
    fn an_entry_that_states_a_failure_or_carries_a_window_is_not_a_finding() {
        let degraded = ProviderUsage::degraded("codex", "no session: not configured");

        let mut healthy = ProviderUsage::healthy(
            "claude",
            Some("acct-B".into()),
            "vault",
            Usage {
                primary: Some(window(10.0)),
                // An intact extra window, because the extras rule is the one
                // most easily written too wide: a version firing on every extra
                // rather than only on an empty one passes every test that has no
                // healthy extra in it, and is caught by nothing until it floods
                // a live run.
                extra_rate_windows: Some(vec![ExtraWindow {
                    id: Some("gemini-weekly".into()),
                    title: Some("Gemini Models".into()),
                    window: Some(window(22.0)),
                }]),
                ..Usage::default()
            },
        );
        healthy.fetched_at = Some(stamped_at());

        let report = check_entries(&[degraded, healthy], at("2026-07-28T10:00:00Z"));

        assert_eq!(report.findings, Vec::<String>::new());
        // Not vacuous: both the slot and the extra were really examined, so the
        // silence is the rules declining to fire rather than the sweep skipping
        // the array.
        assert_eq!(report.windows_checked, 2);
    }

    /// Two accounts of one provider sharing a display email is reported.
    ///
    /// `account` is a verified id and `accountInfo` is unverified display text.
    /// Their independence is deliberate -- a consumer keys on one and shows the
    /// other -- and it is exactly what lets them CROSS: an email resolved from one
    /// credential and attached to another's usage renders a row wrong in the one
    /// field a human reads, while every id-keyed check downstream stays green.
    ///
    /// This is not hypothetical here. Twice in one day a lane answered about one
    /// of two handles while I believed it spoke for both, and both times the
    /// discriminating field was already in output I had quoted myself.
    #[test]
    fn two_accounts_of_one_provider_sharing_a_display_email_are_reported() {
        let mut first = labelled("claude", "acct-1");
        first.account_info = Some(cortexkit_provider_usage::AccountInfo {
            email: Some("someone@example.test".into()),
            org_name: None,
            plan_type: None,
            subscription_renews_at: None,
            subscription_ends_at: None,
        });
        let mut second = labelled("claude", "acct-2");
        second.account_info = first.account_info.clone();

        let report = check_entries(&[first, second], at(FIXTURE_NOW));

        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0].contains("another's usage"),
            "{:?}",
            report.findings
        );
    }

    /// One Claude login in two organizations is two accounts,
    /// `<login>:<organization>`, both showing the login's email: not a finding.
    /// Two different logins showing one email still are, as is the same
    /// colon shape on a provider other than Claude.
    #[test]
    fn organizations_of_one_claude_login_may_share_its_email() {
        let info = Some(cortexkit_provider_usage::AccountInfo {
            email: Some("someone@example.test".into()),
            org_name: None,
            plan_type: None,
            subscription_renews_at: None,
            subscription_ends_at: None,
        });
        let entry = |provider: &str, account: &str| {
            let mut entry = labelled(provider, account);
            entry.account_info = info.clone();
            entry
        };

        let same_login = check_entries(
            &[
                entry("claude", "login-1:org-1"),
                entry("claude", "login-1:org-2"),
            ],
            at(FIXTURE_NOW),
        );
        assert_eq!(same_login.findings, Vec::<String>::new());

        let other_login = check_entries(
            &[
                entry("claude", "login-1:org-1"),
                entry("claude", "login-2:org-1"),
            ],
            at(FIXTURE_NOW),
        );
        assert_eq!(other_login.findings.len(), 1, "{:?}", other_login.findings);

        let not_claude = check_entries(
            &[
                entry("codex", "login-1:org-1"),
                entry("codex", "login-1:org-2"),
            ],
            at(FIXTURE_NOW),
        );
        assert_eq!(not_claude.findings.len(), 1, "{:?}", not_claude.findings);
    }

    /// One person's email across DIFFERENT providers is not a finding.
    ///
    /// The load-bearing control, and the reason the rule is scoped per provider:
    /// the same human legitimately holds accounts on several products, and this is
    /// the live shape on this host rather than an invented one --
    /// One person's Codex and Claude logins often have the same email. A fleet-wide uniqueness rule would fire on every such host, and a
    /// checker with a permanent finding stops being read.
    #[test]
    fn one_email_across_two_providers_is_not_a_finding() {
        let info = Some(cortexkit_provider_usage::AccountInfo {
            email: Some("someone@example.test".into()),
            org_name: None,
            plan_type: None,
            subscription_renews_at: None,
            subscription_ends_at: None,
        });
        let mut codex = labelled("codex", "acct-1");
        codex.account_info = info.clone();
        let mut claude = labelled("claude", "acct-2");
        claude.account_info = info;

        let report = check_entries(&[codex, claude], at(FIXTURE_NOW));

        assert_eq!(report.findings, Vec::<String>::new());
    }

    fn labelled(provider: &str, account: &str) -> ProviderUsage {
        let mut entry = ProviderUsage::healthy(
            provider,
            Some(account.into()),
            "vault",
            Usage {
                primary: Some(window(10.0)),
                ..Usage::default()
            },
        );
        entry.fetched_at = Some(stamped_at());
        entry
    }

    fn unlabelled(provider: &str) -> ProviderUsage {
        let mut entry = ProviderUsage::healthy(
            provider,
            None,
            "oauth",
            Usage {
                primary: Some(window(10.0)),
                ..Usage::default()
            },
        );
        entry.fetched_at = Some(stamped_at());
        entry
    }

    /// Several labelled accounts under one provider is the normal multi-account
    /// shape and must not be reported — otherwise the checks below could pass by
    /// flagging every provider that has more than one entry.
    #[test]
    fn sibling_entries_with_distinct_accounts_produce_no_findings() {
        let report = check_entries(
            &[labelled("claude", "acct-a"), labelled("claude", "acct-b")],
            at("2026-07-28T10:00:00Z"),
        );

        assert_eq!(report.findings, Vec::<String>::new());
        assert_eq!(report.providers_compared, 1);
        assert_eq!(report.windows_checked, 2);
    }

    /// Two unlabelled entries cannot be told apart by a consumer keying on
    /// (provider, account), so it has no basis for preferring either.
    #[test]
    fn two_unlabelled_entries_for_one_provider_are_reported() {
        let report = check_entries(
            &[unlabelled("grok"), unlabelled("grok")],
            at("2026-07-28T10:00:00Z"),
        );

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("2 unlabelled entries")),
            "{:?}",
            report.findings
        );
    }

    /// A DEGRADED unlabelled entry beside labelled siblings is correct, not a finding.
    ///
    /// LIVE SHAPE, 2026-08-16: `claude` served two labelled accounts while a third
    /// handle needed re-authentication and published its own degraded row. The
    /// producer does that deliberately -- collapsing labels would strip them off
    /// the two working accounts because of one broken credential.
    ///
    /// The double-counting this rule guards needs an unlabelled row carrying
    /// USAGE; a degraded row contributes nothing to a capacity sum. Firing here
    /// reports the fix as the defect, and a checker that cries wolf on designed
    /// behaviour is ignored by its third firing.
    #[test]
    fn a_degraded_unlabelled_entry_beside_labelled_ones_is_not_a_finding() {
        let mut broken = unlabelled("claude");
        broken.usage = None;
        broken.error = Some("credential requires authentication".to_string());
        broken.error_class = Some("credential_unusable".to_string());

        let report = check_entries(
            &[
                labelled("claude", "acct-1"),
                labelled("claude", "acct-2"),
                broken,
            ],
            // The instant the helpers stamp against. A hardcoded date drifted
            // from it here, so every fixture entry read nineteen days old --
            // harmless until a rule cared about age, then wrong for a reason
            // unrelated to what the test asserts.
            at(FIXTURE_NOW),
        );
        assert_eq!(
            report.findings,
            Vec::<String>::new(),
            "a handle that failed must not read as a double-count risk"
        );
    }

    /// A single unlabelled entry is the legitimate shape when identity could not
    /// be resolved, so the check above must not fire on it.
    #[test]
    fn one_unlabelled_entry_alone_is_not_reported() {
        let report = check_entries(&[unlabelled("grok")], at("2026-07-28T10:00:00Z"));

        assert_eq!(report.findings, Vec::<String>::new());
    }

    /// Mixing labelled and unlabelled entries lets a consumer count one account
    /// twice: the unlabelled row may be the same account as a labelled one, and
    /// no duplicate key exists to reveal it.
    #[test]
    fn a_labelled_and_an_unlabelled_entry_together_are_reported() {
        let report = check_entries(
            &[labelled("codex", "acct-a"), unlabelled("codex")],
            at("2026-07-28T10:00:00Z"),
        );

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("labelled and 1 unlabelled")),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn two_entries_for_the_same_account_are_reported() {
        let report = check_entries(
            &[labelled("claude", "acct-a"), labelled("claude", "acct-a")],
            at("2026-07-28T10:00:00Z"),
        );

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("2 entries for one account")),
            "{:?}",
            report.findings
        );
    }

    /// Two people in one ChatGPT workspace are two rows with one account, as the
    /// published vector shows. The same person twice, a person beside the merged
    /// row, and a person on another provider's duplicate are still faults.
    #[test]
    fn a_codex_workspace_may_have_one_entry_per_person_and_no_more() {
        let envelope: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/quota-wire-v4/usage-get-seats.json"
        ))
        .unwrap();
        let seats: Vec<ProviderUsage> = serde_json::from_value(envelope["result"].clone()).unwrap();
        let findings =
            |entries: &[ProviderUsage]| check_entries(entries, at("2026-07-14T12:00:00Z")).findings;
        assert_eq!(seats.len(), 2);
        assert_eq!(findings(&seats), Vec::<String>::new());

        let twice = findings(&[seats[0].clone(), seats[0].clone()]);
        assert_eq!(twice.len(), 1, "{twice:?}");
        assert!(twice[0].contains("2 entries for one person"), "{twice:?}");

        let mut merged = seats[1].clone();
        merged.person_id = None;
        let mixed = findings(&[seats[0].clone(), merged]);
        assert_eq!(mixed.len(), 1, "{mixed:?}");
        assert!(
            mixed[0].contains("with and without a personId"),
            "{mixed:?}"
        );

        let elsewhere = seats.into_iter().map(|mut entry| {
            entry.provider = "claude".into();
            entry
        });
        let elsewhere = findings(&elsewhere.collect::<Vec<_>>());
        assert_eq!(elsewhere.len(), 1, "{elsewhere:?}");
        assert!(
            elsewhere[0].contains("2 entries for one account"),
            "{elsewhere:?}"
        );
    }

    /// `apiProvider` is derived from the provider name, so siblings disagreeing
    /// about it means a consumer reading it from an arbitrary entry would route
    /// two accounts of one provider to different pricing tables.
    #[test]
    fn sibling_entries_disagreeing_on_api_provider_are_reported() {
        let mut first = labelled("codex", "acct-a");
        first.api_provider = Some("openai".into());
        let second = labelled("codex", "acct-b");

        let report = check_entries(&[first, second], at("2026-07-28T10:00:00Z"));

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("disagree on apiProvider")),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn accountless_deposits_can_have_distinct_slugs_but_not_duplicate_record_ids() {
        let row = |id: &str, slug: &str| {
            let mut entry = unlabelled("mimo");
            entry.credential_ref = Some(id.into());
            entry.api_provider = Some(slug.into());
            entry
        };
        let china = row("apikey:xiaomi-token-plan-cn", "xiaomi-token-plan-cn");
        let singapore = row("apikey:xiaomi-token-plan-sgp", "xiaomi-token-plan-sgp");
        let now = at("2026-07-28T10:00:00Z");
        let report = check_entries(&[china.clone(), singapore], now);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        let duplicated = check_entries(&[china.clone(), china], now);
        assert!(duplicated
            .findings
            .iter()
            .any(|finding| finding.contains("2 entries for one deposit")));
    }

    /// An entry with neither usage nor error occupies a row while saying nothing,
    /// so a consumer counting published providers and one reading capacity
    /// disagree about the same entry.
    #[test]
    fn an_entry_with_neither_usage_nor_error_is_reported() {
        let mut empty = labelled("kimi", "acct-a");
        empty.usage = None;

        let report = check_entries(&[empty], at("2026-07-28T10:00:00Z"));

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("neither usage nor error")),
            "{:?}",
            report.findings
        );
    }

    /// The cross-entry checks do not read windows, so they survive an array in
    /// which every entry is degraded — the state that suppresses every other
    /// check. A caller must therefore report findings before acting on
    /// `examined_nothing`, or this finding is discarded by the condition that
    /// says nothing was examined.
    #[test]
    fn a_finding_survives_an_array_that_examined_no_window() {
        let report = check_entries(
            &[
                ProviderUsage::degraded("grok", "upstream error: flapped"),
                ProviderUsage::degraded("grok", "upstream error: flapped"),
            ],
            at("2026-07-28T10:00:00Z"),
        );

        assert!(report.examined_nothing());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("2 unlabelled entries")),
            "{:?}",
            report.findings
        );
    }
    /// Consumers age every entry on `fetchedAt` and are told never to substitute
    /// their own poll time, so usage without it leaves them no honest option:
    /// treating it as current prices an old window as live, and discarding it
    /// makes a healthy provider disappear.
    #[test]
    fn usage_without_a_fetched_at_is_reported() {
        let mut e = entry(window(40.0));
        e.fetched_at = None;

        let report = check_entries(&[e], at(FIXTURE_NOW));

        assert_eq!(
            report.findings,
            vec!["codex/acct: carries usage but no fetchedAt, leaving consumers no way to age it"]
        );
        // Not vacuous: the window was still examined, so this is a finding from
        // checking rather than a side effect of skipping the entry.
        assert_eq!(report.windows_checked, 1);
    }

    /// A degraded entry legitimately has no `fetchedAt` when its slot has never
    /// succeeded, which is the ordinary state on a host without that credential.
    /// Reporting it would fire on most providers here and bury the real findings.
    #[test]
    fn a_degraded_entry_without_a_fetched_at_is_not_reported() {
        let report = check_entries(
            &[ProviderUsage::degraded(
                "codex",
                "no session: not configured",
            )],
            at(FIXTURE_NOW),
        );

        assert_eq!(report.findings, Vec::<String>::new());
        assert_eq!(report.degraded, 1);
    }

    /// An entry stamped ahead of the reader's clock ages *backwards*: it looks
    /// fresher the longer it sits, so a stale window never crosses a staleness
    /// threshold and a consumer keeps pacing against data that stopped updating.
    #[test]
    fn a_fetched_at_in_the_future_is_reported() {
        let mut e = entry(window(40.0));
        e.fetched_at = Some((at(FIXTURE_NOW) + chrono::Duration::hours(3)).to_rfc3339());

        let report = check_entries(&[e], at(FIXTURE_NOW));

        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0].contains("fetchedAt is 10800s in the future"),
            "{:?}",
            report.findings
        );
    }

    /// Clock skew between the module and whoever reads it is ordinary and must
    /// not be reported, or the check fires on healthy output and gets ignored.
    #[test]
    fn a_fetched_at_slightly_ahead_is_tolerated_as_clock_skew() {
        let mut e = entry(window(40.0));
        e.fetched_at = Some((at(FIXTURE_NOW) + chrono::Duration::seconds(30)).to_rfc3339());

        let report = check_entries(&[e], at(FIXTURE_NOW));

        assert_eq!(report.findings, Vec::<String>::new());
        assert_eq!(report.windows_checked, 1);
    }

    /// There is no upper bound on how stale a DISCLOSED entry may be: while
    /// failures stay transient this module keeps serving the last healthy
    /// window, so an old timestamp is honest reporting rather than a defect.
    /// Flagging it would turn a correct behaviour into a permanent finding.
    ///
    /// The disclosure is what makes it honest, and this fixture predated the
    /// field -- it built a seven-day-old reading with no `stale`, a state the
    /// module stopped producing when staleness disclosure shipped. Left alone
    /// it would have been the must-not-fire control for a rule about
    /// UNDISCLOSED age, while describing the disclosed case.
    #[test]
    fn a_very_old_but_disclosed_fetched_at_is_not_a_finding() {
        let mut e = entry(window(40.0));
        let reading = at(FIXTURE_NOW) - chrono::Duration::days(7);
        e.fetched_at = Some(reading.to_rfc3339());
        e.stale = Some(cortexkit_provider_usage::Stale {
            // After the reading, as production sets it: the failure run begins
            // once a fetch fails, which is necessarily after the last success.
            since: (reading + chrono::Duration::minutes(1)).to_rfc3339(),
            class: Some("upstream_failed".to_string()),
        });

        let report = check_entries(&[e], at(FIXTURE_NOW));

        assert_eq!(report.findings, Vec::<String>::new());
        assert_eq!(report.windows_checked, 1);
    }

    /// An old reading with NO disclosure is reported.
    ///
    /// The shape a cache-backed lane made possible: a value read from a source
    /// this module does not poll, published with the source's own timestamp and
    /// no failure to disclose. Legal within the bound the lane enforces --
    /// antigravity refuses a plugin cache older than an hour -- and nothing
    /// outside that provider checked the bound was still enforced.
    ///
    /// An entry in this shape claims to be current, and no field on a healthy
    /// entry says otherwise.
    #[test]
    fn an_old_undisclosed_reading_is_reported() {
        let mut e = entry(window(40.0));
        e.fetched_at = Some((at(FIXTURE_NOW) - chrono::Duration::hours(3)).to_rfc3339());

        let report = check_entries(&[e], at(FIXTURE_NOW));

        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0].contains("no stale disclosure"),
            "{:?}",
            report.findings
        );
    }

    /// A cache-served reading INSIDE the lane's bound is not a finding.
    ///
    /// The must-not-fire control, and the load-bearing one: this is the exact
    /// shape antigravity publishes every minute on a host with the editor
    /// closed. Measured live at 527 seconds. A rule that fired here would
    /// report a working lane as broken on every sweep, and a checker that
    /// always has a finding stops being read.
    #[test]
    fn a_cache_served_reading_inside_the_bound_is_not_a_finding() {
        let mut e = entry(window(40.0));
        e.fetched_at = Some((at(FIXTURE_NOW) - chrono::Duration::minutes(50)).to_rfc3339());

        let report = check_entries(&[e], at(FIXTURE_NOW));

        assert_eq!(report.findings, Vec::<String>::new());
        assert_eq!(report.windows_checked, 1);
    }

    #[test]
    fn an_unparseable_fetched_at_is_reported() {
        let mut e = entry(window(40.0));
        e.fetched_at = Some("last tuesday".into());

        let report = check_entries(&[e], at(FIXTURE_NOW));

        assert_eq!(
            report.findings,
            vec!["codex/acct: fetchedAt is unparseable: last tuesday"]
        );
    }
}
