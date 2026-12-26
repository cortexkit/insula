//! The decision on its own: one test per reason and per step of the rule.

use super::*;
use crate::saved_resets::reading::Inventory;

const SESSION: Option<&str> = Some(saved_reset_kind::SESSION);
const WEEKLY: Option<&str> = Some(saved_reset_kind::WEEKLY);
const FULL: Option<&str> = Some(saved_reset_kind::FULL);
const MODEL: Option<&str> = Some(saved_reset_kind::MODEL_WEEKLY);
const BOTH: [Provider; 2] = [Provider::ChatGpt, Provider::Claude];

fn now() -> DateTime<Utc> {
    "2026-12-23T12:00:00Z".parse().unwrap()
}

fn hours(hours: f64) -> chrono::Duration {
    chrono::Duration::milliseconds((hours * 3_600_000.0) as i64)
}

fn rule(choice: SavedResetUse) -> Rule {
    Rule {
        choice,
        before_expiry: hours(2.0),
        at_limit_before_expiry: hours(48.0),
        min_wait: hours(3.0),
    }
}

fn window(kind: LimitKind, used_percent: f64, back_in: Option<f64>) -> LimitWindow {
    LimitWindow {
        kind,
        used_percent,
        exact: true,
        resets_at: back_in.map(|h| now() + hours(h)),
    }
}

/// A reset with an id, a kind and its end in hours.
fn reset(id: &str, kind: Option<&'static str>, ends_in: Option<f64>) -> HeldReset {
    HeldReset {
        id: id.into(),
        kind,
        ends_at: ends_in.map(|h| now() + hours(h)),
        usable: true,
        left: 1,
        first_request_id: None,
    }
}

/// A reading whose five hours and week stand as given, each with the hours
/// until it comes back. `limit_reached` is what OpenAI says.
fn reading(
    limit_reached: bool,
    five: (f64, f64),
    week: (f64, f64),
    resets: Vec<HeldReset>,
) -> LimitReading {
    LimitReading {
        limit_reached: Some(limit_reached),
        windows: vec![
            window(LimitKind::FiveHours, five.0, Some(five.1)),
            window(LimitKind::Week, week.0, Some(week.1)),
        ],
        inventory: Some(Inventory {
            count: Some(resets.len() as u32),
            resets,
            ..Inventory::default()
        }),
    }
}

/// The kind of reset that brings back the week.
fn week_kind(provider: Provider) -> Option<&'static str> {
    (provider == Provider::Claude).then_some(saved_reset_kind::WEEKLY)
}

/// At its weekly limit for `back_in` hours, holding one fitting reset.
fn at_week(provider: Provider, id: &str, back_in: f64) -> LimitReading {
    let held = reset(id, week_kind(provider), Some(100.0));
    reading(true, (10.0, 1.0), (100.0, back_in), vec![held])
}

fn with_room() -> LimitReading {
    reading(false, (10.0, 1.0), (40.0, 90.0), vec![])
}

fn lane<'a>(key: &'a str, reading: &'a LimitReading) -> Lane<'a> {
    Lane {
        key: Some(key),
        listed: true,
        state: LaneState::Read {
            reading,
            age: Duration::from_secs(5),
        },
    }
}

fn unread(state: LaneState<'static>) -> Lane<'static> {
    Lane {
        key: None,
        listed: false,
        state,
    }
}

struct Ask<'a> {
    provider: Provider,
    choice: SavedResetUse,
    bounds: Bounds,
    lanes: Vec<Lane<'a>>,
    models: Vec<&'a str>,
}

impl<'a> Ask<'a> {
    fn new(provider: Provider, lanes: Vec<Lane<'a>>) -> Self {
        Self {
            provider,
            choice: SavedResetUse::WhenWorkStops,
            bounds: Bounds::default(),
            lanes,
            models: Vec::new(),
        }
    }

    fn terms(&self) -> Terms<'_> {
        Terms {
            provider: self.provider,
            rule: rule(self.choice),
            bounds: &self.bounds,
            max_age: Duration::from_secs(60),
            now: now(),
        }
    }

    fn work(&self) -> Result<Choice, Refusal> {
        let models = self.models.iter().map(|id| id.to_string()).collect();
        decide_for_work(&self.terms(), &self.lanes, &models, None)
    }

    /// The id of the reset that is used, or the reason why none is.
    fn work_word(&self) -> String {
        match self.work() {
            Ok(choice) => choice.reset.id,
            Err(refusal) => refusal.reason.as_str().into(),
        }
    }

    fn expiry_word(&self) -> String {
        match decide_before_expiry(&self.terms(), &self.lanes[0], None) {
            None => "nothing".into(),
            Some(Ok(reset)) => reset.id,
            Some(Err(refusal)) => refusal.reason.as_str().into(),
        }
    }
}

// ---- because work would stop ----

#[test]
fn every_account_at_its_limit_uses_the_fitting_reset() {
    for provider in BOTH {
        let account = at_week(provider, "it", 30.0);
        assert_eq!(
            Ask::new(provider, vec![lane("a", &account)]).work_word(),
            "it"
        );
    }
}

#[test]
fn switched_off_unless_the_setting_is_when_work_stops() {
    for provider in BOTH {
        let account = at_week(provider, "it", 30.0);
        for choice in [SavedResetUse::ByHand, SavedResetUse::BeforeExpiry] {
            let mut ask = Ask::new(provider, vec![lane("a", &account)]);
            ask.choice = choice;
            assert_eq!(ask.work_word(), "switched_off", "{provider:?} {choice:?}");
        }
    }
}

/// The rule of the user: not while another account of the provider has room,
/// whether the work may use that account or not.
#[test]
fn an_account_with_room_that_is_not_listed_prevents_the_use() {
    for provider in BOTH {
        let (account, roomy) = (at_week(provider, "it", 30.0), with_room());
        let mut other = lane("b", &roomy);
        other.listed = false;
        let ask = Ask::new(provider, vec![lane("a", &account), other]);
        assert_eq!(ask.work_word(), "account_has_room", "{provider:?}");
    }
}

#[test]
fn an_account_that_was_not_read_may_have_room() {
    for provider in BOTH {
        let account = at_week(provider, "it", 30.0);
        let ask = Ask::new(
            provider,
            vec![lane("a", &account), unread(LaneState::Unknown)],
        );
        assert_eq!(ask.work_word(), "reading_unknown", "{provider:?}");
    }
}

#[test]
fn a_reading_older_than_the_limit_counts_as_not_read() {
    for provider in BOTH {
        let account = at_week(provider, "it", 30.0);
        for (age, word) in [(60, "it"), (61, "reading_unknown")] {
            let mut old = lane("a", &account);
            old.state = LaneState::Read {
                reading: &account,
                age: Duration::from_secs(age),
            };
            assert_eq!(Ask::new(provider, vec![old]).work_word(), word, "{age}");
        }
    }
}

/// An account whose sign-in was rejected can't take work, so it doesn't count.
#[test]
fn a_rejected_sign_in_does_not_prevent_the_use() {
    for provider in BOTH {
        let account = at_week(provider, "it", 30.0);
        let rejected = unread(LaneState::SignInRejected);
        assert_eq!(
            Ask::new(provider, vec![rejected.clone(), lane("a", &account)]).work_word(),
            "it"
        );
        // With nothing else there is no account to use one on.
        assert_eq!(
            Ask::new(provider, vec![rejected]).work_word(),
            "no_fitting_reset"
        );
    }
}

/// Routing relies on exactly this reason: it then sends one request, which
/// makes OpenAI confirm the limit, and asks again.
#[test]
fn chatgpt_at_100_percent_without_openais_word_has_room() {
    for stated in [Some(false), None] {
        let mut account = at_week(Provider::ChatGpt, "it", 30.0);
        for window in &mut account.windows {
            window.used_percent = 100.0;
        }
        account.limit_reached = stated;
        let mut ask = Ask::new(Provider::ChatGpt, vec![lane("a", &account)]);
        assert_eq!(ask.work_word(), "account_has_room", "{stated:?}");
        // Also beside an account that nobody could read, and one that comes
        // back soon.
        let soon = at_week(Provider::ChatGpt, "soon", 1.0);
        ask.lanes.insert(0, unread(LaneState::Unknown));
        ask.lanes.insert(0, lane("b", &soon));
        assert_eq!(ask.work_word(), "account_has_room", "{stated:?}");
        account.limit_reached = Some(true);
        assert_eq!(
            Ask::new(Provider::ChatGpt, vec![lane("a", &account)]).work_word(),
            "it"
        );
    }
}

#[test]
fn claude_is_at_its_limit_at_100_and_not_before() {
    for (percent, word) in [(99.9, "account_has_room"), (100.0, "it")] {
        let mut account = at_week(Provider::Claude, "it", 30.0);
        account.windows[1].used_percent = percent;
        // OpenAI's statement means nothing for Claude.
        account.limit_reached = None;
        assert_eq!(
            Ask::new(Provider::Claude, vec![lane("a", &account)]).work_word(),
            word
        );
        // The same figure, rounded up by Claude, may be 99.1.
        account.windows[1].exact = false;
        assert_eq!(
            Ask::new(Provider::Claude, vec![lane("a", &account)]).work_word(),
            "account_has_room"
        );
    }
}

#[test]
fn a_limit_that_comes_back_within_three_hours_is_waited_for() {
    for provider in BOTH {
        // The first of all accounts counts, listed or not.
        let (late, soon) = (at_week(provider, "it", 30.0), at_week(provider, "b", 2.9));
        let mut other = lane("b", &soon);
        other.listed = false;
        let refusal = Ask::new(provider, vec![lane("a", &late), other])
            .work()
            .unwrap_err();
        assert_eq!(refusal, Refusal::after(Reason::ComesBackSoon, hours(2.9)));
        let exactly = at_week(provider, "it", 3.0);
        assert_eq!(
            Ask::new(provider, vec![lane("a", &exactly)]).work_word(),
            "it"
        );
        // A time that has passed doesn't ask for an immediate question.
        let passed = at_week(provider, "it", -1.0);
        let refusal = Ask::new(provider, vec![lane("a", &passed)])
            .work()
            .unwrap_err();
        assert_eq!(
            refusal,
            Refusal::after(Reason::ComesBackSoon, chrono::Duration::seconds(60))
        );
    }
}

/// One account comes back when the LAST of its limits does.
#[test]
fn an_account_comes_back_when_its_last_limit_does() {
    let mut held = reset("it", FULL, Some(100.0));
    held.kind = FULL;
    let account = reading(true, (100.0, 1.0), (100.0, 30.0), vec![held]);
    for provider in BOTH {
        assert_eq!(
            Ask::new(provider, vec![lane("a", &account)]).work_word(),
            "it"
        );
    }
}

#[test]
fn a_limit_without_a_time_prevents_the_use() {
    for provider in BOTH {
        let mut account = at_week(provider, "it", 30.0);
        account.windows[1].resets_at = None;
        assert_eq!(
            Ask::new(provider, vec![lane("a", &account)]).work_word(),
            "reset_time_unknown"
        );
    }
    // OpenAI says the limit is reached and no window is full, so nobody knows
    // which one it is.
    let mut account = at_week(Provider::ChatGpt, "it", 30.0);
    account.windows[1].used_percent = 99.0;
    assert_eq!(
        Ask::new(Provider::ChatGpt, vec![lane("a", &account)]).work_word(),
        "reset_time_unknown"
    );
}

/// OpenAI can say that the limit is reached while its only window reads 99%.
#[test]
fn chatgpts_only_window_is_the_limit_that_is_reached() {
    let mut account = at_week(Provider::ChatGpt, "it", 30.0);
    account.windows.remove(0);
    account.windows[0].used_percent = 99.0;
    let word =
        |account: &LimitReading| Ask::new(Provider::ChatGpt, vec![lane("a", account)]).work_word();
    assert_eq!(word(&account), "it");
    // Another limit is reached, and nothing says which.
    account.windows[0].used_percent = 40.0;
    assert_eq!(word(&account), "reset_time_unknown");
    account.limit_reached = Some(false);
    assert_eq!(word(&account), "account_has_room");
}

/// Every row of the table: which kinds bring back which limits.
#[test]
fn only_a_reset_that_brings_back_every_limit_fits() {
    let claude = |five: f64, week: f64, model: f64, wanted: &[Option<&str>]| {
        for kind in [SESSION, WEEKLY, FULL, MODEL] {
            let held = vec![reset("it", kind, Some(100.0))];
            let mut account = reading(false, (five, 4.0), (week, 30.0), held);
            let id = LimitKind::Model("opus".into());
            account.windows.push(window(id, model, Some(30.0)));
            let mut ask = Ask::new(Provider::Claude, vec![lane("a", &account)]);
            ask.models = vec!["opus"];
            let word = if wanted.contains(&kind) {
                "it"
            } else {
                "no_fitting_reset"
            };
            assert_eq!(ask.work_word(), word, "{five} {week} {model} {kind:?}");
        }
    };
    claude(100.0, 50.0, 50.0, &[SESSION]);
    claude(50.0, 100.0, 50.0, &[WEEKLY, FULL]);
    claude(100.0, 100.0, 50.0, &[FULL]);
    claude(50.0, 50.0, 100.0, &[MODEL]);
    // No single reset is known to bring these back together.
    claude(50.0, 100.0, 100.0, &[]);
    claude(100.0, 50.0, 100.0, &[]);

    // A credit is worth a week.
    for (five, week, word) in [
        (50.0, 100.0, "it"),
        (100.0, 100.0, "it"),
        (100.0, 50.0, "no_fitting_reset"),
    ] {
        let held = vec![reset("it", None, Some(100.0))];
        let account = reading(true, (five, 4.0), (week, 30.0), held);
        assert_eq!(
            Ask::new(Provider::ChatGpt, vec![lane("a", &account)]).work_word(),
            word
        );
    }
    // Nor is a period that insula doesn't know.
    let mut account = at_week(Provider::ChatGpt, "it", 30.0);
    account.windows[1].kind = LimitKind::Other;
    assert_eq!(
        Ask::new(Provider::ChatGpt, vec![lane("a", &account)]).work_word(),
        "no_fitting_reset"
    );
}

#[test]
fn a_model_week_counts_only_when_a_listed_account_reports_it() {
    let held = vec![reset("it", MODEL, Some(100.0))];
    let mut account = reading(false, (10.0, 1.0), (40.0, 90.0), held);
    let opus = || window(LimitKind::Model("opus".into()), 100.0, Some(30.0));
    account.windows.push(opus());
    let mut ask = Ask::new(Provider::Claude, vec![lane("a", &account)]);
    // The work doesn't count against it.
    assert_eq!(ask.work_word(), "account_has_room");
    ask.models = vec!["opus", "unheard-of"];
    assert_eq!(ask.work_word(), "it");

    // Only an account that the work may not use reports it: the id is ignored.
    ask.lanes[0].listed = false;
    let mut plain = at_week(Provider::Claude, "week", 30.0);
    plain.limit_reached = None;
    ask.lanes.push(lane("b", &plain));
    assert_eq!(ask.work_word(), "account_has_room");
}

#[test]
fn the_provider_must_say_that_the_reset_can_be_used_now() {
    for provider in BOTH {
        let change = |change: fn(&mut HeldReset)| {
            let mut account = at_week(provider, "it", 30.0);
            change(&mut account.inventory.as_mut().unwrap().resets[0]);
            Ask::new(provider, vec![lane("a", &account)]).work_word()
        };
        assert_eq!(change(|_| {}), "it");
        assert_eq!(change(|r| r.usable = false), "no_fitting_reset");
        assert_eq!(change(|r| r.left = 0), "no_fitting_reset");
        // It could end while the request is on its way.
        assert_eq!(
            change(|r| r.ends_at = Some(now() + chrono::Duration::seconds(60))),
            "no_fitting_reset"
        );
        assert_eq!(change(|r| r.ends_at = None), "it");
    }
}

#[test]
fn resets_that_could_not_be_read_are_not_used() {
    for provider in BOTH {
        let mut account = at_week(provider, "it", 30.0);
        account.inventory = None;
        assert_eq!(
            Ask::new(provider, vec![lane("a", &account)]).work_word(),
            "no_fitting_reset"
        );
    }
}

#[test]
fn only_a_listed_account_uses_a_reset() {
    for provider in BOTH {
        let account = at_week(provider, "it", 30.0);
        let mut ask = Ask::new(provider, vec![lane("a", &account)]);
        ask.lanes[0].listed = false;
        assert_eq!(ask.work_word(), "no_fitting_reset", "{provider:?}");
    }
}

#[test]
fn the_account_that_comes_back_last_uses_the_reset_that_ends_first() {
    for provider in BOTH {
        let sooner = at_week(provider, "sooner", 30.0);
        let mut later = at_week(provider, "later", 60.0);
        let kind = week_kind(provider);
        later.inventory.as_mut().unwrap().resets = vec![
            reset("endless", kind, None),
            reset("ends-second", kind, Some(90.0)),
            reset("ends-first", kind, Some(80.0)),
        ];
        let lanes = vec![lane("a", &sooner), lane("b", &later)];
        let ask = Ask::new(provider, lanes);
        assert_eq!(ask.work_word(), "ends-first", "{provider:?}");
        assert_eq!(ask.work().unwrap().lane, 1);

        // The one that comes back last can't: the next one does.
        later.inventory.as_mut().unwrap().resets.clear();
        let ask = Ask::new(provider, vec![lane("a", &sooner), lane("b", &later)]);
        assert_eq!(ask.work_word(), "sooner", "{provider:?}");
    }
}

/// The end decides, not the kind; only at the same end the one that brings
/// back less goes first.
#[test]
fn of_two_fitting_kinds_the_one_that_ends_first_is_used() {
    for (weekly, full, word) in [
        (90.0, 80.0, "full"),
        (80.0, 90.0, "weekly"),
        (80.0, 80.0, "weekly"),
    ] {
        let held = vec![
            reset("full", FULL, Some(full)),
            reset("weekly", WEEKLY, Some(weekly)),
        ];
        let account = reading(false, (10.0, 1.0), (100.0, 30.0), held);
        assert_eq!(
            Ask::new(Provider::Claude, vec![lane("a", &account)]).work_word(),
            word
        );
    }
}

#[test]
fn the_bounds_hold_a_use_back_and_say_for_how_long() {
    for provider in BOTH {
        let account = at_week(provider, "it", 30.0);
        let ask = |bounds: Bounds| {
            let mut ask = Ask::new(provider, vec![lane("a", &account)]);
            ask.bounds = bounds;
            ask.work()
        };
        let until = |minutes| now() + chrono::Duration::minutes(minutes);
        let recently = |minutes| {
            Err(Refusal::after(
                Reason::RecentlyUsed,
                chrono::Duration::minutes(minutes),
            ))
        };
        let provider_wide = Bounds {
            provider_until: Some(until(4)),
            ..Bounds::default()
        };
        assert_eq!(ask(provider_wide.clone()), recently(4));
        let own = Bounds {
            account_until: HashMap::from([("a".to_string(), until(20))]),
            ..provider_wide
        };
        assert_eq!(ask(own), recently(20), "the longer wait counts");
        let others = Bounds {
            provider_until: Some(until(0)),
            account_until: HashMap::from([("b".to_string(), until(20))]),
            ..Bounds::default()
        };
        assert!(ask(others).is_ok());
        let in_doubt = Bounds {
            in_doubt: true,
            provider_until: Some(until(4)),
            ..Bounds::default()
        };
        assert_eq!(ask(in_doubt), Err(Refusal::new(Reason::InDoubt)));
        let unfinished = Bounds {
            unfinished: HashSet::from(["a".to_string()]),
            ..Bounds::default()
        };
        assert_eq!(ask(unfinished), Err(Refusal::new(Reason::InDoubt)));
    }
}

// ---- before it expires ----

fn expiry(provider: Provider, account: &LimitReading) -> String {
    let mut ask = Ask::new(provider, vec![lane("a", account)]);
    let word = ask.expiry_word();
    ask.choice = SavedResetUse::BeforeExpiry;
    assert_eq!(
        ask.expiry_word(),
        word,
        "both settings use it before the end"
    );
    ask.choice = SavedResetUse::ByHand;
    assert_eq!(ask.expiry_word(), "nothing");
    word
}

#[test]
fn at_its_limit_a_reset_of_the_last_two_days_is_used() {
    for provider in BOTH {
        for (ends_in, back_in, word) in [
            (47.9, 30.0, "it"),
            (48.0, 30.0, "it"),
            (48.1, 30.0, "nothing"),
            // The limit comes back soon anyway.
            (47.9, 3.0, "it"),
            (47.9, 2.9, "nothing"),
        ] {
            let held = vec![reset("it", week_kind(provider), Some(ends_in))];
            let account = reading(true, (0.0, 1.0), (100.0, back_in), held);
            assert_eq!(expiry(provider, &account), word, "{ends_in} {back_in}");
        }
    }
}

#[test]
fn in_its_last_two_hours_a_reset_is_used_if_its_limit_is_used_at_all() {
    for provider in BOTH {
        for (ends_in, used, word) in [
            (2.0, 1.0, "it"),
            (2.0, 0.9, "nothing"),
            (2.1, 50.0, "nothing"),
            // Too late: it could end while the request is on its way.
            (1.0 / 60.0, 50.0, "nothing"),
        ] {
            let held = vec![reset("it", week_kind(provider), Some(ends_in))];
            // The five hours are used, which this reset doesn't bring back.
            let account = reading(false, (80.0, 1.0), (used, 30.0), held);
            assert_eq!(expiry(provider, &account), word, "{ends_in} {used}");
        }
    }
}

#[test]
fn before_the_end_each_claude_kind_looks_at_its_own_limits() {
    for (kind, five, week, model, word) in [
        (SESSION, 1.0, 0.0, 0.0, "it"),
        (SESSION, 0.0, 9.0, 9.0, "nothing"),
        (WEEKLY, 0.0, 1.0, 0.0, "it"),
        (WEEKLY, 9.0, 0.0, 9.0, "nothing"),
        (FULL, 1.0, 0.0, 0.0, "it"),
        (FULL, 0.0, 1.0, 0.0, "it"),
        (FULL, 0.0, 0.0, 9.0, "nothing"),
        (MODEL, 0.0, 0.0, 1.0, "it"),
        (MODEL, 9.0, 9.0, 0.0, "nothing"),
    ] {
        let mut account = reading(
            false,
            (five, 1.0),
            (week, 30.0),
            vec![reset("it", kind, Some(1.0))],
        );
        let id = LimitKind::Model("opus".into());
        account.windows.push(window(id, model, Some(30.0)));
        assert_eq!(
            expiry(Provider::Claude, &account),
            word,
            "{kind:?} {five} {week} {model}"
        );
    }
}

/// A full reset would throw a week away for five hours, however soon they
/// come back.
#[test]
fn a_full_reset_is_not_used_for_the_five_hours_alone() {
    for back_in in [1.0, 4.0] {
        let held = vec![reset("it", FULL, Some(24.0))];
        let account = reading(false, (100.0, back_in), (40.0, 90.0), held);
        assert_eq!(
            expiry(Provider::Claude, &account),
            "nothing",
            "back in {back_in} hours"
        );
    }
}

/// A model's week alone isn't the account's limit when no work names it, so
/// its reset waits for the last two hours.
#[test]
fn a_model_week_alone_waits_for_the_last_two_hours() {
    for (ends_in, word) in [(24.0, "nothing"), (1.5, "it")] {
        let held = vec![reset("it", MODEL, Some(ends_in))];
        let mut account = reading(false, (0.0, 1.0), (0.0, 90.0), held);
        let id = LimitKind::Model("opus".into());
        account.windows.push(window(id, 100.0, Some(90.0)));
        assert_eq!(expiry(Provider::Claude, &account), word);
    }
}

#[test]
fn before_the_end_the_bounds_and_the_age_of_the_reading_count_too() {
    for provider in BOTH {
        let held = vec![reset("it", week_kind(provider), Some(1.0))];
        let account = reading(false, (0.0, 1.0), (50.0, 30.0), held);
        let mut ask = Ask::new(provider, vec![lane("a", &account)]);
        assert_eq!(ask.expiry_word(), "it");
        ask.bounds.provider_until = Some(now() + chrono::Duration::minutes(3));
        assert_eq!(ask.expiry_word(), "recently_used");
        ask.bounds = Bounds::default();
        ask.lanes[0].state = LaneState::Read {
            reading: &account,
            age: Duration::from_secs(61),
        };
        assert_eq!(ask.expiry_word(), "nothing");
    }
}

// ---- a request without its answer ----

#[test]
fn a_request_goes_out_again_when_that_is_harmless_or_decided_again() {
    let listing = |resets: Vec<HeldReset>| Inventory {
        resets,
        ..Inventory::default()
    };
    let ask = |inventory: Option<Inventory>, decided_again: bool| {
        let mut account = with_room();
        account.inventory = inventory;
        may_repeat(&account, "it", || decided_again, now())
    };
    let held = || reset("it", None, Some(5.0));
    // Still there: the first request didn't arrive, so a repeat uses it.
    assert!(!ask(Some(listing(vec![held()])), false));
    assert!(ask(Some(listing(vec![held()])), true));
    // Gone, used up or ended: a repeat only fetches the answer.
    assert!(ask(Some(listing(vec![])), false));
    let mut over = held();
    over.left = 0;
    assert!(ask(Some(listing(vec![over])), false));
    let mut over = held();
    over.ends_at = Some(now());
    assert!(ask(Some(listing(vec![over])), false));
    // Not readable: it may be there.
    assert!(!ask(None, true));
    let unnamed = Inventory {
        unnamed: true,
        ..Inventory::default()
    };
    assert!(!ask(Some(unnamed), false));
    let unread = Inventory {
        unread_ids: vec!["it".into()],
        ..Inventory::default()
    };
    assert!(!ask(Some(unread), true));
}

#[test]
fn an_id_is_never_printed() {
    let account = at_week(Provider::Claude, "secret-grant", 30.0);
    assert!(!format!("{account:?}").contains("secret-grant"));
}
