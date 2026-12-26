//! `claude.auto_use_resets`: a saved reset used shortly before it ends.
//!
//! A test that expects no request also shows the same fixture sending one once
//! the stated obstacle is gone, so it cannot pass because nothing ever sends.

use super::mock::{self, MockAnthropic, MockSource, ACCOUNT, BEARER};
use crate::codex_resets::{
    JournalStatus, ManualReservation, RedemptionJournal, RedemptionRecord, SavedResetError,
};
use crate::config::{ConfigReloader, LiveQuotaConfig, QuotaConfig};
use crate::model::{RateWindow, Usage};
use crate::provider::{CredentialHandle, FetchAttempt, UsageProvider};
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;

const DAY: u64 = 86_400;
const OTHER_ID: &str = "oauth:anthropic:other";
const OTHER_BEARER: &str = "synthetic-other-bearer";
const OTHER_ACCOUNT: &str = "synthetic-other-account";

fn settings(secs: u64) -> QuotaConfig {
    serde_json::from_value(json!({"claude": {"auto_use_resets": secs}})).unwrap()
}

fn handle() -> CredentialHandle {
    CredentialHandle::scoped(mock::CREDENTIAL_ID, "oauth")
}

struct Fixture {
    server: MockAnthropic,
    source: Arc<MockSource>,
    live: LiveQuotaConfig,
    provider: crate::anthropic::AnthropicProvider,
    journal: std::path::PathBuf,
    temp: crate::tests::ResetTempDir,
}

impl Fixture {
    async fn new(usage: String, secs: u64) -> Self {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-claude-auto", "journal");
        let journal = temp.path().join("redemptions.json");
        let server = MockAnthropic::start(usage).await;
        let source = Arc::new(MockSource {
            other: Some((OTHER_ID, OTHER_BEARER, OTHER_ACCOUNT)),
            ..MockSource::default()
        });
        let live = LiveQuotaConfig::new(settings(secs));
        let provider = Self::provider(&server, &source, &live, &journal);
        Self {
            server,
            source,
            live,
            provider,
            journal,
            temp,
        }
    }

    fn provider(
        server: &MockAnthropic,
        source: &Arc<MockSource>,
        live: &LiveQuotaConfig,
        journal: &Path,
    ) -> crate::anthropic::AnthropicProvider {
        crate::anthropic::AnthropicProvider::redemption_fixture(
            source.clone(),
            &server.base,
            journal.to_path_buf(),
            None,
        )
        .with_config(live.clone())
    }

    /// A new process over the same journal: everything held in memory is gone.
    fn restart(&mut self) {
        self.provider = Self::provider(&self.server, &self.source, &self.live, &self.journal);
    }

    async fn poll_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let attempt = self.provider.fetch_handle(handle).await;
        assert!(attempt.usage.is_ok(), "the fixture poll must succeed");
        self.provider.settle_auto_uses().await;
        // Let a dispatched vault auth-failure report reach the mock.
        tokio::task::yield_now().await;
        attempt
    }

    async fn poll(&self) -> FetchAttempt {
        self.poll_handle(&handle()).await
    }

    fn set(&self, secs: u64) {
        self.live.apply_managed(Ok(settings(secs)));
    }

    /// The (grant id, request id) of every use sent, in order.
    fn sent(&self) -> Vec<(String, String)> {
        self.server
            .redeems()
            .iter()
            .map(|request| {
                let body: Value =
                    serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
                (
                    body["grant_id"].as_str().unwrap().to_string(),
                    body["request_id"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    fn records(&self) -> Vec<RedemptionRecord> {
        RedemptionJournal::new(self.journal.clone())
            .records()
            .unwrap()
    }

    /// Move every journal time 31 minutes back: just past the spend bound.
    fn pass_the_spend_bound(&self) {
        let mut records: Value =
            serde_json::from_slice(&std::fs::read(&self.journal).unwrap()).unwrap();
        for record in records.as_array_mut().unwrap() {
            for field in ["created_at", "last_attempt_at", "resolved_at"] {
                if let Some(at) = record.get(field).and_then(Value::as_str) {
                    let at = DateTime::parse_from_rfc3339(at).unwrap() - Duration::minutes(31);
                    record[field] = json!(at.to_rfc3339());
                }
            }
        }
        std::fs::write(&self.journal, records.to_string()).unwrap();
    }

    async fn press(&self, request_id: &str, kind: &str) -> Result<(), SavedResetError> {
        self.provider
            .use_saved_reset(&handle(), ACCOUNT, None, request_id, Some(kind))
            .await
            .result
            .map(|_| ())
    }
}

/// An end `secs` from now, as Claude states it and as unix seconds.
fn ends_in(secs: i64) -> (String, i64) {
    let end = Utc::now() + Duration::seconds(secs);
    (
        end.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        end.timestamp(),
    )
}

/// A usage body with the 5-hour, all-models weekly and one model's weekly
/// window at the given percents.
fn usage(five_hour: f64, weekly: f64, model: f64, grants: Vec<Value>) -> String {
    usage_naming(five_hour, weekly, model, grants, None)
}

fn usage_naming(
    five_hour: f64,
    weekly: f64,
    model: f64,
    grants: Vec<Value>,
    next: Option<&str>,
) -> String {
    json!({
        "five_hour": {"utilization": five_hour, "resets_at": "2099-01-01T00:00:00Z"},
        "seven_day": {"utilization": weekly, "resets_at": "2099-01-02T00:00:00Z"},
        "limits": [{
            "kind": "weekly_scoped", "group": "weekly", "percent": model,
            "resets_at": "2099-01-02T00:00:00Z", "is_active": false,
            "scope": {"model": {"id": "synthetic-model", "display_name": "Synthetic"}},
        }],
        "cedar_ember": mock::eligible(grants, next),
    })
    .to_string()
}

/// A use of `grant` under `request_id`. An automatic id is given without its
/// last part, which is added here: the first 16 hex digits of the SHA-256 of
/// the account id, a zero byte and the grant id, computed outside this crate.
fn sent(grant: &str, request_id: String) -> (String, String) {
    if !request_id.starts_with("auto-") {
        return (grant.to_string(), request_id);
    }
    let digest = match grant {
        "grant-w" => "2e2f77fd39013147",
        "grant-f" => "ef7906b7e9eb6a8f",
        "grant-s" => "cd86bc9068c0ca0d",
        "grant-m" => "b524576aeb8c22ab",
        "grant-sooner" => "1eccd22b5b421d35",
        "grant-later" => "09e5f921d5dd7ca7",
        "grant-1" => "8168569c6281fad1",
        "grant-2" => "36bd677a2aff122a",
        "grant-one" => "3584dc516d2fc9c7",
        // Of OTHER_ACCOUNT; every grant above is ACCOUNT's.
        "grant-two" => "5580c8025f97a256",
        _ => panic!("no digest computed for {grant}"),
    };
    let request_id = format!("{request_id}-{digest}");
    assert!(request_id.len() <= 64, "Claude refuses {request_id}");
    (grant.to_string(), request_id)
}

#[tokio::test]
async fn automatic_use_is_off_by_default_and_at_zero() {
    let (end, unix) = ends_in(3600);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![weekly]), 0).await;
    fixture.poll().await;
    for off in [json!({}), json!({"claude": {}})] {
        fixture
            .live
            .apply_managed(Ok(serde_json::from_value(off).unwrap()));
        fixture.poll().await;
    }
    assert_eq!(fixture.sent(), vec![]);
    fixture.set(DAY);
    fixture.poll().await;
    assert_eq!(
        fixture.sent(),
        vec![sent("grant-w", format!("auto-weekly-{unix}-1"))]
    );
}

#[tokio::test]
async fn an_expiring_weekly_grant_is_used_once_under_its_deterministic_id() {
    let (end, unix) = ends_in(3600);
    let (later, _) = ends_in(20 * 86_400);
    let grants = |left: i64| {
        vec![
            mock::grant("grant-far", &later, json!({"type": "weekly"})),
            mock::grant(
                "grant-w",
                &end,
                json!({"type": "weekly", "resets_left": left, "resets_total": 2}),
            ),
        ]
    };
    let fixture = Fixture::new(usage(0.0, 1.0, 0.0, grants(2)), DAY).await;
    fixture.poll().await;
    let once = vec![sent("grant-w", format!("auto-weekly-{unix}-2"))];
    assert_eq!(fixture.sent(), once);
    let records = fixture.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].status, JournalStatus::Resolved);

    // The same reading again, and then the reading after the use.
    fixture.poll().await;
    fixture.server.set_usage(usage(0.0, 5.0, 0.0, grants(1)));
    fixture.poll().await;
    assert_eq!(fixture.sent(), once);

    // The grant's second reset is another use, with an id of its own.
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    assert_eq!(
        fixture.sent()[1..],
        [sent("grant-w", format!("auto-weekly-{unix}-1"))]
    );
}

#[tokio::test]
async fn the_time_window_opens_at_the_setting_and_not_before() {
    let (end, _) = ends_in(3600);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let endless = mock::grant("grant-e", &end, json!({"type": "weekly", "ends_at": null}));
    let fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![endless, weekly]), 3000).await;
    fixture.poll().await;
    assert_eq!(fixture.sent(), vec![]);
    fixture.set(3600);
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
    assert_eq!(fixture.sent()[0].0, "grant-w");
}

#[tokio::test]
async fn the_time_window_closes_sixty_seconds_before_the_end() {
    let with_end = |secs| {
        let grant = mock::grant("grant-w", &ends_in(secs).0, json!({"type": "weekly"}));
        usage(0.0, 40.0, 0.0, vec![grant])
    };
    let fixture = Fixture::new(with_end(58), DAY).await;
    fixture.poll().await;
    assert_eq!(fixture.sent(), vec![]);
    fixture.server.set_usage(with_end(600));
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
}

/// A reading whose all-models weekly window is used by `percent`.
fn weekly_used(percent: f64) -> Usage {
    Usage {
        secondary: Some(RateWindow {
            window_kind: None,
            used_percent: percent,
            raw_used_percent: None,
            resets_at: None,
            window_minutes: Some(10_080),
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: None,
        }),
        ..Usage::default()
    }
}

/// The exact edges, at a fixed time: a reset with exactly the setting left is
/// used, and one with exactly 60 seconds left is not.
#[test]
fn the_time_window_includes_the_setting_and_excludes_sixty_seconds() {
    let now = DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let usage = weekly_used(40.0);
    for (left, used) in [(3601, false), (3600, true), (61, true), (60, false)] {
        let end = (now + Duration::seconds(left)).to_rfc3339();
        let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
        let held = super::held_resets(Some(&mock::eligible(vec![weekly], None))).unwrap();
        let choice = super::auto_use(ACCOUNT, &held, &usage, 3600, now);
        let sends = choice.is_some_and(|choice| choice.withheld.is_none());
        assert_eq!(sends, used, "{left} seconds left");
    }
}

#[tokio::test]
async fn an_unused_window_keeps_the_grant() {
    let (end, _) = ends_in(3600);
    let weekly = || vec![mock::grant("grant-w", &end, json!({"type": "weekly"}))];
    // The 5-hour and model windows are used, but a weekly reset restores neither.
    let fixture = Fixture::new(usage(80.0, 0.0, 80.0, weekly()), DAY).await;
    fixture.poll().await;
    fixture.server.set_usage(usage(80.0, 0.9, 80.0, weekly()));
    fixture.poll().await;
    assert_eq!(fixture.sent(), vec![]);
    fixture.server.set_usage(usage(0.0, 1.0, 0.0, weekly()));
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
}

#[tokio::test]
async fn an_unavailable_grant_is_not_sent() {
    let (end, _) = ends_in(3600);
    let (start, _) = ends_in(600);
    let with = |extra: Value| {
        let mut grant = mock::grant("grant-w", &end, json!({"type": "weekly"}));
        for (key, value) in extra.as_object().unwrap() {
            grant[key] = value.clone();
        }
        usage(0.0, 40.0, 0.0, vec![grant])
    };
    let fixture = Fixture::new(with(json!({"usable_now": false})), DAY).await;
    fixture.poll().await;
    for extra in [
        json!({"paused": true}),
        json!({"unavailable_reason": "blocked"}),
        json!({"starts_at": start}),
        json!({"resets_left": 0}),
    ] {
        fixture.server.set_usage(with(extra));
        fixture.poll().await;
    }
    assert_eq!(fixture.sent(), vec![]);
    fixture.server.set_usage(with(json!({})));
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
}

#[tokio::test]
async fn no_spend_when_the_end_time_is_unreadable() {
    let (end, _) = ends_in(3600);
    let with_end = |end: Value| {
        let extra = json!({"type": "weekly", "ends_at": end});
        usage(0.0, 40.0, 0.0, vec![mock::grant("grant-w", "", extra)])
    };
    let fixture = Fixture::new(with_end(json!("soon")), DAY).await;
    fixture.poll().await;
    for unreadable in [json!(4_102_444_800_i64), json!("2099-13-45"), json!(null)] {
        fixture.server.set_usage(with_end(unreadable));
        fixture.poll().await;
    }
    assert_eq!(fixture.sent(), vec![]);
    fixture.server.set_usage(with_end(json!(end)));
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
}

#[tokio::test]
async fn no_spend_when_usable_now_is_missing() {
    let (end, _) = ends_in(3600);
    let complete = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let mut silent = complete.clone();
    silent.as_object_mut().unwrap().remove("usable_now");
    let mut unreadable = complete.clone();
    unreadable["usable_now"] = json!("yes");
    let fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![silent]), DAY).await;
    fixture.poll().await;
    fixture
        .server
        .set_usage(usage(0.0, 40.0, 0.0, vec![unreadable]));
    fixture.poll().await;
    assert_eq!(fixture.sent(), vec![]);
    fixture
        .server
        .set_usage(usage(0.0, 40.0, 0.0, vec![complete]));
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
}

/// The use is neither sent nor written to the journal.
#[tokio::test]
async fn no_spend_when_the_organization_cannot_be_determined() {
    let (end, _) = ends_in(3600);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let known = Some(json!(mock::ORGANIZATION));
    for (status, organization) in [
        (500, known.clone()),
        (200, None),
        (200, Some(json!(null))),
        (200, Some(json!("not-a-uuid"))),
    ] {
        let body = usage(0.0, 40.0, 0.0, vec![weekly.clone()]);
        let mut fixture = Fixture::new(body, DAY).await;
        fixture.server.set_profile(status, organization.clone());
        fixture.poll().await;
        assert!(fixture.server.profile_reads() > 0);
        assert_eq!(fixture.sent(), vec![], "{status} {organization:?}");
        assert_eq!(fixture.records().len(), 0, "{status} {organization:?}");

        fixture.server.set_profile(200, known.clone());
        fixture.restart();
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), 1);
    }
}

#[tokio::test]
async fn a_full_grant_is_used_for_either_window_alone() {
    let (end, unix) = ends_in(3600);
    let full = || vec![mock::grant("grant-f", &end, json!({"type": "full"}))];
    for (five_hour, weekly) in [(30.0, 0.0), (0.0, 30.0)] {
        let fixture = Fixture::new(usage(0.0, 0.0, 80.0, full()), DAY).await;
        fixture.poll().await;
        assert_eq!(fixture.sent(), vec![], "a model window is not restored");
        fixture
            .server
            .set_usage(usage(five_hour, weekly, 0.0, full()));
        fixture.poll().await;
        assert_eq!(
            fixture.sent(),
            vec![sent("grant-f", format!("auto-full-{unix}-1"))]
        );
    }
}

#[tokio::test]
async fn a_session_grant_is_used_for_the_five_hour_window_only() {
    let (end, unix) = ends_in(3600);
    let session = || vec![mock::grant("grant-s", &end, json!({"type": "session"}))];
    let fixture = Fixture::new(usage(0.0, 80.0, 80.0, session()), DAY).await;
    fixture.poll().await;
    assert_eq!(fixture.sent(), vec![]);
    fixture.server.set_usage(usage(2.0, 0.0, 0.0, session()));
    fixture.poll().await;
    assert_eq!(
        fixture.sent(),
        vec![sent("grant-s", format!("auto-session-{unix}-1"))]
    );
}

#[tokio::test]
async fn a_model_weekly_grant_is_used_for_the_model_window_only() {
    let (end, unix) = ends_in(3600);
    let model = || {
        vec![mock::grant(
            "grant-m",
            &end,
            json!({"gives_back_weekly": true}),
        )]
    };
    let fixture = Fixture::new(usage(80.0, 80.0, 0.0, model()), DAY).await;
    fixture.poll().await;
    assert_eq!(fixture.sent(), vec![], "the all-models week is not enough");
    fixture.server.set_usage(usage(0.0, 0.0, 30.0, model()));
    fixture.poll().await;
    assert_eq!(
        fixture.sent(),
        vec![sent("grant-m", format!("auto-model_weekly-{unix}-1"))]
    );
}

/// Claude refuses any grant but the one it names next. If that one does not
/// qualify itself, neither it nor the expiring one is sent.
#[tokio::test]
async fn nothing_is_sent_while_the_grant_named_next_does_not_qualify() {
    let (sooner, unix) = ends_in(3600);
    let (far, _) = ends_in(20 * 86_400);
    let naming = |next| {
        let grants = vec![
            mock::grant("grant-later", &far, json!({"type": "weekly"})),
            mock::grant("grant-sooner", &sooner, json!({"type": "weekly"})),
        ];
        usage_naming(0.0, 40.0, 0.0, grants, Some(next))
    };
    let fixture = Fixture::new(naming("grant-later"), DAY).await;
    fixture.poll().await;
    // A next grant that is not in the list cannot qualify either.
    fixture.server.set_usage(naming("grant-unlisted"));
    fixture.poll().await;
    assert_eq!(fixture.sent(), vec![]);
    fixture.server.set_usage(naming("grant-sooner"));
    fixture.poll().await;
    assert_eq!(
        fixture.sent(),
        vec![sent("grant-sooner", format!("auto-weekly-{unix}-1"))]
    );
}

#[tokio::test]
async fn of_two_qualifying_grants_the_one_named_next_is_used_first() {
    let (sooner, sooner_unix) = ends_in(10_800);
    let (later, later_unix) = ends_in(14_400);
    let first = mock::grant("grant-sooner", &sooner, json!({"type": "weekly"}));
    let second = mock::grant("grant-later", &later, json!({"type": "weekly"}));
    let both = vec![first.clone(), second];
    let body = usage_naming(0.0, 40.0, 0.0, both, Some("grant-later"));
    let fixture = Fixture::new(body, DAY).await;
    fixture.poll().await;
    let named = sent("grant-later", format!("auto-weekly-{later_unix}-1"));
    assert_eq!(fixture.sent(), vec![named.clone()]);

    let rest = usage_naming(0.0, 40.0, 0.0, vec![first], Some("grant-sooner"));
    fixture.server.set_usage(rest);
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    let other = sent("grant-sooner", format!("auto-weekly-{sooner_unix}-1"));
    assert_eq!(fixture.sent(), vec![named, other]);
}

#[tokio::test]
async fn two_equal_grants_of_one_account_are_both_used() {
    let (end, unix) = ends_in(10_800);
    let grant =
        |id: &str, left: i64| mock::grant(id, &end, json!({"type": "weekly", "resets_left": left}));
    let body = |left| {
        let grants = vec![grant("grant-1", left), grant("grant-2", 1)];
        usage(0.0, 40.0, 0.0, grants)
    };
    let fixture = Fixture::new(body(1), DAY).await;
    fixture.poll().await;
    let one = sent("grant-1", format!("auto-weekly-{unix}-1"));
    assert_eq!(fixture.sent(), vec![one.clone()]);
    fixture.server.set_usage(body(0));
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1, "not inside the 30 minutes");
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    let two = sent("grant-2", format!("auto-weekly-{unix}-1"));
    assert_eq!(fixture.sent(), vec![one, two]);
}

/// The id is worked out again after a restart, here also without the journal,
/// so it must not depend on anything held in memory.
#[tokio::test]
async fn the_request_id_names_neither_the_grant_nor_the_account() {
    let (end, _) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let mut fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![weekly]), DAY).await;
    fixture.poll().await;
    std::fs::remove_file(&fixture.journal).unwrap();
    fixture.restart();
    fixture.poll().await;
    let uses = fixture.sent();
    assert_eq!(uses.len(), 2);
    assert_eq!(uses[0], uses[1]);
    let id = &uses[0].1;
    assert!(id.ends_with("-2e2f77fd39013147"), "{id}");
    assert!(!id.contains("grant-w") && !id.contains(ACCOUNT), "{id}");
}

/// A lost reply whose use landed, after which Claude names another grant next.
/// The old request must still get its answer, or it would block that grant.
#[tokio::test]
async fn a_landed_request_is_resolved_even_if_another_grant_is_named_next() {
    let (end, unix) = ends_in(10_800);
    let body = |left: i64, next| {
        let first = json!({"type": "weekly", "resets_left": left, "resets_total": 2});
        let grants = vec![
            mock::grant("grant-1", &end, first),
            mock::grant("grant-2", &end, json!({"type": "weekly"})),
        ];
        usage_naming(0.0, 40.0, 0.0, grants, Some(next))
    };
    let mut fixture = Fixture::new(body(2, "grant-1"), DAY).await;
    fixture.server.set_reply(503, "{}");
    fixture.poll().await;
    fixture
        .server
        .set_reply(200, r#"{"result":"already_used"}"#);
    fixture.server.set_usage(body(1, "grant-2"));
    fixture.restart();
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    let first = sent("grant-1", format!("auto-weekly-{unix}-2"));
    assert_eq!(fixture.sent(), vec![first.clone(), first]);
    fixture.server.set_reply(200, r#"{"result":"reset"}"#);
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    assert_eq!(
        fixture.sent()[2..],
        [sent("grant-2", format!("auto-weekly-{unix}-1"))]
    );
}

#[tokio::test]
async fn the_request_id_is_the_same_after_a_lost_reply_and_a_restart() {
    let (end, unix) = ends_in(7200);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let mut fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![weekly]), DAY).await;
    fixture.server.set_reply(503, "{}");
    fixture.poll().await;
    let request = sent("grant-w", format!("auto-weekly-{unix}-1"));
    assert_eq!(fixture.sent(), vec![request.clone()]);
    assert_eq!(fixture.records()[0].status, JournalStatus::Pending);

    fixture
        .server
        .set_reply(200, r#"{"result":"already_used"}"#);
    fixture.restart();
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1, "a restart keeps the 30 minutes");
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    assert_eq!(fixture.sent(), vec![request.clone(), request]);
    let records = fixture.records();
    assert_eq!(records.len(), 1, "one use, one record");
    assert_eq!(records[0].status, JournalStatus::Resolved);
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 2);
}

/// The same use asked for again after a `not_limited` answer.
fn numbered((grant, first_id): &(String, String), number: u32) -> (String, String) {
    (grant.clone(), format!("{first_id}-{number}"))
}

const NOT_LIMITED: &str = r#"{"result":"not_limited","reason":"not_limited"}"#;
const RESET: &str = r#"{"result":"reset"}"#;

/// Claude uses a grant with `use_requires_limit` only at the limit. An answer
/// before that used nothing, so the use is asked for again under a new id, and
/// `reset` ends it.
#[tokio::test]
async fn not_limited_first_and_reset_later_uses_the_grant_once() {
    let (end, unix) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let fixture = Fixture::new(usage(0.0, 5.0, 0.0, vec![weekly]), DAY).await;
    fixture.server.set_reply(200, NOT_LIMITED);
    fixture.poll().await;
    let first = sent("grant-w", format!("auto-weekly-{unix}-1"));
    assert_eq!(fixture.sent(), vec![first.clone()]);

    fixture.server.set_reply(200, RESET);
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1, "the 30 minutes hold");
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    let used = vec![first.clone(), numbered(&first, 2)];
    assert_eq!(fixture.sent(), used);
    for _ in 0..2 {
        fixture.pass_the_spend_bound();
        fixture.poll().await;
    }
    assert_eq!(fixture.sent(), used, "`reset` is final");
}

#[tokio::test]
async fn the_number_of_a_request_after_not_limited_survives_a_restart() {
    let (end, unix) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let mut fixture = Fixture::new(usage(0.0, 5.0, 0.0, vec![weekly]), DAY).await;
    fixture.server.set_reply(200, NOT_LIMITED);
    let first = sent("grant-w", format!("auto-weekly-{unix}-1"));
    let mut expected = vec![first.clone()];
    for number in 2..=4 {
        fixture.poll().await;
        fixture.restart();
        fixture.poll().await;
        assert_eq!(fixture.sent(), expected, "a restart keeps the 30 minutes");
        fixture.pass_the_spend_bound();
        expected.push(numbered(&first, number));
    }
    // The newest number counts, not how many records are left.
    let mut records: Value =
        serde_json::from_slice(&std::fs::read(&fixture.journal).unwrap()).unwrap();
    records.as_array_mut().unwrap().remove(0);
    std::fs::write(&fixture.journal, records.to_string()).unwrap();
    fixture.poll().await;
    assert_eq!(fixture.sent(), expected);
}

#[tokio::test]
async fn a_lost_reply_after_not_limited_repeats_the_newest_id() {
    let (end, unix) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let mut fixture = Fixture::new(usage(0.0, 5.0, 0.0, vec![weekly]), DAY).await;
    let first = sent("grant-w", format!("auto-weekly-{unix}-1"));
    let newest = numbered(&first, 2);
    fixture.server.set_reply(200, NOT_LIMITED);
    fixture.poll().await;
    fixture.server.set_reply(503, "{}");
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    assert_eq!(fixture.sent(), vec![first.clone(), newest.clone()]);

    fixture
        .server
        .set_reply(200, r#"{"result":"already_used"}"#);
    fixture.pass_the_spend_bound();
    fixture.restart();
    fixture.poll().await;
    let all = vec![first, newest.clone(), newest];
    assert_eq!(fixture.sent(), all);
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    assert_eq!(fixture.sent(), all, "`already_used` is final");
}

/// The reply was lost but the use landed: Claude now states one reset fewer,
/// so the next use would have a new id. It must wait for the old request's
/// answer, which Claude gives without using anything.
#[tokio::test]
async fn a_lost_reply_whose_grant_was_used_is_resolved_before_any_new_use() {
    let (end, unix) = ends_in(10_800);
    let grants = |left: i64| {
        vec![mock::grant(
            "grant-w",
            &end,
            json!({"type": "weekly", "resets_left": left, "resets_total": 2}),
        )]
    };
    let mut fixture = Fixture::new(usage(0.0, 40.0, 0.0, grants(2)), DAY).await;
    fixture.server.set_reply(503, "{}");
    fixture.poll().await;
    let first = sent("grant-w", format!("auto-weekly-{unix}-2"));
    assert_eq!(fixture.sent(), vec![first.clone()]);

    fixture
        .server
        .set_reply(200, r#"{"result":"already_used"}"#);
    fixture.server.set_usage(usage(0.0, 3.0, 0.0, grants(1)));
    fixture.restart();
    fixture.poll().await;
    assert_eq!(
        fixture.sent().len(),
        1,
        "a pending request blocks a new use"
    );

    fixture.pass_the_spend_bound();
    fixture.poll().await;
    assert_eq!(
        fixture.sent(),
        vec![first.clone(), first],
        "the pending request is repeated, not replaced"
    );
    let records = fixture.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].status, JournalStatus::Resolved);
}

/// As above, with the used grant gone from the inventory and another one now
/// ending: the old request is answered first, under its own grant, and the
/// other grant then still gets a use of its own.
#[tokio::test]
async fn a_used_up_pending_grant_is_resolved_before_another_grant_is_used() {
    let (end, unix) = ends_in(10_800);
    let first = mock::grant("grant-1", &end, json!({"type": "weekly"}));
    let second = mock::grant("grant-2", &end, json!({"type": "session"}));
    let mut fixture = Fixture::new(usage(40.0, 40.0, 0.0, vec![first]), DAY).await;
    fixture.server.set_reply(503, "{}");
    fixture.poll().await;
    fixture
        .server
        .set_reply(200, r#"{"result":"already_used"}"#);
    fixture
        .server
        .set_usage(usage(40.0, 3.0, 0.0, vec![second]));
    fixture.restart();
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    let resolved = sent("grant-1", format!("auto-weekly-{unix}-1"));
    assert_eq!(fixture.sent(), vec![resolved.clone(), resolved]);

    fixture.server.set_reply(200, r#"{"result":"reset"}"#);
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    assert_eq!(
        fixture.sent()[2..],
        [sent("grant-2", format!("auto-session-{unix}-1"))]
    );
}

/// A fixture whose first use, of grant-1, got no answer. More than 30 minutes
/// later the process has restarted and Claude lists `grants` instead.
async fn unanswered_then(end: &str, grants: Vec<Value>) -> Fixture {
    let first = mock::grant("grant-1", end, json!({"type": "weekly"}));
    let mut fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![first]), DAY).await;
    fixture.server.set_reply(503, "{}");
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
    fixture.server.set_usage(usage(0.0, 40.0, 0.0, grants));
    fixture.restart();
    fixture.pass_the_spend_bound();
    fixture
}

const DECLINED: &str = r#"{"result":"unavailable","reason":"expired"}"#;

/// A grant that Claude still lists in a form that cannot be read is not gone:
/// its end is unknown, so repeating its request could use it.
#[tokio::test]
async fn a_pending_request_whose_grant_is_unreadable_is_not_repeated() {
    let (end, unix) = ends_in(10_800);
    let weekly = |id: &str, end: &str| mock::grant(id, end, json!({"type": "weekly"}));
    let later = weekly("grant-2", &end);
    let mut nameless = weekly("grant-1", &end);
    nameless.as_object_mut().unwrap().remove("id");
    let mut cut = vec![later.clone()];
    cut.resize(200, weekly("grant-x", &ends_in(-5).0));
    cut.push(weekly("grant-1", &end));
    for unknown in [
        vec![later.clone(), weekly("grant-1", "soon")],
        vec![later.clone(), nameless],
        cut,
    ] {
        let fixture = unanswered_then(&end, unknown).await;
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), 1);
        // Known to be gone, known to have ended, and only another row unread.
        for known in [
            vec![later.clone()],
            vec![later.clone(), weekly("grant-1", &ends_in(-5).0)],
            vec![later.clone(), weekly("grant-x", "soon")],
        ] {
            let sends = fixture.sent().len();
            fixture.server.set_usage(usage(0.0, 40.0, 0.0, known));
            fixture.provider.age_auto_use_wait(Duration::minutes(31));
            fixture.pass_the_spend_bound();
            fixture.poll().await;
            assert_eq!(
                fixture.sent()[sends..],
                [sent("grant-1", format!("auto-weekly-{unix}-1"))]
            );
        }
    }
}

/// Nothing was sent, so the wait is short: a reset can end within half an hour.
#[tokio::test]
async fn a_failed_lookup_is_tried_again_after_five_minutes() {
    let (end, _) = ends_in(1140);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    for changed_account in [false, true] {
        let body = usage(0.0, 40.0, 0.0, vec![weekly.clone()]);
        let fixture = Fixture::new(body, 1200).await;
        if changed_account {
            *fixture.source.next_accounts.lock().unwrap() = vec![ACCOUNT, "synthetic-replacement"];
        } else {
            fixture.server.set_profile(500, None);
        }
        fixture.poll().await;
        let known = Some(json!(mock::ORGANIZATION));
        fixture.server.set_profile(200, known);
        fixture.provider.age_auto_use_wait(Duration::minutes(4));
        fixture.poll().await;
        assert_eq!(fixture.sent(), vec![]);
        fixture.provider.age_auto_use_wait(Duration::minutes(2));
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), 1, "changed: {changed_account}");
    }
}

/// Whether the journal marks its first request as declined by Claude.
fn marked_declined(fixture: &Fixture) -> bool {
    let records: Value = serde_json::from_slice(&std::fs::read(&fixture.journal).unwrap()).unwrap();
    records[0]["claude_declined"] == json!(true)
}

/// The first send never arrived and its grant is gone. Claude's refusal of the
/// repeat proves that nothing was used, so the request must not block the
/// account's later grants for ever.
#[tokio::test]
async fn an_undecided_request_is_repeated_until_claude_declines_it() {
    let (end, unix) = ends_in(10_800);
    let ended = mock::grant("grant-1", &ends_in(-5).0, json!({"type": "weekly"}));
    let later = mock::grant("grant-2", &end, json!({"type": "weekly"}));
    for grants in [vec![later.clone()], vec![ended, later]] {
        let mut fixture = unanswered_then(&end, grants).await;
        fixture.server.set_reply(200, DECLINED);
        fixture.poll().await;
        let dead = sent("grant-1", format!("auto-weekly-{unix}-1"));
        assert_eq!(fixture.sent(), vec![dead.clone(), dead]);
        assert_eq!(fixture.records()[0].status, JournalStatus::Pending);
        assert!(marked_declined(&fixture));

        fixture.server.set_reply(200, r#"{"result":"reset"}"#);
        fixture.poll().await;
        fixture.restart();
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), 2, "the 30 minutes still apply");
        fixture.pass_the_spend_bound();
        fixture.poll().await;
        assert_eq!(
            fixture.sent()[2..],
            [sent("grant-2", format!("auto-weekly-{unix}-1"))]
        );
        let statuses: Vec<JournalStatus> = fixture.records().iter().map(|r| r.status).collect();
        assert_eq!(
            statuses,
            [JournalStatus::Abandoned, JournalStatus::Resolved]
        );
    }
}

/// A declined grant stays listed and still qualifies, but Claude now names
/// another one next. The declined request is over: repeating it would ask for
/// the grant that Claude refuses and hold the named one back.
#[tokio::test]
async fn a_declined_request_is_not_repeated_for_a_different_grant() {
    let (end, unix) = ends_in(10_800);
    let naming = |next| {
        let grants = vec![
            mock::grant("grant-1", &end, json!({"type": "weekly"})),
            mock::grant("grant-2", &end, json!({"type": "weekly"})),
        ];
        usage_naming(0.0, 40.0, 0.0, grants, Some(next))
    };
    let mut fixture = Fixture::new(naming("grant-1"), DAY).await;
    fixture.server.set_reply(200, DECLINED);
    fixture.poll().await;
    let one = sent("grant-1", format!("auto-weekly-{unix}-1"));
    assert_eq!(fixture.sent(), vec![one.clone()]);
    assert!(marked_declined(&fixture));

    fixture.server.set_reply(200, r#"{"result":"reset"}"#);
    fixture.server.set_usage(naming("grant-2"));
    fixture.restart();
    fixture.poll().await;
    assert_eq!(
        fixture.sent().len(),
        1,
        "a declined request holds the 30 minutes"
    );
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    let two = sent("grant-2", format!("auto-weekly-{unix}-1"));
    assert_eq!(fixture.sent(), vec![one, two]);
}

/// The same grant is asked for again under the request's first id, as for a new
/// press, but once in 30 minutes at most.
#[tokio::test]
async fn a_declined_request_for_the_same_grant_is_repeated_once_in_30_minutes() {
    let (end, unix) = ends_in(10_800);
    let weekly = mock::grant("grant-1", &end, json!({"type": "weekly"}));
    let mut fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![weekly]), DAY).await;
    fixture.server.set_reply(200, DECLINED);
    for sends in 1..=2 {
        fixture.poll().await;
        fixture.restart();
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), sends);
        assert!(marked_declined(&fixture));
        fixture.pass_the_spend_bound();
    }
    fixture.server.set_reply(200, r#"{"result":"reset"}"#);
    fixture.poll().await;
    let request = sent("grant-1", format!("auto-weekly-{unix}-1"));
    assert_eq!(fixture.sent(), vec![request; 3]);
    let records = fixture.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].status, JournalStatus::Resolved);
}

#[tokio::test]
async fn an_abandoned_request_holds_the_30_minutes() {
    let (end, unix) = ends_in(10_800);
    let later = mock::grant("grant-2", &end, json!({"type": "weekly"}));
    let mut fixture = unanswered_then(&end, vec![later]).await;
    let mut records: Value =
        serde_json::from_slice(&std::fs::read(&fixture.journal).unwrap()).unwrap();
    records[0]["status"] = json!("abandoned");
    records[0]["last_attempt_at"] = json!(Utc::now().to_rfc3339());
    std::fs::write(&fixture.journal, records.to_string()).unwrap();
    fixture.server.set_reply(200, r#"{"result":"reset"}"#);
    fixture.poll().await;
    fixture.restart();
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    assert_eq!(
        fixture.sent()[1..],
        [sent("grant-2", format!("auto-weekly-{unix}-1"))]
    );
}

/// Only Claude's decided refusal proves that the first send used nothing. After
/// any other answer the request is finished before another grant is used.
#[tokio::test]
async fn a_repeat_without_a_decided_refusal_is_finished_first() {
    let (end, _) = ends_in(10_800);
    let later = mock::grant("grant-2", &end, json!({"type": "weekly"}));
    for (status, reply) in [
        (200, r#"{"result":"cooldown","cooldown_until":null}"#),
        (401, "{}"),
        (403, "{}"),
        (429, "{}"),
        (503, "{}"),
        (200, r#"{"result":"something_new"}"#),
    ] {
        let mut fixture = unanswered_then(&end, vec![later.clone()]).await;
        fixture.server.set_reply(status, reply);
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), 2, "{status} {reply}");
        let status_after = fixture.records()[0].status;
        assert_eq!(status_after, JournalStatus::Pending, "{status} {reply}");
        fixture.restart();
        fixture.pass_the_spend_bound();
        fixture.poll().await;
        let grants: Vec<String> = fixture.sent().into_iter().map(|(grant, _)| grant).collect();
        assert_eq!(grants, ["grant-1"; 3], "{status} {reply}");
    }
}

/// A pending request whose own grant is still there but does not qualify could
/// use that grant if it were repeated.
#[tokio::test]
async fn a_pending_request_for_a_grant_that_does_not_qualify_is_not_repeated() {
    let (end, _) = ends_in(10_800);
    let (far, _) = ends_in(20 * 86_400);
    let with_session_end = |session_end: &str| {
        let grants = vec![
            mock::grant("grant-far", session_end, json!({"type": "session"})),
            mock::grant("grant-w", &end, json!({"type": "weekly"})),
        ];
        usage(40.0, 40.0, 0.0, grants)
    };
    let mut fixture = Fixture::new(with_session_end(&far), 0).await;
    fixture.poll().await;
    fixture.server.set_reply(503, "{}");
    assert!(fixture
        .press("phone-request-0001", "session")
        .await
        .is_err());
    fixture.server.set_reply(200, r#"{"result":"reset"}"#);
    fixture.set(DAY);
    fixture.restart();
    fixture.pass_the_spend_bound();
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);

    // Once it qualifies itself, the pending request is the one repeated.
    fixture.server.set_usage(with_session_end(&end));
    fixture.poll().await;
    assert_eq!(
        fixture.sent()[1..],
        [sent("grant-far", "phone-request-0001".to_string())]
    );
}

#[tokio::test]
async fn a_manual_and_an_automatic_use_block_each_other_for_30_minutes() {
    let (end, unix) = ends_in(10_800);
    let grants = vec![
        mock::grant("grant-s", &end, json!({"type": "session"})),
        mock::grant("grant-w", &end, json!({"type": "weekly"})),
    ];
    let body = usage(0.0, 40.0, 0.0, grants);

    let pressed_first = Fixture::new(body.clone(), 0).await;
    pressed_first.poll().await;
    pressed_first
        .press("phone-request-0001", "session")
        .await
        .unwrap();
    pressed_first.set(DAY);
    pressed_first.poll().await;
    assert_eq!(pressed_first.sent().len(), 1, "the press holds it back");
    pressed_first.pass_the_spend_bound();
    pressed_first.poll().await;
    let automatic = sent("grant-w", format!("auto-weekly-{unix}-1"));
    assert_eq!(pressed_first.sent().len(), 2);
    assert_eq!(pressed_first.sent()[1], automatic);

    let used_first = Fixture::new(body, DAY).await;
    used_first.poll().await;
    assert_eq!(used_first.sent(), vec![automatic]);
    assert!(matches!(
        used_first.press("phone-request-0001", "session").await,
        Err(SavedResetError::RecentlyReset(_))
    ));
    assert_eq!(used_first.sent().len(), 1);
}

#[tokio::test]
async fn setting_zero_between_two_polls_stops_the_next_use() {
    let (end, _) = ends_in(10_800);
    let weekly = |left: i64| {
        let extra = json!({"type": "weekly", "resets_left": left, "resets_total": 2});
        usage(0.0, 40.0, 0.0, vec![mock::grant("grant-w", &end, extra)])
    };
    let fixture = Fixture::new(weekly(2), DAY).await;
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
    fixture.pass_the_spend_bound();
    fixture.server.set_usage(weekly(1));
    fixture.set(0);
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
    fixture.set(DAY);
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 2);
}

/// Apply `change` to the settings while a use waits for the organization
/// lookup, its last step before the journal. Nothing may be written or sent,
/// for a new use and for a repeated unanswered request, and the account must
/// not be held back once the setting allows a use again.
async fn withdrawn_while_a_use_is_being_prepared(change: impl Fn(&LiveQuotaConfig)) {
    let (end, _) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    for repeated in [false, true] {
        let body = usage(0.0, 40.0, 0.0, vec![weekly.clone()]);
        let mut fixture = Fixture::new(body, DAY).await;
        if repeated {
            fixture.server.set_reply(503, "{}");
            fixture.poll().await;
            fixture.server.set_reply(200, r#"{"result":"reset"}"#);
            fixture.restart();
            fixture.pass_the_spend_bound();
        }
        let journal = std::fs::read(&fixture.journal).ok();
        let (sent, lookups) = (fixture.sent().len(), fixture.server.profile_reads());

        let held = fixture.server.hold_profiles();
        let attempt = fixture.provider.fetch_handle(&handle()).await;
        assert!(attempt.usage.is_ok());
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while fixture.server.profile_reads() == lookups {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the use must reach the organization lookup");
        change(&fixture.live);
        drop(held);
        fixture.provider.settle_auto_uses().await;
        assert_eq!(fixture.sent().len(), sent, "repeated: {repeated}");
        assert_eq!(std::fs::read(&fixture.journal).ok(), journal);

        fixture.set(DAY);
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), sent + 1, "repeated: {repeated}");
    }
}

#[tokio::test]
async fn nothing_is_sent_when_the_setting_becomes_zero_during_the_lookup() {
    withdrawn_while_a_use_is_being_prepared(|live| {
        live.apply_managed(Ok(settings(0)));
    })
    .await;
}

#[tokio::test]
async fn nothing_is_sent_when_the_setting_becomes_too_short_during_the_lookup() {
    withdrawn_while_a_use_is_being_prepared(|live| {
        live.apply_managed(Ok(settings(3600)));
    })
    .await;
}

#[tokio::test]
async fn nothing_is_sent_when_the_settings_are_refused_during_the_lookup() {
    withdrawn_while_a_use_is_being_prepared(|live| {
        live.apply_managed(Err("refused".into()));
    })
    .await;
}

/// Nobody has looked at the file since it broke, so the use itself has to.
#[tokio::test]
async fn nothing_is_sent_while_the_settings_file_is_broken() {
    let (end, _) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let mut fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![weekly]), DAY).await;
    let (broken, check) = crate::config::breakable_file();
    fixture.live = fixture.live.clone().with_user_file(check);
    fixture.restart();
    broken.store(true, std::sync::atomic::Ordering::SeqCst);
    fixture.poll().await;
    assert!(fixture.sent().is_empty());

    broken.store(false, std::sync::atomic::Ordering::SeqCst);
    fixture.live.check_user_file();
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
}

/// Block this thread until `reached` is true. The runtime's other threads go on.
fn block_until(what: &str, reached: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !reached() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// The last moment to stop a use: it has passed every earlier check and waits
/// for the journal lock when the setting is withdrawn. Two worker threads,
/// because the waiting use blocks one and the mock server needs another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setting_withdrawn_while_a_use_waits_for_the_journal_stops_it() {
    let (end, _) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    for (repeated, view) in [
        (false, Ok(settings(0))),
        (true, Ok(settings(0))),
        (false, Err("refused".to_string())),
    ] {
        let body = usage(0.0, 40.0, 0.0, vec![weekly.clone()]);
        let mut fixture = Fixture::new(body, DAY).await;
        if repeated {
            fixture.server.set_reply(503, "{}");
            fixture.poll().await;
            fixture.server.set_reply(200, r#"{"result":"reset"}"#);
            fixture.restart();
            fixture.pass_the_spend_bound();
        }
        let journal = std::fs::read(&fixture.journal).ok();
        let (sent, lookups) = (fixture.sent().len(), fixture.server.profile_reads());

        let held = fixture.server.hold_profiles();
        let attempt = fixture.provider.fetch_handle(&handle()).await;
        assert!(attempt.usage.is_ok());
        {
            let coordinator = fixture.provider.reset_coordinator().unwrap();
            block_until("the use must reach the organization lookup", || {
                fixture.server.profile_reads() > lookups
            });
            let lock = coordinator.hold_journal();
            assert_eq!(coordinator.reservations_reached(), 0);
            drop(held);
            block_until("the use must reach the journal lock", || {
                coordinator.reservations_reached() == 1
            });
            fixture.live.apply_managed(view);
            drop(lock);
        }
        fixture.provider.settle_auto_uses().await;
        assert_eq!(fixture.sent().len(), sent, "repeated: {repeated}");
        assert_eq!(std::fs::read(&fixture.journal).ok(), journal);

        fixture.set(DAY);
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), sent + 1, "no backoff after it");
    }
}

#[tokio::test]
async fn no_spend_when_the_settings_cannot_be_read_or_applied() {
    let (end, _) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![weekly]), 0).await;
    let path = fixture.temp.path().join("settings.jsonc");
    let armed = r#"{"claude":{"auto_use_resets":86400}}"#;
    let mut reloader = ConfigReloader::new(
        path.clone(),
        Box::new(|text: &str| serde_json::from_str(text).map_err(|error| error.to_string())),
        fixture.live.clone(),
    );
    let write = |text: &str| std::fs::write(&path, text).unwrap();
    write(armed);
    reloader.check();
    write("{");
    reloader.check();
    fixture.poll().await;
    std::fs::remove_file(&path).unwrap();
    reloader.check();
    fixture.poll().await;
    fixture.set(DAY);
    fixture.live.apply_managed(Err("refused".into()));
    fixture.poll().await;
    assert_eq!(fixture.sent(), vec![]);
    write(armed);
    reloader.check();
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
}

#[tokio::test]
async fn a_changed_served_identity_sends_nothing() {
    let (end, _) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let mut fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![weekly]), DAY).await;
    // The poll reads one account and the use would be served another.
    *fixture.source.next_accounts.lock().unwrap() = vec![ACCOUNT, "synthetic-replacement"];
    fixture.poll().await;
    assert!(
        fixture.source.next_accounts.lock().unwrap().is_empty(),
        "the use must ask the vault again"
    );
    assert_eq!(fixture.sent(), vec![]);
    fixture.restart();
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);
}

#[tokio::test]
async fn a_refusal_holds_the_next_request_back_for_thirty_minutes() {
    let (end, unix) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    for (status, reply) in [
        (200, r#"{"result":"unavailable","reason":"tier"}"#),
        (200, r#"{"result":"cooldown","cooldown_until":null}"#),
        (401, r#"{"error":"expired"}"#),
        (429, "{}"),
    ] {
        let body = usage(0.0, 40.0, 0.0, vec![weekly.clone()]);
        let mut fixture = Fixture::new(body, DAY).await;
        fixture.server.set_reply(status, reply);
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), 1, "{status} {reply}");
        // The journal alone would now allow a repeat; the refusal does not.
        fixture.pass_the_spend_bound();
        fixture.provider.age_auto_use_wait(Duration::minutes(6));
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), 1, "{status} {reply}");
        let reports = fixture.source.reports.lock().unwrap().clone();
        let expected = if status == 401 {
            vec![(401, mock::RECORD_VERSION)]
        } else {
            vec![]
        };
        assert_eq!(reports, expected, "{status}");
        fixture.restart();
        fixture.server.set_reply(200, r#"{"result":"reset"}"#);
        fixture.poll().await;
        let request = sent("grant-w", format!("auto-weekly-{unix}-1"));
        assert_eq!(fixture.sent(), vec![request.clone(), request]);
    }
}

#[tokio::test]
async fn a_stated_cooldown_end_decides_when_to_send_again() {
    let (end, _) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    for (cooldown_until, sends) in [(ends_in(7200).0, 1), (ends_in(-1).0, 2)] {
        let body = usage(0.0, 40.0, 0.0, vec![weekly.clone()]);
        let fixture = Fixture::new(body, DAY).await;
        let reply = json!({"result": "cooldown", "cooldown_until": cooldown_until});
        fixture.server.set_reply(200, &reply.to_string());
        fixture.poll().await;
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), 1, "never inside the spend bound");
        fixture.pass_the_spend_bound();
        fixture.poll().await;
        assert_eq!(fixture.sent().len(), sends, "{cooldown_until}");
    }
}

#[tokio::test]
async fn two_accounts_with_equal_grants_each_use_their_own_under_their_own_id() {
    let (end, unix) = ends_in(10_800);
    let one = mock::grant("grant-one", &end, json!({"type": "weekly"}));
    let two = mock::grant("grant-two", &end, json!({"type": "weekly"}));
    let fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![one]), DAY).await;
    fixture
        .server
        .set_usage_for(OTHER_BEARER, usage(0.0, 40.0, 0.0, vec![two]));
    let other = CredentialHandle::scoped(OTHER_ID, "oauth");
    for _ in 0..2 {
        fixture.poll().await;
        fixture.poll_handle(&other).await;
    }
    assert_eq!(
        fixture.sent(),
        vec![
            sent("grant-one", format!("auto-weekly-{unix}-1")),
            sent("grant-two", format!("auto-weekly-{unix}-1")),
        ]
    );
    let by_other: Vec<bool> = fixture
        .server
        .redeems()
        .iter()
        .map(|request| request.contains(OTHER_BEARER))
        .collect();
    assert_eq!(by_other, [false, true]);
    let accounts: Vec<String> = fixture
        .records()
        .into_iter()
        .map(|record| record.account_id)
        .collect();
    assert_eq!(accounts, [ACCOUNT, OTHER_ACCOUNT]);
}

#[tokio::test]
async fn the_published_reading_is_the_same_with_the_setting_on_and_off() {
    let (end, _) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let body = usage(12.0, 40.0, 7.0, vec![weekly]);
    let off = Fixture::new(body.clone(), 0).await;
    let on = Fixture::new(body, DAY).await;
    let reading = |attempt: FetchAttempt| {
        (
            serde_json::to_value(attempt.usage.unwrap()).unwrap(),
            serde_json::to_value(attempt.saved_resets).unwrap(),
        )
    };
    let published = reading(off.poll().await);
    assert_eq!(reading(on.poll().await), published);
    assert_eq!(on.sent().len(), 1);
    assert_eq!(off.sent().len(), 0);
    assert_eq!(published.0["secondary"]["usedPercent"], 40.0);
}

/// A poll hands over its reading while Claude has not answered the use yet.
#[tokio::test]
async fn a_slow_answer_does_not_hold_the_reading_back() {
    let (end, _) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![weekly]), DAY).await;
    let held = fixture.server.hold_redeems();
    // The second poll finds the first use still unanswered and starts no other.
    for _ in 0..2 {
        let attempt = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            fixture.provider.fetch_handle(&handle()),
        )
        .await
        .expect("the poll must not wait for the use");
        assert!(attempt.usage.is_ok());
    }
    drop(held);
    fixture.provider.settle_auto_uses().await;
    assert_eq!(fixture.sent().len(), 1);
}

/// One line per use and per change of the withheld reason, and no grant id,
/// label or email in any line, and none in the journal once a use is decided.
#[test]
fn logs_state_each_use_and_each_new_reason_without_identifying_the_grant() {
    const CHILD: &str = "INSULA_TEST_CLAUDE_AUTO_USE_CHILD";
    // The form of the Codex lines, which readers match on.
    const WITHHELD: &str = "claude reset withheld for account_id=synthetic-claude-account reason=";
    if std::env::var_os(CHILD).is_some() {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(logged_scenario());
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "claude_resets::auto_use_tests::logs_state_each_use_and_each_new_reason_without_identifying_the_grant",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    let lines: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("saved reset ending"))
        .collect();
    let words: Vec<&str> = lines
        .iter()
        .map(|line| match line.split_once(WITHHELD) {
            Some((_, reason)) => reason.split_once(": ").unwrap().0,
            None => line.rsplit(": ").next().unwrap(),
        })
        .collect();
    assert_eq!(
        words,
        [
            "window_not_used",
            "not_usable_now",
            "not_next_grant",
            "lookup_failed",
            "refused",
            "backoff",
            "spend_bound",
            "nothing_to_reset",
            "limit_not_reached",
            "reset",
            "spend_bound",
        ],
        "{stderr}"
    );
    for line in &lines {
        assert!(line.contains("weekly"), "{line}");
        assert!(
            line.contains(WITHHELD) || line.contains(handle().stable_id()),
            "{line}"
        );
    }
    for private in [
        "grant-private",
        "grant-other",
        "synthetic grant label",
        "example.com",
        BEARER,
    ] {
        assert!(!stderr.contains(private), "{private} in {stderr}");
    }
}

async fn logged_scenario() {
    let (end, _) = ends_in(10_800);
    let (later, _) = ends_in(20 * 86_400);
    let private = mock::grant("grant-private", &end, json!({"type": "weekly"}));
    let other = mock::grant("grant-other", &later, json!({"type": "weekly"}));
    let mut unusable = private.clone();
    unusable["usable_now"] = json!(false);
    let both = vec![private, other];

    let mut fixture = Fixture::new(usage(0.0, 0.0, 0.0, both.clone()), DAY).await;
    for body in [
        usage(0.0, 0.0, 0.0, both.clone()),
        usage(0.0, 40.0, 0.0, vec![unusable]),
        usage_naming(0.0, 40.0, 0.0, both.clone(), Some("grant-other")),
    ] {
        fixture.server.set_usage(body);
        fixture.poll().await;
        fixture.poll().await;
    }
    fixture.server.set_usage(usage(0.0, 40.0, 0.0, both));
    // The wait after a failed lookup is not a new reason.
    fixture.server.set_profile(500, None);
    for _ in 0..3 {
        fixture.poll().await;
    }
    let known = Some(json!(mock::ORGANIZATION));
    fixture.server.set_profile(200, known);
    fixture.restart();
    fixture.server.set_reply(
        403,
        r#"{"error":"grant-private (synthetic grant label) was rejected"}"#,
    );
    for _ in 0..3 {
        fixture.poll().await;
    }
    fixture.restart();
    fixture.poll().await;
    for reply in [NOT_LIMITED, RESET] {
        fixture.server.set_reply(200, reply);
        fixture.pass_the_spend_bound();
        for _ in 0..3 {
            fixture.poll().await;
        }
    }
    assert_eq!(fixture.sent().len(), 3);
    let journal = std::fs::read_to_string(&fixture.journal).unwrap();
    for private in ["grant-", "synthetic grant label", "example.com"] {
        assert!(!journal.contains(private), "{journal}");
    }
}

/// The scheduler polls the account at once after a request, also when its
/// answer was lost, and only then.
#[tokio::test]
async fn an_account_is_due_once_after_each_automatic_request() {
    let (end, _) = ends_in(10_800);
    let weekly = mock::grant("grant-w", &end, json!({"type": "weekly"}));
    let fixture = Fixture::new(usage(0.0, 0.0, 0.0, vec![weekly.clone()]), DAY).await;
    fixture.poll().await;
    assert_eq!(fixture.provider.take_redeemed_accounts(), [""; 0]);

    fixture
        .server
        .set_usage(usage(0.0, 40.0, 0.0, vec![weekly]));
    for (status, reply) in [(503, "{}"), (200, RESET)] {
        fixture.server.set_reply(status, reply);
        fixture.provider.age_auto_use_wait(Duration::minutes(31));
        fixture.poll().await;
        assert_eq!(fixture.provider.take_redeemed_accounts(), [ACCOUNT]);
        // The next poll is held back by the 30 minutes and sends nothing.
        fixture.poll().await;
        assert_eq!(fixture.provider.take_redeemed_accounts(), [""; 0]);
        fixture.pass_the_spend_bound();
    }
    assert_eq!(fixture.sent().len(), 2);
}

/// The vault can name one login first by its account alone and later with the
/// organization. The 30 minutes after a use hold through that change.
#[tokio::test]
async fn a_use_holds_the_30_minutes_when_the_account_id_gains_its_organization() {
    let (end, _) = ends_in(10_800);
    let weekly = |id: &str| mock::grant(id, &end, json!({"type": "weekly"}));
    let login = "00000000-0000-4000-8000-0000000000b2";
    let with_organization: &'static str =
        Box::leak(format!("{login}:{}", mock::ORGANIZATION).into_boxed_str());
    let fixture = Fixture::new(usage(0.0, 40.0, 0.0, vec![weekly("grant-a")]), DAY).await;
    *fixture.source.next_accounts.lock().unwrap() = vec![login; 50];
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1);

    *fixture.source.next_accounts.lock().unwrap() = vec![with_organization; 50];
    fixture
        .server
        .set_usage(usage(0.0, 40.0, 0.0, vec![weekly("grant-b")]));
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 1, "a second use inside 30 minutes");
    fixture.pass_the_spend_bound();
    fixture.provider.age_auto_use_wait(Duration::minutes(31));
    fixture.poll().await;
    assert_eq!(fixture.sent().len(), 2);
}

/// Two organizations of one login are separate accounts. A name without the
/// organization can be either of them.
#[test]
fn a_claude_use_holds_back_the_same_login_unless_both_name_other_organizations() {
    for (used, asked, held) in [
        ("login", "login", true),
        ("login", "login:one", true),
        ("login:one", "login", true),
        ("login:one", "login:one", true),
        ("login:one", "login:two", false),
        ("login", "other", false),
        ("login:one", "other:one", false),
    ] {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-claude-auto", "names");
        let journal = RedemptionJournal::new(temp.path().join("redemptions.json"));
        let now = Utc::now();
        let reserve = |account, request| {
            journal
                .reserve_manual_with_grant("claude", account, request, now, Some("grant-a"))
                .unwrap()
        };
        reserve(used, "request-one");
        let answer = reserve(asked, "request-two");
        assert_eq!(
            matches!(answer, ManualReservation::RecentlyReset(_)),
            held,
            "{used} then {asked}"
        );
    }
}
