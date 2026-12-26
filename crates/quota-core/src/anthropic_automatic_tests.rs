//! Claude through the shared rule: the real provider over the stand-in for
//! Anthropic's endpoints.

use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::claude_resets::mock::{self, MockAnthropic, MockSource};
use crate::codex_resets::RedemptionJournal;
use crate::saved_resets::{Answer, AutomaticUse, Question, Reason, Why};
use crate::Registry;

/// Provider text with an address: it must not get anywhere.
const PROVIDER_TEXT: &str = "no reset for somebody@example.com";

struct Fixture {
    server: MockAnthropic,
    registry: Arc<Registry>,
    journal: RedemptionJournal,
    uses: tokio::sync::mpsc::UnboundedReceiver<AutomaticUse>,
    _temp: crate::tests::ResetTempDir,
}

fn ends_in(hours: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::hours(hours)).to_rfc3339()
}

/// At the weekly limit for 30 hours; the five hours have room.
fn at_weekly_limit(grants: Vec<Value>, next: Option<&str>) -> String {
    json!({
        "five_hour": {"utilization": 10, "resets_at": ends_in(1)},
        "seven_day": {"utilization": 100, "utilization_precise": 100.0, "resets_at": ends_in(30)},
        "cedar_ember": mock::eligible(grants, next),
    })
    .to_string()
}

fn weekly(id: &str, ends_in_hours: i64) -> Value {
    mock::grant(id, &ends_in(ends_in_hours), json!({"type": "weekly"}))
}

impl Fixture {
    async fn new(claude: Value, usage: String) -> Self {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-saved-resets", "claude");
        let journal = RedemptionJournal::new(temp.path().join("redemptions.json"));
        let server = MockAnthropic::start(usage).await;
        let config: QuotaConfig = serde_json::from_value(json!({ "claude": claude })).unwrap();
        let config = LiveQuotaConfig::new(config);
        let provider = AnthropicProvider::redemption_fixture(
            Arc::new(MockSource::default()),
            &server.base,
            temp.path().join("redemptions.json"),
            None,
        )
        .with_config(config.clone());
        provider
            .handle_loader
            .install_rows_for_test(&[(mock::CREDENTIAL_ID, "oauth")]);
        let started = provider.clone();
        let registry = Registry::new(vec![Box::new(provider)]).with_live_config_for_test(config);
        let uses = registry.automatic_saved_reset_uses();
        registry.refresh_tick(&CancellationToken::new()).await;
        started.settle_auto_uses().await;
        registry.refresh_tick(&CancellationToken::new()).await;
        Self {
            server,
            registry: Arc::new(registry),
            journal,
            uses,
            _temp: temp,
        }
    }

    async fn ask(&self) -> Answer {
        let params = json!({"provider": "claude", "credential_refs": [mock::CREDENTIAL_ID]});
        self.registry
            .request_saved_reset(Question::from_params(&params).unwrap())
            .await
    }

    /// The grant and the request id of each use sent.
    fn sent(&self) -> Vec<(String, String)> {
        let bodies = self.server.redeems().into_iter().map(|request| {
            serde_json::from_str::<Value>(request.split_once("\r\n\r\n").unwrap().1).unwrap()
        });
        let word = |body: &Value, name: &str| body[name].as_str().unwrap().to_owned();
        bodies
            .map(|body| (word(&body, "grant_id"), word(&body, "request_id")))
            .collect()
    }
}

fn when_work_stops() -> Value {
    json!({"saved_resets": "when_work_stops"})
}

#[tokio::test]
async fn a_use_names_the_grant_that_ends_first_under_its_own_id() {
    let grants = vec![weekly("grant-later", 400), weekly("grant-first", 300)];
    let fixture = Fixture::new(when_work_stops(), at_weekly_limit(grants, None)).await;
    let answer = fixture.ask().await;
    let sent = fixture.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "grant-first");
    assert!(sent[0].1.starts_with("auto-weekly-"), "{}", sent[0].1);
    assert!(!sent[0].1.contains("grant-first"));
    let reply = answer.to_reply();
    assert_eq!(reply["result"]["outcome"], "used");
    assert_eq!(reply["result"]["kind"], "weekly");
    assert_eq!(reply["result"]["credential_ref"], mock::CREDENTIAL_ID);
    assert_eq!(reply["result"]["remaining"], 1);
    assert!(!reply.to_string().contains("grant-first"));
}

/// Claude rounds up, so its whole 100 alone can stand for 99.1. Neither waiting
/// work nor a reset that ends within two days uses one on that.
#[tokio::test]
async fn a_rounded_100_is_not_the_limit() {
    for (precise, used) in [
        (Value::Null, false),
        (json!(99.1), false),
        // Not this window's figure.
        (json!(1.0), false),
        (json!(100.0), true),
    ] {
        let usage = at_weekly_limit(vec![weekly("grant-w", 40)], None);
        let mut usage: Value = serde_json::from_str(&usage).unwrap();
        usage["seven_day"]["utilization_precise"] = precise.clone();
        let fixture = Fixture::new(when_work_stops(), usage.to_string()).await;
        fixture.registry.apply_saved_reset_rule("claude").await;
        assert_eq!(fixture.sent().len(), usize::from(used), "{precise}");
        if !used {
            let answer = fixture.ask().await.to_reply();
            assert_eq!(answer["result"]["reason"], "account_has_room", "{precise}");
            assert!(fixture.sent().is_empty(), "{precise}");
        }
    }
}

/// Claude refuses every grant but the one it names next.
#[tokio::test]
async fn only_the_grant_that_claude_names_next_is_used() {
    let grants = || vec![weekly("grant-first", 300), weekly("grant-later", 400)];
    let usage = at_weekly_limit(grants(), Some("grant-later"));
    let fixture = Fixture::new(when_work_stops(), usage).await;
    assert_eq!(fixture.ask().await.to_reply()["result"]["outcome"], "used");
    assert_eq!(fixture.sent()[0].0, "grant-later");

    let usage = at_weekly_limit(grants(), Some("grant-unlisted"));
    let fixture = Fixture::new(when_work_stops(), usage).await;
    let answer = fixture.ask().await.to_reply();
    assert_eq!(answer["result"]["reason"], "no_fitting_reset");
}

#[tokio::test]
async fn a_refusal_is_a_decision_and_an_unclear_answer_is_a_doubt() {
    let cooldown = format!(
        r#"{{"result":"cooldown","cooldown_until":"{}"}}"#,
        ends_in(2)
    );
    for (status, body, expected) in [
        (400, PROVIDER_TEXT, Reason::Declined),
        (429, PROVIDER_TEXT, Reason::Declined),
        (200, r#"{"result":"not_limited"}"#, Reason::Declined),
        (200, r#"{"result":"already_used"}"#, Reason::Declined),
        (
            200,
            r#"{"result":"ineligible","reason":"x"}"#,
            Reason::Declined,
        ),
        (200, cooldown.as_str(), Reason::Declined),
        (503, PROVIDER_TEXT, Reason::InDoubt),
        (200, PROVIDER_TEXT, Reason::InDoubt),
        (200, r#"{"result":"a_new_word"}"#, Reason::InDoubt),
    ] {
        let usage = at_weekly_limit(vec![weekly("grant-w", 300)], None);
        let mut fixture = Fixture::new(when_work_stops(), usage).await;
        fixture.server.set_reply(status, body);
        let answer = fixture.ask().await;
        let Answer::None(refusal) = &answer else {
            panic!("{status} {body}: {answer:?}");
        };
        assert_eq!(refusal.reason, expected, "{status} {body}");
        // Claude's own cooldown says until when.
        assert_eq!(refusal.retry_after.is_some(), body == cooldown);
        assert!(!answer.to_reply().to_string().contains("example.com"));
        assert!(fixture.uses.try_recv().is_err());
        let records = serde_json::to_value(fixture.journal.records().unwrap()).unwrap();
        assert!(!records.to_string().contains("example.com"));
        let open = records[0]["status"] == "pending" && records[0]["claude_declined"] != true;
        assert_eq!(open, expected == Reason::InDoubt, "{status} {body}");
    }
}

/// Without the sign-in's organization there's nowhere to send it.
#[tokio::test]
async fn an_unknown_organization_sends_nothing() {
    let usage = at_weekly_limit(vec![weekly("grant-w", 300)], None);
    let fixture = Fixture::new(when_work_stops(), usage).await;
    fixture.server.set_profile(200, None);
    let answer = fixture.ask().await.to_reply();
    assert_eq!(
        answer["result"],
        json!({"outcome": "none", "reason": "failed"})
    );
    assert!(fixture.sent().is_empty());
    assert!(fixture.journal.records().unwrap().is_empty());
}

/// A use by the older setting still works as it did, and gets its notice.
#[tokio::test]
async fn a_use_by_the_older_setting_is_announced() {
    let usage = at_weekly_limit(vec![weekly("grant-w", 1)], None);
    let mut fixture = Fixture::new(json!({"auto_use_resets": 86_400}), usage).await;
    let sent = fixture.sent();
    assert_eq!(sent.len(), 1);
    let used = fixture.uses.try_recv().unwrap();
    assert_eq!(used.credential_ref.as_deref(), Some(mock::CREDENTIAL_ID));
    assert_eq!(used.request_id, sent[0].1);
    assert_eq!((used.why, used.remaining), (Why::BeforeExpiry, Some(0)));
    let records = serde_json::to_value(fixture.journal.records().unwrap()).unwrap();
    assert!(
        records[0].get("automatic").is_none(),
        "its records stay as they were"
    );
}
