//! `usage.request_saved_reset` and `savedResetUse` over the wire: who may ask,
//! the exact form, and the sample set for their readers. Anthropic is a local
//! stand-in.

use super::saved_reset_tests::{bind, callosum};
use super::*;
use quota_core::anthropic::AnthropicProvider;
use quota_core::claude_resets::mock::{self, MockAnthropic, MockSource};
use quota_core::codex_resets::ResetCoordinator;
use quota_core::provider::{CredentialHandle, FetchAttempt, HandlesError, UsageProvider};
use quota_core::saved_resets::{Answer, OrderResult, Question, Reason, Refusal, SavedResetOrder};
use saved_reset_request::REQUEST_SAVED_RESET_OP;

/// The real Claude provider with one vault account.
struct Lane(AnthropicProvider);

#[async_trait::async_trait]
impl UsageProvider for Lane {
    fn name(&self) -> &str {
        "claude"
    }
    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![CredentialHandle::scoped(mock::CREDENTIAL_ID, "oauth")])
    }
    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        self.0.fetch_handle(handle).await
    }
    fn reset_journal(&self) -> Option<Arc<ResetCoordinator>> {
        self.0.reset_journal()
    }
    async fn send_saved_reset(&self, order: SavedResetOrder) -> OrderResult {
        self.0.send_saved_reset(order).await
    }
}

struct Fixture {
    server: MockAnthropic,
    registry: Arc<Registry>,
    _journal: tempfile::TempDir,
}

fn settings(document: Value) -> LiveQuotaConfig {
    LiveQuotaConfig::new(parse_quota_config(&document.to_string()).unwrap())
}

/// One account at both limits, with a full reset.
async fn fixture() -> Fixture {
    let journal = tempfile::tempdir().unwrap();
    let grant = mock::grant(
        "grant-full",
        "2099-01-01T00:00:00Z",
        json!({"type": "full"}),
    );
    let server = MockAnthropic::start(mock::usage_body(mock::eligible(vec![grant], None))).await;
    let config = settings(json!({"claude": {"saved_resets": "when_work_stops"}}));
    let provider = AnthropicProvider::redemption_fixture(
        Arc::new(MockSource::default()),
        &server.base,
        journal.path().join("redemptions.json"),
        Some(REDEEMED_AT.parse().unwrap()),
    )
    .with_config(config.clone());
    let registry = Registry::new(vec![Box::new(Lane(provider))]).with_live_config_for_test(config);
    registry.refresh_tick(&CancellationToken::new()).await;
    Fixture {
        server,
        registry: Arc::new(registry),
        _journal: journal,
    }
}

const REDEEMED_AT: &str = "2026-12-23T14:55:55.037Z";

fn routing() -> Value {
    json!({"kind": "reserved", "module_id": "striatum"})
}

fn question() -> Value {
    json!({"provider": "claude", "credential_refs": [mock::CREDENTIAL_ID]})
}

async fn ask(wire: &mut Wire, epoch: u32, params: Value) -> (FrameType, Value) {
    let body = json!({"method": REQUEST_SAVED_RESET_OP, "params": params});
    let body = serde_json::to_vec(&body).unwrap();
    let frame = Frame::build(FrameType::Request, control_flags(), 5, epoch, 701, body);
    wire.send(frame.unwrap()).await;
    let reply = wire.recv().await;
    let body = serde_json::from_slice(&reply.body).unwrap();
    (reply.header.ty, body)
}

/// Only the principal that the daemon stamps counts. A harness, a session, the
/// scope's owner or an operator app's stamp doesn't help, and the caller hears
/// nothing about its parameters.
#[tokio::test]
async fn only_routing_may_ask_for_a_saved_reset() {
    let fixture = fixture().await;
    let mut wire = Wire::with_registry(false, 65536, fixture.registry.clone()).await;
    let reserved = |id: &str| json!({"kind": "reserved", "module_id": id});
    let others = [
        callosum(),
        reserved("broca"),
        reserved("claustrum"),
        reserved("prefrontal"),
        reserved("insula"),
        reserved("striatum2"),
        json!({"kind": "direct"}),
        json!({"kind": "unverified"}),
        Value::Null,
    ];
    let mut epoch = 0;
    for principal in others {
        epoch += 1;
        bind(&mut wire, epoch, principal.clone(), Some("striatum")).await;
        for params in [question(), json!({"provider": 5})] {
            let (ty, refusal) = ask(&mut wire, epoch, params).await;
            assert_eq!(ty, FrameType::Error, "{principal}");
            assert_eq!(refusal["code"], "forbidden", "{principal}");
        }
    }
    assert!(fixture.server.redeems().is_empty());

    epoch += 1;
    bind(&mut wire, epoch, routing(), Some("router")).await;
    let (ty, answer) = ask(&mut wire, epoch, question()).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(answer["result"]["outcome"], "used");
    // Another caller on the same channel doesn't inherit the permission.
    epoch += 1;
    bind(&mut wire, epoch, callosum(), Some("router")).await;
    for old_or_new in [epoch - 1, epoch] {
        let (_, refusal) = ask(&mut wire, old_or_new, question()).await;
        assert_eq!(refusal["code"], "forbidden");
    }
    assert_eq!(fixture.server.redeems().len(), 1);
    wire.stop().await;
    wire.finish().await;
}

#[tokio::test]
async fn the_answer_after_a_use_has_exactly_the_agreed_members() {
    let fixture = fixture().await;
    let mut wire = Wire::with_registry(false, 65536, fixture.registry.clone()).await;
    bind(&mut wire, 1, routing(), Some("router")).await;
    let mut params = question();
    params["a_new_member"] = json!({"ignored": true});
    let (_, answer) = ask(&mut wire, 1, params).await;
    let sent = fixture.server.redeems().remove(0);
    let sent: Value = serde_json::from_str(sent.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(
        answer,
        json!({"result": {
            "outcome": "used", "provider": "claude",
            "credential_ref": mock::CREDENTIAL_ID, "kind": "full",
            "request_id": sent["request_id"],
            "redeemed_at": "2026-12-23T14:55:55.037000000+00:00", "remaining": 0,
        }})
    );
    // The next question: the bounds, and for how long.
    let (_, answer) = ask(&mut wire, 1, question()).await;
    assert_eq!(answer["result"]["outcome"], "none");
    assert_eq!(answer["result"]["reason"], "recently_used");
    let wait = answer["result"]["retry_after_ms"].as_i64().unwrap();
    assert!((29 * 60_000..=30 * 60_000).contains(&wait), "{wait}");
    wire.stop().await;
    wire.finish().await;
}

#[tokio::test]
async fn a_malformed_question_is_refused() {
    let fixture = fixture().await;
    let mut wire = Wire::with_registry(false, 65536, fixture.registry.clone()).await;
    bind(&mut wire, 1, routing(), Some("router")).await;
    let ids = |count: usize| json!(vec!["oauth:synthetic"; count]);
    for params in [
        Value::Null,
        json!([]),
        json!({"credential_refs": ids(1)}),
        json!({"provider": "deepseek", "credential_refs": ids(1)}),
        json!({"provider": "claude"}),
        json!({"provider": "claude", "credential_refs": []}),
        json!({"provider": "claude", "credential_refs": ids(65)}),
        json!({"provider": "claude", "credential_refs": [5]}),
        json!({"provider": "claude", "credential_refs": [""]}),
        json!({"provider": "claude", "credential_refs": "oauth:synthetic"}),
        json!({"provider": "claude", "credential_refs": ids(1), "model_window_ids": ids(17)}),
        json!({"provider": "claude", "credential_refs": ids(1), "model_window_ids": "opus"}),
    ] {
        let (ty, refusal) = ask(&mut wire, 1, params.clone()).await;
        assert_eq!(ty, FrameType::Error, "{params}");
        assert_eq!(refusal["code"], "invalid_request", "{params}");
    }
    for params in [
        json!({"provider": "codex", "credential_refs": ids(64)}),
        json!({"provider": "claude", "credential_refs": ids(1), "model_window_ids": ids(16)}),
        json!({"provider": "claude", "credential_refs": ids(1), "model_window_ids": []}),
    ] {
        assert!(Question::from_params(&params).is_ok(), "{params}");
    }
    assert!(fixture.server.redeems().is_empty());
    wire.stop().await;
    wire.finish().await;
}

/// Phones and apps can't be given this operation, and it's in the catalog as
/// one that changes something.
#[test]
fn the_manifest_declares_the_operation_and_offers_it_to_no_device() {
    let manifest = serde_json::to_value(manifest("insula", None)).unwrap();
    let operations = manifest["provides"][0]["operations"].as_array().unwrap();
    let declared = operations
        .iter()
        .find(|operation| operation["name"] == REQUEST_SAVED_RESET_OP)
        .unwrap();
    assert_eq!(declared["kind"], "mutate");
    let offered = manifest["provider_declarations"].to_string();
    assert!(offered.contains("callosum"));
    assert!(!offered.contains(REQUEST_SAVED_RESET_OP));
    let called = &manifest["consumes"][0]["of"];
    assert_eq!(called, &json!(["claustrum", "ckbus", "prefrontal"]));
}

async fn served(registry: Arc<Registry>) -> Vec<u8> {
    let serve = Arc::new(ServeCounters::default());
    let (tx, mut rx) = mpsc::channel(1);
    let get = request(5, 7, 91, USAGE_GET_OP, false);
    handle_usage_request(get, &tx, &registry, &serve)
        .await
        .unwrap();
    rx.recv().await.unwrap().body
}

/// The reply of `usage.get` without any account, for these settings.
async fn usage_get(config: LiveQuotaConfig) -> Vec<u8> {
    let registry = Registry::new(vec![]).with_live_config_for_test(config);
    served(Arc::new(registry)).await
}

#[tokio::test]
async fn usage_get_says_when_each_providers_resets_are_used() {
    let saved_reset_use =
        |body: Vec<u8>| serde_json::from_slice::<Value>(&body).unwrap()["savedResetUse"].clone();
    for (document, codex, claude) in [
        (json!({}), "by_hand", "by_hand"),
        // The older settings count as `before_expiry` when they are on.
        (
            json!({"codex": {"auto_use_resets": 60}, "claude": {"auto_use_resets": 60}}),
            "before_expiry",
            "before_expiry",
        ),
        (
            json!({"codex": {"saved_resets": "by_hand", "auto_use_resets": 60},
                "claude": {"saved_resets": "when_work_stops"}}),
            "by_hand",
            "when_work_stops",
        ),
        (
            json!({"codex": {"saved_resets": "before_expiry"},
                "claude": {"saved_resets": "sometimes", "auto_use_resets": 60}}),
            "before_expiry",
            "by_hand",
        ),
    ] {
        assert_eq!(
            saved_reset_use(usage_get(settings(document)).await),
            json!({"codex": codex, "claude": claude})
        );
    }
    let config = settings(json!({"claude": {"saved_resets": "when_work_stops"}}));
    config.apply_managed(Err("test refusal".into()));
    assert_eq!(
        saved_reset_use(usage_get(config).await),
        json!({"codex": "by_hand", "claude": "by_hand"})
    );
}

// ---- the sample set ----

const README: &str = "# Saved resets v1: routing's question, insula's answer, and `savedResetUse`\n\n\
Invented ids only, and fixed times. Every file is made by the code that insula runs.\n\n\
`question.json` and `question-model-windows.json` are the whole request of\n\
`usage.request_saved_reset`; only AI Model Routing may send it (`error-forbidden.json`).\n\
`credential_refs` are the accounts that the waiting work may use. The list says nothing\n\
about the provider's other accounts.\n\n\
`answer-used-claude.json` and `answer-used-codex.json` are the answer after a use. `kind`\n\
is only there for Claude, and `remaining` only when it is known (the ChatGPT sample has\n\
none). Give the account work only once its next reading shows room, not because of this\n\
answer.\n\n\
`answer-none-<reason>.json` is one answer per reason. `retry_after_ms` is optional. Treat\n\
an unknown `reason` like `failed`, and an unknown `outcome` like `none`.\n\n\
`usage-get-*.json` are replies of `usage.get` without accounts, for the member\n\
`savedResetUse`: `by_hand`, `before_expiry` or `when_work_stops` per provider. An absent\n\
member or an unknown value means `by_hand`.\n\n\
Regenerate with:\n\
`INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_saved_reset_v1_vectors_match`\n\n\
Consumers may verify SHA256SUMS with `shasum -a 256 -c SHA256SUMS`.\n";

async fn generated_files() -> Vec<(String, Vec<u8>)> {
    let accounts = json!(["oauth:anthropic", "oauth:anthropic:second"]);
    let plain = json!({"provider": "claude", "credential_refs": accounts});
    let mut with_models = plain.clone();
    with_models["model_window_ids"] = json!(["seven_day_opus"]);
    let mut files = Vec::new();
    for (name, params) in [
        ("question.json", plain.clone()),
        ("question-model-windows.json", with_models),
    ] {
        Question::from_params(&params).expect("a sample question is accepted");
        let request = json!({"method": REQUEST_SAVED_RESET_OP, "params": params});
        files.push((name.to_string(), serde_json::to_vec(&request).unwrap()));
    }

    let mut answer = |name: String, answer: Answer| {
        let body = serde_json::to_vec(&answer.to_reply()).unwrap();
        files.push((format!("answer-{name}.json"), body));
    };
    let used =
        |provider: &str, credential_ref: &str, kind, request_id: &str, remaining| Answer::Used {
            provider: provider.into(),
            credential_ref: credential_ref.into(),
            kind,
            request_id: request_id.into(),
            redeemed_at: REDEEMED_AT.parse().unwrap(),
            remaining,
        };
    answer(
        "used-claude".into(),
        used(
            "claude",
            "oauth:anthropic:second",
            Some("weekly"),
            "auto-weekly-1798761600-1-0123456789abcdef",
            Some(0),
        ),
    );
    answer(
        "used-codex".into(),
        used(
            "codex",
            "chatgpt:openai",
            None,
            "00000000-0000-4000-8000-000000000001",
            None,
        ),
    );
    for reason in Reason::ALL {
        let wait = match reason {
            Reason::ComesBackSoon => Some(90),
            Reason::RecentlyUsed => Some(8),
            _ => None,
        };
        let refusal = Refusal {
            reason,
            retry_after: wait.map(chrono::Duration::minutes),
        };
        answer(format!("none-{}", reason.as_str()), refusal.into());
    }

    let serve = Arc::new(ServeCounters::default());
    let (tx, mut rx) = mpsc::channel(1);
    let registry = Arc::new(Registry::new(vec![]));
    let refused = request(5, 7, 91, REQUEST_SAVED_RESET_OP, false);
    handle_usage_request(refused, &tx, &registry, &serve)
        .await
        .unwrap();
    let refused = rx.recv().await.unwrap().body;
    files.push(("error-forbidden.json".into(), refused));

    for (name, document) in [
        ("usage-get-by-hand.json", json!({})),
        (
            "usage-get-each-its-own.json",
            json!({"codex": {"saved_resets": "before_expiry"},
                "claude": {"saved_resets": "when_work_stops"}}),
        ),
    ] {
        files.push((name.into(), usage_get(settings(document)).await));
    }
    // A registry without settings leaves the member out, as an older insula does.
    files.push((
        "usage-get-without-member.json".into(),
        served(registry).await,
    ));
    files.push(("README.md".into(), README.as_bytes().to_vec()));

    let mut sums = String::new();
    for (name, bytes) in &files {
        use sha2::Digest as _;
        sums.push_str(&format!("{:x}  {name}\n", sha2::Sha256::digest(bytes)));
    }
    files.push(("SHA256SUMS".into(), sums.into_bytes()));
    files
}

#[tokio::test]
async fn committed_saved_reset_v1_vectors_match() {
    let directory =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/saved-reset-v1");
    let files = generated_files().await;
    if std::env::var_os("INSULA_WRITE_VECTORS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        std::fs::create_dir_all(&directory).unwrap();
        for (name, bytes) in &files {
            std::fs::write(directory.join(name), bytes).unwrap();
        }
    }
    let mut differences: Vec<String> = files
        .iter()
        .filter(|(name, bytes)| std::fs::read(directory.join(name)).ok().as_ref() != Some(bytes))
        .map(|(name, _)| name.clone())
        .collect();
    // A file that the code doesn't make would ship unchecked.
    for entry in std::fs::read_dir(&directory).into_iter().flatten() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        if !files.iter().any(|(expected, _)| *expected == name) {
            differences.push(name);
        }
    }
    assert!(
        differences.is_empty(),
        "committed saved-reset v1 vectors differ: {}. Regenerate with INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_saved_reset_v1_vectors_match",
        differences.join(", ")
    );
}
