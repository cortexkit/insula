//! ChatGPT through the shared rule: the real provider over a local stand-in
//! for its usage endpoint and a stand-in transport for credits and uses.

use std::sync::Mutex;

use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::codex_resets::{RedemptionJournal, ResetTransport};
use crate::config::QuotaConfig;
use crate::credential_source::{VaultCredential, VaultGetError};
use crate::saved_resets::{Answer, Question, Reason, Why};
use crate::Registry;

const ID: &str = "chatgpt:openai:synthetic";
const ACCOUNT: &str = "synthetic-codex-account";
/// Provider text with an address: it must not get anywhere.
const PROVIDER_TEXT: &str = "no reset for somebody@example.com";

struct Vault;

#[async_trait]
impl CredentialSource for Vault {
    async fn get_scoped(&self, _: &str, _: u64) -> Result<VaultCredential, VaultGetError> {
        Ok(VaultCredential {
            person_id: None,
            payload: b"synthetic-token".to_vec(),
            expires_at_ms: None,
            record_version: 1,
            account_id: Some(ACCOUNT.into()),
            project_id: None,
            email: None,
            org_name: None,
        })
    }
}

/// Answers a use with a status and a body, and lists two credits.
struct Transport {
    reply: Mutex<(u16, String)>,
    /// The request id and the credit of each use.
    sent: Mutex<Vec<(String, Option<String>)>>,
}

#[async_trait]
impl ResetTransport for Transport {
    async fn fetch_credits(&self, _: &ResetRequest) -> Result<CreditsHttpResponse, FetchError> {
        let ends = |hours| (Utc::now() + chrono::Duration::hours(hours)).to_rfc3339();
        let credit =
            |id: &str, hours| json!({"id": id, "status": "available", "expires_at": ends(hours)});
        Ok(CreditsHttpResponse {
            body: json!({"credits": [credit("later", 400), credit("first", 300)], "available_count": 2})
                .to_string()
                .into_bytes(),
            date_header: None,
        })
    }

    async fn consume(
        &self,
        request: &ResetRequest,
        request_id: &str,
        credit_id: Option<&str>,
    ) -> Result<Vec<u8>, FetchError> {
        assert_eq!(request.account_id, ACCOUNT);
        let credit = credit_id.map(str::to_owned);
        self.sent.lock().unwrap().push((request_id.into(), credit));
        let (status, body) = self.reply.lock().unwrap().clone();
        match status {
            200 => Ok(body.into_bytes()),
            status => Err(FetchError::ProviderStatus(status, body)),
        }
    }
}

struct Fixture {
    registry: Arc<Registry>,
    transport: Arc<Transport>,
    config: LiveQuotaConfig,
    journal: RedemptionJournal,
    server: tokio::task::JoinHandle<()>,
    base: String,
    temp: crate::tests::ResetTempDir,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// A usage reply with the week at `percent` for 30 more hours, and OpenAI's
/// own word on the limit if there is one.
fn usage(percent: f64, limit_reached: Option<bool>) -> String {
    let back = (Utc::now() + chrono::Duration::hours(30)).timestamp();
    let mut limit = json!({"primary_window": {
        "used_percent": percent, "reset_at": back, "limit_window_seconds": 604_800}});
    if let Some(reached) = limit_reached {
        limit["limit_reached"] = json!(reached);
    }
    json!({ "rate_limit": limit }).to_string()
}

fn settings(codex: serde_json::Value) -> QuotaConfig {
    serde_json::from_value(json!({ "codex": codex })).unwrap()
}

impl Fixture {
    /// One vault account, read once.
    async fn new(codex: serde_json::Value, usage: String) -> Self {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-saved-resets", "codex");
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}/backend-api", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let request = crate::loopback::read_request(&mut socket).await;
                assert!(
                    request.starts_with("GET /backend-api/wham/usage"),
                    "{request}"
                );
                let head = "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length:";
                let reply = format!("{head} {}\r\n\r\n{usage}", usage.len());
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let home = temp.path().join("codex-home");
        std::fs::create_dir_all(&home).unwrap();
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[(ID, "oauth")]);
        let transport = Arc::new(Transport {
            reply: Mutex::new((200, r#"{"code":"reset"}"#.into())),
            sent: Mutex::default(),
        });
        let config = LiveQuotaConfig::new(settings(codex));
        let journal = RedemptionJournal::new(temp.path().join("redemptions.json"));
        let provider = CodexProvider::new_for_test(
            config.clone(),
            Some(Arc::new(Vault)),
            transport.clone(),
            Arc::new(ResetCoordinator::new(journal.clone()).unwrap()),
            loader,
            home,
        )
        .with_vault_base_for_test(base.clone());
        let registry =
            Registry::new(vec![Box::new(provider)]).with_live_config_for_test(config.clone());
        registry.refresh_tick(&CancellationToken::new()).await;
        Self {
            registry: Arc::new(registry),
            transport,
            config,
            journal,
            server,
            base,
            temp,
        }
    }

    async fn ask(&self) -> Answer {
        let params = json!({"provider": "codex", "credential_refs": [ID]});
        self.registry
            .request_saved_reset(Question::from_params(&params).unwrap())
            .await
    }

    fn sent(&self) -> Vec<(String, Option<String>)> {
        self.transport.sent.lock().unwrap().clone()
    }

    /// The published week: the effective and the raw percent.
    async fn week(&self) -> (f64, Option<f64>) {
        let rows = self.registry.get_usage(None).await;
        let week = rows[0].usage.as_ref().unwrap().primary.as_ref().unwrap();
        (week.used_percent, week.raw_used_percent)
    }
}

fn when_work_stops() -> serde_json::Value {
    json!({"saved_resets": "when_work_stops"})
}

fn reason(answer: &Answer) -> Reason {
    match answer {
        Answer::None(refusal) => refusal.reason,
        used => panic!("{used:?}"),
    }
}

#[tokio::test]
async fn a_use_names_the_credit_that_ends_first() {
    let fixture = Fixture::new(when_work_stops(), usage(100.0, Some(true))).await;
    let answer = fixture.ask().await;
    let sent = fixture.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1.as_deref(), Some("first"));
    let Answer::Used {
        credential_ref,
        kind,
        request_id,
        remaining,
        ..
    } = answer
    else {
        panic!("{answer:?}");
    };
    assert_eq!((credential_ref.as_str(), kind), (ID, None));
    assert_eq!(request_id, sent[0].0);
    assert_eq!(remaining, Some(1));
}

/// Routing relies on exactly this reason.
#[tokio::test]
async fn at_100_percent_without_openais_word_the_account_has_room() {
    for stated in [Some(false), None] {
        let fixture = Fixture::new(when_work_stops(), usage(100.0, stated)).await;
        let answer = fixture.ask().await;
        assert_eq!(reason(&answer), Reason::AccountHasRoom, "{stated:?}");
        assert!(fixture.sent().is_empty());
    }
}

#[tokio::test]
async fn a_refusal_is_a_decision_and_an_unclear_answer_is_a_doubt() {
    for (status, body, expected, recorded) in [
        (400, PROVIDER_TEXT, Reason::Declined, "abandoned"),
        (403, PROVIDER_TEXT, Reason::Declined, "abandoned"),
        (429, PROVIDER_TEXT, Reason::Declined, "abandoned"),
        (200, r#"{"code":"no_credit"}"#, Reason::Declined, "resolved"),
        (409, PROVIDER_TEXT, Reason::InDoubt, "pending"),
        (503, PROVIDER_TEXT, Reason::InDoubt, "pending"),
        (200, PROVIDER_TEXT, Reason::InDoubt, "pending"),
        (200, r#"{"code":"a_new_word"}"#, Reason::InDoubt, "pending"),
    ] {
        let fixture = Fixture::new(when_work_stops(), usage(100.0, Some(true))).await;
        *fixture.transport.reply.lock().unwrap() = (status, body.into());
        let answer = fixture.ask().await;
        assert_eq!(reason(&answer), expected, "{status} {body}");
        assert!(!answer.to_reply().to_string().contains("example.com"));
        let records = serde_json::to_value(fixture.journal.records().unwrap()).unwrap();
        assert_eq!(records[0]["status"], recorded, "{status} {body}");
        assert!(!records.to_string().contains("example.com"));
    }
}

/// OpenAI's clock counts, so a wrong one here can't make a limit look further
/// away, or a credit look like it ends later.
#[test]
fn stated_times_are_moved_to_this_computers_clock() {
    let snapshot = normalize_usage_snapshot(usage(100.0, Some(true)).as_bytes()).unwrap();
    let ends_at: DateTime<Utc> = "2026-12-30T00:00:00Z".parse().unwrap();
    let credits = CreditsSnapshot {
        available: vec![ResetCredit {
            id: "credit".into(),
            expires_at: ends_at,
        }],
        reported_available_count: 1,
        available_expiries: vec![ends_at],
    };
    let local: DateTime<Utc> = "2026-12-23T12:00:00Z".parse().unwrap();
    let plain = limit_reading(&snapshot, Some(&(credits.clone(), local)), local);
    let hour = chrono::Duration::hours(1);
    let ahead = limit_reading(&snapshot, Some(&(credits, local + hour)), local);
    let back = |reading: &LimitReading| reading.windows[0].resets_at.unwrap();
    assert_eq!(back(&ahead), back(&plain) - hour);
    assert_eq!(plain.resets()[0].ends_at, Some(ends_at));
    assert_eq!(ahead.resets()[0].ends_at, Some(ends_at - hour));
}

/// With `saved_resets`, whatever its value, the published percent is OpenAI's
/// own. The older setting shows 0 with the raw percent beside it, as before.
#[tokio::test]
async fn the_zero_percent_relaxation_belongs_to_the_older_setting() {
    let below = || usage(40.0, Some(false));
    for choice in ["by_hand", "before_expiry", "when_work_stops"] {
        // The older setting is still written, and ignored.
        let both = json!({"saved_resets": choice, "auto_use_resets": 86_400});
        let fixture = Fixture::new(both, below()).await;
        assert_eq!(fixture.week().await, (40.0, None), "{choice}");
    }
    let fixture = Fixture::new(json!({"auto_use_resets": 86_400}), below()).await;
    assert_eq!(fixture.week().await, (0.0, Some(40.0)));
}

/// It ends with the setting, not only with the next poll: when the new setting
/// takes over, and when the older one is zero, gone or refused.
#[tokio::test]
async fn the_zero_percent_relaxation_ends_when_the_older_setting_does() {
    let older = json!({"auto_use_resets": 86_400});
    let fixture = Fixture::new(older.clone(), usage(40.0, Some(false))).await;
    for (change, ended) in [
        ("replaced", Ok(settings(when_work_stops()))),
        ("zero", Ok(settings(json!({"auto_use_resets": 0})))),
        ("gone", Ok(settings(json!({})))),
        ("refused", Err("not usable".to_string())),
    ] {
        fixture.config.apply_managed(Ok(settings(older.clone())));
        assert_eq!(fixture.week().await, (0.0, Some(40.0)), "before {change}");
        fixture.config.apply_managed(ended);
        assert_eq!(fixture.week().await, (40.0, None), "{change}");
    }
}

/// A use by the older setting still works as it did, and gets its notice.
#[tokio::test]
async fn a_use_by_the_older_setting_is_announced() {
    let fixture = Fixture::new(json!({}), usage(100.0, Some(true))).await;
    let mut uses = fixture.registry.automatic_saved_reset_uses();
    fixture
        .config
        .apply_managed(Ok(settings(json!({"auto_use_resets": 3600}))));
    {
        let mut store = fixture.registry.store.lock().unwrap();
        store.mark_account_due("codex", ACCOUNT, crate::scheduler_now());
    }
    fixture
        .registry
        .refresh_tick(&CancellationToken::new())
        .await;
    let sent = fixture.sent();
    assert_eq!(sent.len(), 1);
    fixture
        .registry
        .refresh_tick(&CancellationToken::new())
        .await;
    let used = uses.try_recv().unwrap();
    assert_eq!(used.credential_ref.as_deref(), Some(ID));
    assert_eq!(used.request_id, sent[0].0);
    assert_eq!(used.why, Why::WorkWouldStop);
    assert_eq!(used.remaining, Some(1));
    assert!(uses.try_recv().is_err());
    let records = serde_json::to_value(fixture.journal.records().unwrap()).unwrap();
    assert!(
        records[0].get("automatic").is_none(),
        "its records stay as they were"
    );
}

/// The poll that uses a reset publishes the figures it read before the use. The
/// next turn reads the account again, once, and that poll sends no second use,
/// although the account still looks full. The same goes for a use without a clear
/// answer.
#[tokio::test]
async fn after_a_use_by_the_older_setting_the_account_is_read_again_at_once() {
    for reply in [(200, r#"{"code":"reset"}"#), (503, "lost")] {
        let fixture = Fixture::new(json!({}), usage(100.0, Some(true))).await;
        *fixture.transport.reply.lock().unwrap() = (reply.0, reply.1.into());
        fixture
            .config
            .apply_managed(Ok(settings(json!({"auto_use_resets": 3600}))));
        {
            let mut store = fixture.registry.store.lock().unwrap();
            store.mark_account_due("codex", ACCOUNT, crate::scheduler_now());
        }
        for expected in [2, 3, 3] {
            fixture
                .registry
                .refresh_tick(&CancellationToken::new())
                .await;
            let polls = {
                let store = fixture.registry.store.lock().unwrap();
                store.fetch_attempts_by_provider()["codex"]
            };
            assert_eq!(polls, expected, "{reply:?}");
            assert_eq!(fixture.sent().len(), 1, "{reply:?}");
        }
    }
}

/// The usage reply came, and then the computer slept before the use was sent. The
/// reply no longer says what holds.
#[tokio::test]
async fn the_older_setting_uses_nothing_on_a_poll_that_slept() {
    for (slept, uses) in [(8, 0), (-1, 0), (0, 1)] {
        let fixture = Fixture::new(json!({}), usage(100.0, Some(true))).await;
        let older = settings(json!({"auto_use_resets": 3600}));
        fixture.config.apply_managed(Ok(older));
        let loader = VaultHandleLoader::default();
        loader.install_rows_for_test(&[(ID, "oauth")]);
        let provider = CodexProvider::new_for_test(
            fixture.config.clone(),
            Some(Arc::new(Vault)),
            fixture.transport.clone(),
            Arc::new(ResetCoordinator::new(fixture.journal.clone()).unwrap()),
            loader,
            fixture.temp.path().join("codex-home"),
        )
        .with_vault_base_for_test(fixture.base.clone());
        let handle = provider.handles().unwrap().remove(0);
        let credential = Vault.get_scoped(ID, 0).await.unwrap();
        let context = ServedCodexContext::vault(handle, credential).unwrap();
        let mut started = Moment::now();
        started.wall -= chrono::Duration::hours(slept);
        let attempt = provider
            .fetch_context(context, provider.vault_base(), started)
            .await;
        assert!(attempt.usage.is_ok(), "the reading itself is published");
        assert_eq!(fixture.sent().len(), uses, "slept {slept} h");
    }
}
