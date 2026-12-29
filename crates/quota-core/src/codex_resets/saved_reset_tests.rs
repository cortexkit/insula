use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt;

const ID: &str = "phone-request-0001";
const ACCOUNT: &str = "synthetic-account";

fn now() -> DateTime<Utc> {
    "2026-07-14T12:00:00Z".parse().unwrap()
}

fn journal() -> (crate::tests::ResetTempDir, RedemptionJournal) {
    let temp = crate::tests::ResetTempDir::with_prefix("ck-manual-reset", "journal");
    let journal = RedemptionJournal::new(temp.path().join("redemptions.json"));
    (temp, journal)
}

struct Server {
    url: String,
    posts: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn new(status: u16, body: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/backend-api", listener.local_addr().unwrap());
        let posts = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let count = posts.clone();
        let captured = requests.clone();
        let body = body.to_owned();
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let request = crate::loopback::read_request(&mut socket).await;
                assert!(request.starts_with(&format!("POST /backend-api{CONSUME_PATH} ")));
                captured.lock().unwrap().push(request);
                count.fetch_add(1, Ordering::SeqCst);
                socket.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            }
        });
        Self {
            url,
            posts,
            requests,
            task,
        }
    }

    fn request(&self) -> ResetRequest {
        ResetRequest {
            base_url: self.url.clone(),
            bearer: "synthetic-token".into(),
            account_id: ACCOUNT.into(),
            auth_failure: None,
        }
    }

    fn count(&self) -> usize {
        self.posts.load(Ordering::SeqCst)
    }

    fn only_payload(&self) -> serde_json::Value {
        let requests = self.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let (_, body) = requests[0].split_once("\r\n\r\n").unwrap();
        serde_json::from_str(body).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn redeem(coordinator: &ResetCoordinator, server: &Server, id: &str) -> SavedResetResult {
    press(coordinator, server, id, None, now()).await
}

async fn press(
    coordinator: &ResetCoordinator,
    server: &Server,
    request_id: &str,
    credit_id: Option<&str>,
    at: DateTime<Utc>,
) -> SavedResetResult {
    coordinator
        .use_saved_reset(
            ACCOUNT,
            Press {
                request_id,
                credit_id,
            },
            at,
            &ReqwestResetTransport::new(crate::http::provider_client()),
            &server.request(),
            Duration::from_secs(2),
        )
        .await
}

const LEGACY_JOURNAL: &str = r#"[
  {
    "account_id": "synthetic-account",
    "redeem_request_id": "phone-request-0001",
    "created_at": "2026-07-01T11:59:00Z",
    "last_attempt_at": "2026-07-01T12:00:00Z",
    "attempt_count": 1,
    "status": "resolved",
    "outcome": "reset",
    "manual": true
  },
  {
    "account_id": "synthetic-pending",
    "redeem_request_id": "phone-pending-0001",
    "created_at": "2026-07-01T11:59:00Z",
    "last_attempt_at": null,
    "attempt_count": 0,
    "status": "pending",
    "outcome": null
  }
]"#;

async fn automatic_credit_tick(
    coordinator: &ResetCoordinator,
    server: &Server,
    credit: &str,
) -> crate::saved_resets::OrderResult {
    use crate::saved_resets::{Gate, HeldReset, OrderedUse, Why};
    let open: Gate = Arc::new(|| true);
    let request = server.request();
    coordinator
        .send_automatic(
            CODEX_PROVIDER,
            ACCOUNT,
            &OrderedUse::New {
                reset: HeldReset {
                    id: credit.into(),
                    kind: None,
                    ends_at: None,
                    usable: true,
                    left: 1,
                    first_request_id: None,
                },
                why: Why::WorkWouldStop,
            },
            &open,
            crate::scheduler_now() + Duration::from_secs(30),
            |id, credit| async move {
                let transport = ReqwestResetTransport::new(crate::http::provider_client());
                let body = transport
                    .consume_manual(&request, &id, Some(&credit))
                    .await
                    .map_err(|error| automatic::SendError::from_failure(&error))?;
                normalize_consume_response(&body).map_err(|_| automatic::SendError::InDoubt)
            },
        )
        .await
}

#[tokio::test]
async fn a_legacy_codex_pending_record_must_be_finished_by_hand() {
    use crate::saved_resets::OrderResult;
    let (_temp, journal) = journal();
    let journal = journal.with_resolution_time(now());
    fs::write(
        journal.path(),
        r#"[{"account_id":"synthetic-account","redeem_request_id":"legacy-auto-0001",
             "created_at":"2026-07-01T11:59:00Z","status":"pending","outcome":null}]"#,
    )
    .unwrap();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let server = Server::new(200, r#"{"code":"reset"}"#).await;
    assert!(matches!(
        automatic_credit_tick(&coordinator, &server, "credit-current").await,
        OrderResult::HeldBack(_)
    ));
    assert!(coordinator
        .unfinished(CODEX_PROVIDER, Utc::now())
        .unwrap()
        .is_empty());
    assert_eq!(server.count(), 0);
    let pending = journal.records().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].status, JournalStatus::Pending);

    let bounds = coordinator
        .automatic_bounds(CODEX_PROVIDER, [ACCOUNT, "other"].into_iter(), Utc::now())
        .unwrap();
    assert!(bounds.refusal(ACCOUNT, Utc::now()).is_some());
    assert!(bounds.refusal("other", Utc::now()).is_none());

    assert_eq!(
        redeem(&coordinator, &server, ID).await.result.unwrap().0,
        ConsumeOutcome::Reset
    );
    assert_eq!(
        server.only_payload(),
        serde_json::json!({"redeem_request_id":"legacy-auto-0001"})
    );
    assert_eq!(
        journal.records().unwrap()[0].status,
        JournalStatus::Resolved
    );
    assert!(matches!(
        automatic_credit_tick(&coordinator, &server, "credit-new").await,
        OrderResult::Used { .. }
    ));
    assert_eq!(server.count(), 2);
}

#[tokio::test]
async fn codex_reset_credit_id_is_omitted_for_a_press_without_a_known_credit() {
    let (_temp, journal) = journal();
    let coordinator = ResetCoordinator::new(journal).unwrap();
    let server = Server::new(200, r#"{"code":"reset"}"#).await;
    assert_eq!(
        redeem(&coordinator, &server, ID).await.result.unwrap().0,
        ConsumeOutcome::Reset
    );
    assert_eq!(
        server.only_payload(),
        serde_json::json!({"redeem_request_id": ID})
    );
}

#[tokio::test]
async fn codex_reset_credit_id_is_replayed_when_a_manual_press_resumes_an_automatic_spend() {
    let (_temp, journal) = journal();
    let at = now() - chrono::Duration::seconds(SPEND_BOUND_SECS + 1);
    let original = "earlier-automatic-request";
    fs::write(
        journal.path(),
        serde_json::json!([{
            "account_id": ACCOUNT, "redeem_request_id": original,
            "created_at": at.to_rfc3339(), "last_attempt_at": at.to_rfc3339(),
            "attempt_count": 1, "status": "pending", "codex_credit_id": "credit-original",
            "automatic": "before_expiry"
        }])
        .to_string(),
    )
    .unwrap();
    let coordinator = ResetCoordinator::new(journal).unwrap();
    let server = Server::new(200, r#"{"code":"already_redeemed"}"#).await;
    assert_eq!(
        redeem(&coordinator, &server, ID).await.result.unwrap().0,
        ConsumeOutcome::AlreadyRedeemed,
    );
    assert_eq!(
        server.only_payload(),
        serde_json::json!({"redeem_request_id": original, "credit_id": "credit-original"}),
    );
}

/// The first request may have used the credit that it named. By then the poll
/// lists another one, and naming that would use a second.
#[tokio::test]
async fn a_repeated_press_keeps_the_credit_that_it_named() {
    let (_temp, journal) = journal();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let failing = Server::new(503, "unavailable").await;
    let lost = press(&coordinator, &failing, ID, Some("credit-a"), now()).await;
    assert!(lost.result.is_err());
    let first = failing.only_payload();
    assert_eq!(
        first,
        serde_json::json!({"redeem_request_id": ID, "credit_id": "credit-a"})
    );

    let restarted = ResetCoordinator::new(journal).unwrap();
    for (id, minutes) in [(ID, 31), ("phone-request-0002", 62)] {
        let failing = Server::new(503, "unavailable").await;
        let at = now() + chrono::Duration::minutes(minutes);
        let again = press(&restarted, &failing, id, Some("credit-b"), at).await;
        assert!(again.result.is_err());
        assert_eq!(failing.only_payload(), first, "{id}");
    }
}

/// The first request went out while the workspace was one row, and it's split by
/// person now. The same id must not ask for a second credit.
#[tokio::test]
async fn a_repeat_keeps_its_credit_when_the_workspace_was_split_since() {
    let (_temp, journal) = journal();
    let coordinator = ResetCoordinator::new(journal).unwrap();
    let failing = Server::new(503, "unavailable").await;
    let lost = press(&coordinator, &failing, ID, Some("credit-a"), now()).await;
    assert!(lost.result.is_err());

    let server = Server::new(200, r#"{"code":"already_redeemed"}"#).await;
    let again = coordinator
        .use_saved_reset(
            &seat_key(ACCOUNT, Some("person-synthetic")),
            Press {
                request_id: ID,
                credit_id: Some("credit-b"),
            },
            now() + chrono::Duration::minutes(31),
            &ReqwestResetTransport::new(crate::http::provider_client()),
            &server.request(),
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(again.result.unwrap().0, ConsumeOutcome::AlreadyRedeemed);
    assert_eq!(server.only_payload(), failing.only_payload());
}

/// OpenAI refused it, so nothing was used. A credit that has ended must not stay
/// the one that every later press asks for.
#[tokio::test]
async fn after_a_refusal_the_next_press_names_the_credit_that_ends_first_then() {
    let (_temp, journal) = journal();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let refusing = Server::new(400, "no such credit").await;
    let refused = press(&coordinator, &refusing, ID, Some("credit-a"), now()).await;
    assert!(matches!(
        refused.result,
        Err(SavedResetError::ProviderRefused(_))
    ));

    let accepting = Server::new(200, r#"{"code":"reset"}"#).await;
    let later = now() + chrono::Duration::minutes(31);
    let next = press(
        &coordinator,
        &accepting,
        "phone-request-0002",
        Some("credit-b"),
        later,
    )
    .await;
    assert_eq!(next.result.unwrap().0, ConsumeOutcome::Reset);
    assert_eq!(
        accepting.only_payload(),
        serde_json::json!({"redeem_request_id": "phone-request-0002", "credit_id": "credit-b"})
    );
}

/// The same for a request of insula's own, also through the Codex CLI's sign-in:
/// its credit is gone from the list, and a repeat could only be refused again.
#[tokio::test]
async fn an_automatic_request_that_was_refused_is_not_repeated() {
    let (_temp, journal) = journal();
    let refusing = Server::new(400, "no such credit").await;
    for _ in 0..2 {
        // One coordinator would wait a minute before it sends anything again.
        let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
        automatic_credit_tick(&coordinator, &refusing, "credit-a").await;
    }
    assert_eq!(refusing.count(), 1);
}

#[tokio::test]
async fn codex_reset_credit_id_is_omitted_when_empty() {
    let server = Server::new(200, r#"{"code":"reset"}"#).await;
    ReqwestResetTransport::new(crate::http::provider_client())
        .consume(&server.request(), ID, Some(""))
        .await
        .unwrap();
    assert_eq!(
        server.only_payload(),
        serde_json::json!({"redeem_request_id": ID})
    );
}

#[tokio::test]
async fn saved_reset_legacy_replay_uses_last_attempt_at() {
    let (_temp, journal) = journal();
    fs::write(journal.path(), LEGACY_JOURNAL).unwrap();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let result = coordinator
        .manual_redeem(CODEX_PROVIDER, ACCOUNT, ID, now(), None, |_, _| async {
            panic!("a resolved legacy request must not contact the provider")
        })
        .await;
    assert_eq!(
        result.result,
        Ok((
            ConsumeOutcome::Reset,
            "2026-07-01T12:00:00Z".parse().unwrap()
        ))
    );
    assert!(!result.consume_attempted);
    assert_eq!(fs::read(journal.path()).unwrap(), LEGACY_JOURNAL.as_bytes());
}

#[test]
fn saved_reset_legacy_journal_round_trip_preserves_bytes() {
    let (_temp, journal) = journal();
    fs::write(journal.path(), LEGACY_JOURNAL).unwrap();
    let records = journal.records().unwrap();
    assert!(records.iter().all(|record| record.resolved_at.is_none()));
    journal.save(&records).unwrap();
    assert_eq!(fs::read(journal.path()).unwrap(), LEGACY_JOURNAL.as_bytes());
}

#[tokio::test]
async fn saved_reset_resend_after_restart_returns_stored_outcome_without_second_post() {
    let (_temp, journal) = journal();
    let server = Server::new(200, r#"{"code":"reset"}"#).await;
    let first = ResetCoordinator::new(journal.clone()).unwrap();
    let decided = redeem(&first, &server, ID).await.result.unwrap();
    assert_eq!(decided.0, ConsumeOutcome::Reset);
    drop(first);
    let restarted =
        ResetCoordinator::new(RedemptionJournal::new(journal.path().to_path_buf())).unwrap();
    let replay = redeem(&restarted, &server, ID).await;
    assert_eq!(replay.result, Ok(decided));
    assert!(!replay.consume_attempted);
    assert_eq!(
        server.count(),
        1,
        "a resolved id must not issue another consume POST"
    );
    assert_eq!(
        journal.records().unwrap()[0].redeem_request_id,
        ID,
        "the client id is the durable redeem id"
    );
}

#[tokio::test]
async fn saved_reset_pending_resumes_with_same_redeem_request_id() {
    let (_temp, journal) = journal();
    journal.reserve_manual(ACCOUNT, ID, now()).unwrap();
    let coordinator =
        ResetCoordinator::new(RedemptionJournal::new(journal.path().to_path_buf())).unwrap();
    let server = Server::new(200, r#"{"code":"already_redeemed"}"#).await;
    assert_eq!(
        redeem(&coordinator, &server, ID)
            .await
            .result
            .map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::AlreadyRedeemed)
    );
    assert_eq!(server.count(), 1);
    let requests = server.requests.lock().unwrap();
    let (headers, body) = requests[0].split_once("\r\n\r\n").unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap()["redeem_request_id"],
        ID,
        "pending retries must reuse the original redeem id"
    );
    let headers = headers.to_ascii_lowercase();
    for header in [
        "authorization: bearer synthetic-token",
        "chatgpt-account-id: synthetic-account",
        "openai-beta: codex-1",
        "originator: codex desktop",
        "user-agent: ai-provider-quota",
    ] {
        assert!(
            headers.contains(header),
            "missing automatic consume header: {header}"
        );
    }
}

#[tokio::test]
async fn saved_reset_fresh_id_within_bound_refuses_with_reservation_time_and_no_post() {
    let (_temp, journal) = journal();
    let at = now() - chrono::Duration::minutes(12);
    journal
        .reserve_manual(ACCOUNT, "previous-request", at)
        .unwrap();
    let coordinator = ResetCoordinator::new(journal).unwrap();
    let server = Server::new(200, r#"{"code":"reset"}"#).await;
    let result = redeem(&coordinator, &server, ID).await;
    assert_eq!(
        result.result,
        Err(SavedResetError::RecentlyReset(at)),
        "a fresh id must obey the manual 30-minute bound"
    );
    assert!(!result.consume_attempted);
    assert_eq!(server.count(), 0);
}

#[tokio::test]
async fn saved_reset_ignores_sibling_headroom_and_provider_floor() {
    let (_temp, journal) = journal();
    journal
        .reserve_manual(
            "sibling",
            "sibling-request",
            now() - chrono::Duration::minutes(1),
        )
        .unwrap();
    journal
        .resolve("sibling", "sibling-request", ConsumeOutcome::Reset)
        .unwrap();
    let coordinator = ResetCoordinator::new(journal).unwrap();
    let server = Server::new(200, r#"{"code":"reset"}"#).await;
    assert_eq!(
        redeem(&coordinator, &server, ID)
            .await
            .result
            .map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::Reset)
    );
    assert_eq!(server.count(), 1);
}

#[test]
fn saved_reset_manual_reservation_blocks_automatic_bound_and_floor() {
    let (_temp, journal) = journal();
    journal.reserve_manual(ACCOUNT, ID, now()).unwrap();
    journal
        .resolve(ACCOUNT, ID, ConsumeOutcome::NoCredit)
        .unwrap();
    let coordinator = ResetCoordinator::new(journal).unwrap();
    let keys = [ACCOUNT, "other"];
    let bound = |elapsed| {
        coordinator
            .automatic_bounds(
                CODEX_PROVIDER,
                keys.into_iter(),
                now() + chrono::Duration::minutes(elapsed),
            )
            .unwrap()
    };
    assert!(bound(0).refusal(ACCOUNT, now()).is_some());
    assert!(bound(0).refusal("other", now()).is_some());
    assert!(bound(10)
        .refusal("other", now() + chrono::Duration::minutes(10))
        .is_none());
    assert!(bound(29)
        .refusal(ACCOUNT, now() + chrono::Duration::minutes(29))
        .is_some());
    assert!(bound(30)
        .refusal(ACCOUNT, now() + chrono::Duration::minutes(30))
        .is_none());
}

#[tokio::test]
async fn saved_reset_all_provider_outcomes_and_refusals_are_mapped() {
    for outcome in [
        ConsumeOutcome::Reset,
        ConsumeOutcome::NothingToReset,
        ConsumeOutcome::NoCredit,
        ConsumeOutcome::AlreadyRedeemed,
    ] {
        let (_temp, journal) = journal();
        let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
        let server = Server::new(200, &format!(r#"{{"code":"{}"}}"#, outcome.as_code())).await;
        let result = redeem(&coordinator, &server, ID).await;
        assert_eq!(result.result.map(|(outcome, _)| outcome), Ok(outcome));
        assert!(result.consume_attempted);
        assert_eq!(
            journal.records().unwrap()[0].status,
            JournalStatus::Resolved
        );
    }
    for status in [400, 401, 403, 429, 500, 503] {
        let (_temp, journal) = journal();
        let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
        let server = Server::new(status, &"拒".repeat(230)).await;
        let result = redeem(&coordinator, &server, ID).await;
        if status < 500 {
            assert_eq!(
                result.result,
                Err(SavedResetError::ProviderRefused("拒".repeat(200)))
            );
        } else {
            assert!(matches!(
                result.result,
                Err(SavedResetError::ResetAnswerMissing(_))
            ));
        }
        assert!(result.consume_attempted);
        assert_eq!(journal.records().unwrap()[0].status, JournalStatus::Pending);
    }
}

#[tokio::test]
async fn a_malformed_consume_success_never_publishes_the_request_bearer() {
    let (_temp, journal) = journal();
    let coordinator = ResetCoordinator::new(journal).unwrap();
    let server = Server::new(200, "provider echoed synthetic-token").await;

    let result = redeem(&coordinator, &server, ID).await;

    assert_eq!(server.count(), 1);
    assert_eq!(
        result.result,
        Err(SavedResetError::UndecidedRefusal(
            "provider echoed [redacted]".into()
        ))
    );
}

struct Hanging;
#[async_trait]
impl ResetTransport for Hanging {
    async fn fetch_credits(&self, _: &ResetRequest) -> Result<CreditsHttpResponse, FetchError> {
        unreachable!()
    }
    async fn consume(
        &self,
        _: &ResetRequest,
        _: &str,
        _: Option<&str>,
    ) -> Result<Vec<u8>, FetchError> {
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn saved_reset_timeout_keeps_pending_id_for_retry() {
    let (_temp, journal) = journal();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let request = ResetRequest {
        base_url: "https://example.invalid".into(),
        bearer: "synthetic".into(),
        account_id: ACCOUNT.into(),
        auth_failure: None,
    };
    let result = coordinator
        .use_saved_reset(
            ACCOUNT,
            Press {
                request_id: ID,
                credit_id: None,
            },
            now(),
            &Hanging,
            &request,
            Duration::from_secs(1),
        )
        .await;
    assert!(matches!(
        result.result,
        Err(SavedResetError::ResetAnswerMissing(_))
    ));
    assert!(result.consume_attempted);
    let record = journal.records().unwrap().remove(0);
    assert_eq!(record.redeem_request_id, ID);
    assert_eq!(record.status, JournalStatus::Pending);
}

/// A pending redemption retried after a newer one resolved must not POST
/// inside the account's spend bound.
///
/// A journal from an older version can contain both records, so seed that
/// history directly instead of relying on new reservations to create it.
#[tokio::test]
async fn external_audit_a_stale_pending_retry_respects_a_newer_redemptions_spend_bound() {
    let (_temp, journal) = journal();
    let now = Utc::now();
    let stale = now - chrono::Duration::seconds(SPEND_BOUND_SECS + 60);
    journal
        .reserve_manual(ACCOUNT, "stale-pending-request", stale)
        .unwrap();
    journal
        .record_attempt(ACCOUNT, "stale-pending-request", stale)
        .unwrap();
    let mut records = journal.records().unwrap();
    let mut other = records[0].clone();
    other.redeem_request_id = "newer-request".into();
    other.created_at = now.to_rfc3339();
    other.last_attempt_at = Some(now.to_rfc3339());
    other.status = JournalStatus::Resolved;
    other.outcome = Some(ConsumeOutcome::Reset);
    other.resolved_at = Some(now.to_rfc3339());
    records.push(other);
    journal.save(&records).unwrap();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let server = Server::new(200, r#"{"code":"reset"}"#).await;
    let transport = ReqwestResetTransport::new(crate::http::provider_client());

    let retry = coordinator
        .use_saved_reset(
            ACCOUNT,
            Press {
                request_id: "stale-pending-request",
                credit_id: None,
            },
            now,
            &transport,
            &server.request(),
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(retry.result, Err(SavedResetError::RecentlySpent(now)));
    assert!(!retry.consume_attempted);

    let bounds = coordinator
        .automatic_bounds(CODEX_PROVIDER, std::iter::once(ACCOUNT), now)
        .unwrap();
    assert!(bounds.refusal(ACCOUNT, now).is_some());
    assert_eq!(server.count(), 0);
}

#[tokio::test]
async fn saved_reset_fresh_press_finishes_an_older_request_and_replays_the_answer() {
    let (_temp, journal) = journal();
    let stale = now() - chrono::Duration::seconds(SPEND_BOUND_SECS + 1);
    let original = "old-synthetic-id";
    journal.reserve_manual(ACCOUNT, original, stale).unwrap();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let server = Server::new(200, r#"{"code":"already_redeemed"}"#).await;
    let result = redeem(&coordinator, &server, ID).await;
    assert!(result.consume_attempted);
    let decided = result.result.unwrap();
    assert_eq!(decided.0, ConsumeOutcome::AlreadyRedeemed);
    assert_eq!(server.count(), 1);
    let body = server.requests.lock().unwrap()[0]
        .split_once("\r\n\r\n")
        .unwrap()
        .1
        .to_owned();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["redeem_request_id"],
        original
    );
    let restarted = ResetCoordinator::new(journal).unwrap();
    for id in [ID, original] {
        let replay = redeem(&restarted, &server, id).await;
        assert_eq!(replay.result, Ok(decided));
        assert!(!replay.consume_attempted);
    }
    assert_eq!(server.count(), 1);
}
