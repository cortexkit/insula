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

fn listed(credits: &[(&str, DateTime<Utc>)]) -> CreditsSnapshot {
    CreditsSnapshot {
        available: credits
            .iter()
            .map(|(id, expires_at)| ResetCredit {
                id: (*id).into(),
                expires_at: *expires_at,
            })
            .collect(),
        reported_available_count: credits.len() as u64,
        available_expiries: credits.iter().map(|(_, expires_at)| *expires_at).collect(),
    }
}

async fn automatic_credit_tick(
    coordinator: &ResetCoordinator,
    server: &Server,
    credit_id: &str,
) -> ResetTickResult {
    let now = Utc::now();
    coordinator
        .process_tick(
            ACCOUNT,
            ResetTickInput {
                armed: true,
                now,
                earliest_expiry: Some(now + chrono::Duration::minutes(10)),
                credit_id: Some(credit_id.into()),
                credits: listed(&[]),
                auto_use_resets_secs: 3600,
                account_wall_min_reset_secs: 0,
                account_wall_redemption_lift: None,
                facts: UsageFacts {
                    raw_percents: vec![50.0],
                    any_used_floor: true,
                    at_wall: false,
                    wall_clear: true,
                    limit_window_without_reset: false,
                    wall_lifts_at: None,
                },
                elapsed_since_attempt_start: Duration::ZERO,
            },
            &ReqwestResetTransport::new(crate::http::provider_client()),
            &server.request(),
        )
        .await
}

#[tokio::test]
async fn codex_reset_credit_id_survives_automatic_retry_after_restart() {
    let (_temp, journal) = journal();
    let first = ResetCoordinator::new(journal.clone()).unwrap();
    let failing = Server::new(503, "unavailable").await;
    let pending = automatic_credit_tick(&first, &failing, "credit-original").await;
    assert!(pending.consume_attempted && pending.pending);
    let original = failing.only_payload();
    assert_eq!(original["credit_id"], "credit-original");
    drop(first);

    let restarted =
        ResetCoordinator::new(RedemptionJournal::new(journal.path().to_path_buf())).unwrap();
    let accepting = Server::new(200, r#"{"code":"already_redeemed"}"#).await;
    // The latest inventory offers a different credit, not the one already sent.
    let retried = automatic_credit_tick(&restarted, &accepting, "credit-current").await;
    assert_eq!(accepting.only_payload(), original);
    assert_eq!(retried.outcome, Some(ConsumeOutcome::AlreadyRedeemed));
    let records: serde_json::Value =
        serde_json::from_slice(&fs::read(journal.path()).unwrap()).unwrap();
    assert_eq!(records.as_array().unwrap().len(), 1);
    assert_eq!(records[0]["attempt_count"], 2);
    assert!(records[0].get("codex_credit_id").is_none());
}

/// The first request may never have arrived. While its credit is still listed,
/// the repeat may be what uses it, so it goes out only where a new use would, and
/// ten minutes after every other request. An older record names no credit, and
/// then OpenAI would choose one.
#[tokio::test]
async fn a_repeat_that_could_use_a_credit_needs_what_a_new_use_needs() {
    for named in [Some("credit-a"), None] {
        let (_temp, journal) = journal();
        let now = Utc::now();
        let write = |other_minutes_ago: i64| {
            let at = |minutes| (now - chrono::Duration::minutes(minutes)).to_rfc3339();
            let mut lost = serde_json::json!({"account_id": ACCOUNT, "redeem_request_id": "lost",
                "created_at": at(12), "last_attempt_at": at(12), "attempt_count": 1,
                "status": "pending", "outcome": null});
            if let Some(credit) = named {
                lost["codex_credit_id"] = credit.into();
            }
            let other = at(other_minutes_ago);
            let pressed = serde_json::json!({"account_id": "other", "redeem_request_id": ID,
                "created_at": other, "last_attempt_at": other, "attempt_count": 1,
                "status": "resolved", "outcome": "reset", "resolved_at": other, "manual": true});
            let records = serde_json::json!([lost, pressed]).to_string();
            fs::write(journal.path(), records).unwrap();
        };
        let server = Server::new(200, r#"{"code":"reset"}"#).await;
        let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
        let tick = |ends_in: chrono::Duration| {
            let ends_at = now + ends_in;
            let input = ResetTickInput {
                armed: true,
                now,
                earliest_expiry: Some(ends_at),
                credit_id: Some("credit-a".into()),
                credits: listed(&[("credit-a", ends_at)]),
                auto_use_resets_secs: 3600,
                account_wall_min_reset_secs: 0,
                account_wall_redemption_lift: None,
                facts: UsageFacts {
                    raw_percents: vec![5.0],
                    any_used_floor: true,
                    at_wall: false,
                    wall_clear: true,
                    limit_window_without_reset: false,
                    wall_lifts_at: None,
                },
                elapsed_since_attempt_start: Duration::ZERO,
            };
            let (coordinator, server) = (&coordinator, &server);
            async move {
                let transport = ReqwestResetTransport::new(crate::http::provider_client());
                coordinator
                    .process_tick(ACCOUNT, input, &transport, &server.request())
                    .await
            }
        };

        // The account has room and the credit lasts for days. Then the credit ends
        // soon, but somebody used another account's a minute ago.
        for (other_minutes_ago, ends_in) in [
            (11, chrono::Duration::days(5)),
            (1, chrono::Duration::minutes(10)),
        ] {
            write(other_minutes_ago);
            let before = journal.records().unwrap();
            let result = tick(ends_in).await;
            assert!(result.pending && !result.consume_attempted, "{named:?}");
            assert_eq!(server.count(), 0, "{named:?} {other_minutes_ago}");
            assert_eq!(journal.records().unwrap(), before, "{named:?}");
        }

        write(11);
        let result = tick(chrono::Duration::minutes(10)).await;
        assert_eq!(result.outcome, Some(ConsumeOutcome::Reset), "{named:?}");
        assert_eq!(server.only_payload()["redeem_request_id"], "lost");
    }
}

#[tokio::test]
async fn codex_reset_credit_id_is_omitted_when_retrying_a_legacy_pending_record() {
    let (_temp, journal) = journal();
    fs::write(
        journal.path(),
        r#"[{"account_id":"synthetic-account","redeem_request_id":"legacy-auto-0001",
             "created_at":"2026-07-01T11:59:00Z","status":"pending","outcome":null}]"#,
    )
    .unwrap();
    let coordinator = ResetCoordinator::new(journal).unwrap();
    let server = Server::new(200, r#"{"code":"already_redeemed"}"#).await;
    let result = automatic_credit_tick(&coordinator, &server, "credit-current").await;
    assert_eq!(result.outcome, Some(ConsumeOutcome::AlreadyRedeemed));
    assert_eq!(
        server.only_payload(),
        serde_json::json!({"redeem_request_id": "legacy-auto-0001"}),
    );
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
    let Reservation::New(original) = journal
        .reserve_with_credit(ACCOUNT, at, Some("credit-original"), false)
        .unwrap()
    else {
        panic!("the automatic reservation must be new");
    };
    journal.record_attempt(ACCOUNT, &original, at).unwrap();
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

/// A refused press has no answer to fetch. `codex.auto_use_resets` must not send it
/// again on every poll, and after 30 minutes it uses the credit that is listed then.
#[tokio::test]
async fn the_older_setting_does_not_repeat_a_press_that_was_refused() {
    for (minutes_ago, sends) in [(5, false), (31, true)] {
        let (_temp, journal) = journal();
        let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
        let refusing = Server::new(400, "no such credit").await;
        let at = Utc::now() - chrono::Duration::minutes(minutes_ago);
        let refused = press(&coordinator, &refusing, ID, Some("credit-a"), at).await;
        assert!(refused.result.is_err());

        let accepting = Server::new(200, r#"{"code":"reset"}"#).await;
        automatic_credit_tick(&coordinator, &accepting, "credit-b").await;
        assert_eq!(accepting.count(), usize::from(sends), "{minutes_ago}");
        if sends {
            let payload = accepting.only_payload();
            assert_eq!(payload["credit_id"], "credit-b");
            assert_ne!(payload["redeem_request_id"], ID);
            let pending = JournalStatus::Pending;
            let records = journal.records().unwrap();
            assert!(records.iter().all(|record| record.status != pending));
        }
    }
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
    restarted
        .journal
        .inspect_account(ACCOUNT, now() + chrono::Duration::days(30))
        .unwrap();
    assert_eq!(redeem(&restarted, &server, ID).await.result, Ok(decided));
    assert_eq!(
        server.count(),
        1,
        "automatic pruning must preserve manual replay ids"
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
    coordinator.observe_headroom(
        "sibling",
        &UsageFacts {
            raw_percents: vec![5.0],
            any_used_floor: true,
            at_wall: false,
            wall_clear: true,
            limit_window_without_reset: false,
            wall_lifts_at: None,
        },
        true,
        None,
        Instant::now(),
    );
    let server = Server::new(200, r#"{"code":"reset"}"#).await;
    assert!(coordinator
        .sibling_with_headroom(ACCOUNT, Instant::now())
        .is_some());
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
    assert_eq!(
        journal.reserve(ACCOUNT, now()).unwrap(),
        Reservation::SpendBound
    );
    assert!(matches!(
        journal.reserve("other", now()).unwrap(),
        Reservation::ProviderFloor(_)
    ));
    assert!(matches!(
        journal
            .reserve(ACCOUNT, now() + chrono::Duration::minutes(30))
            .unwrap(),
        Reservation::New(_)
    ));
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
                Err(SavedResetError::ProviderUnavailable(_))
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
        Err(SavedResetError::ProviderRefused(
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
        Err(SavedResetError::ProviderUnavailable(_))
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
    assert_eq!(retry.result, Err(SavedResetError::RecentlyReset(now)));
    assert!(!retry.consume_attempted);

    // An armed tick for the same account, which is not at its wall and has
    // no credit about to expire: nothing here calls for a redemption.
    let tick = coordinator
        .process_tick(
            ACCOUNT,
            ResetTickInput {
                armed: true,
                now,
                earliest_expiry: None,
                credit_id: None,
                credits: listed(&[]),
                auto_use_resets_secs: 3600,
                account_wall_min_reset_secs: 0,
                account_wall_redemption_lift: None,
                facts: UsageFacts {
                    raw_percents: vec![5.0],
                    any_used_floor: true,
                    at_wall: false,
                    wall_clear: true,
                    limit_window_without_reset: false,
                    wall_lifts_at: None,
                },
                elapsed_since_attempt_start: Duration::ZERO,
            },
            &transport,
            &server.request(),
        )
        .await;
    assert_eq!(
        server.count(),
        0,
        "a consume POST was sent inside the spend bound of the newer redemption \
         (consume_attempted={})",
        tick.consume_attempted
    );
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
