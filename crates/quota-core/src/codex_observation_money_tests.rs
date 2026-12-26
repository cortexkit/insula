use super::*;
use crate::call_observations::ObservationWriter;
use crate::codex_resets::RedemptionJournal;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

struct Source(Arc<AtomicUsize>);
#[async_trait]
impl CredentialSource for Source {
    async fn get_scoped(
        &self,
        _: &str,
        _: u64,
    ) -> Result<VaultCredential, crate::credential_source::VaultGetError> {
        Ok(VaultCredential {
            person_id: None,
            payload: br#"{"access_token":"synthetic-token","account_id":"synthetic-account"}"#
                .to_vec(),
            expires_at_ms: None,
            record_version: 1,
            account_id: Some("synthetic-account".into()),
            project_id: None,
            email: None,
            org_name: None,
        })
    }
    async fn report_auth_failure_scoped(&self, _: &str, _: u16, _: u64) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Transport {
    gets: AtomicUsize,
    posts: AtomicUsize,
}
#[async_trait]
impl ResetTransport for Transport {
    async fn fetch_credits(&self, _: &ResetRequest) -> Result<CreditsHttpResponse, FetchError> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        let expiry = (Utc::now() + chrono::Duration::days(20)).to_rfc3339();
        Ok(CreditsHttpResponse { body: serde_json::to_vec(&serde_json::json!({"credits":[{"id":"synthetic-credit","status":"available","expires_at":expiry}],"available_count":1})).unwrap(), date_header: None })
    }
    async fn consume(
        &self,
        _: &ResetRequest,
        _: &str,
        _: Option<&str>,
    ) -> Result<Vec<u8>, FetchError> {
        self.posts.fetch_add(1, Ordering::SeqCst);
        Err(FetchError::Upstream("unexpected consume POST".into()))
    }
}

#[tokio::test]
async fn reported_codex_wall_never_reaches_armed_coordinator_or_consume() {
    let scratch = crate::tests::ResetTempDir::with_prefix("usage-observe", "money");
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&polls);
    let server = tokio::spawn(async move {
        for percent in [41, 42] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            loop {
                let count = stream.read(&mut buffer).await.unwrap();
                assert!(count > 0, "request ended before its headers");
                request.extend_from_slice(&buffer[..count]);
                if request.windows(4).any(|part| part == b"\r\n\r\n") {
                    break;
                }
                assert!(request.len() < 8192, "request headers exceed fixture bound");
            }
            let body = format!(
                r#"{{"rate_limit":{{"limit_reached":false,"primary_window":{{"used_percent":{percent},"limit_window_seconds":604800,"reset_at":1793774164}}}}}}"#
            );
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    let coordinator = Arc::new(
        ResetCoordinator::new(RedemptionJournal::new(
            scratch.path().join("redemptions.json"),
        ))
        .unwrap(),
    );
    let transport = Arc::new(Transport {
        gets: AtomicUsize::new(0),
        posts: AtomicUsize::new(0),
    });
    let reports = Arc::new(AtomicUsize::new(0));
    let loader = VaultHandleLoader::default();
    let credential = "chatgpt:openai:synthetic";
    loader.install_rows_for_test(&[(credential, "oauth")]);
    let provider = CodexProvider::new_for_test(
        CodexConfig {
            auto_use_resets: 1,
            ..CodexConfig::default()
        },
        Some(Arc::new(Source(Arc::clone(&reports)))),
        transport.clone(),
        Arc::clone(&coordinator),
        loader,
        scratch.path().to_path_buf(),
    )
    .with_vault_base_for_test(format!("http://{address}/backend-api"));
    let mut registry = crate::Registry::new(vec![Box::new(provider)]);
    registry.live_config = Some(crate::config::LiveQuotaConfig::from(CodexConfig {
        auto_use_resets: 1,
        ..CodexConfig::default()
    }));
    registry.refresh_tick(&CancellationToken::new()).await;
    assert_eq!(polls.load(Ordering::SeqCst), 1);
    assert_eq!(
        coordinator
            .sibling_with_headroom("another-account", Instant::now())
            .as_deref(),
        Some("synthetic-account")
    );
    let before = registry.usage_snapshot(None).await.to_envelope();
    let mut half = super::call_window_tests::captured_frame();
    half["rate_limits"]["primary"]["used_percent"] = serde_json::json!(50);
    let result = registry.observe_calls(ObservationWriter::Broca, vec![serde_json::json!({
        "provider":"codex","credentialId":credential,"observedAtMs":Utc::now().timestamp_millis()+1000,
        "frame":half})]);
    assert_eq!(result.accepted, 1);
    let halfway = registry.usage_snapshot(None).await.to_envelope();
    assert_eq!(halfway["result"][0]["usage"]["primary"]["usedPercent"], 0.0);
    assert_eq!(
        halfway["result"][0]["usage"]["primary"]["rawUsedPercent"],
        50.0
    );
    let result = registry.observe_calls(ObservationWriter::Broca, vec![serde_json::json!({
        "provider":"codex","credentialId":credential,"observedAtMs":Utc::now().timestamp_millis()+2000,
        "frame":super::call_window_tests::captured_frame()})]);
    assert_eq!(result.accepted, 1, "{result:?}");
    let after = registry.usage_snapshot(None).await.to_envelope();
    assert_eq!(after["result"][0]["usage"]["primary"]["usedPercent"], 100.0);
    for field in [
        "errorClass",
        "account",
        "accountInfo",
        "savedResets",
        "source",
    ] {
        assert_eq!(before["result"][0][field], after["result"][0][field]);
    }
    assert_eq!(before["completeProviders"], after["completeProviders"]);
    assert_eq!(
        coordinator
            .sibling_with_headroom("another-account", Instant::now())
            .as_deref(),
        Some("synthetic-account")
    );
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    {
        let mut store = registry.store.lock().unwrap();
        let key =
            crate::store::SlotKey::new("codex", CredentialHandle::scoped(credential, "oauth"));
        let mut slot = store.get(&key).unwrap().clone();
        slot.next_due_at = crate::scheduler_now();
        store.publish_if_current(&key, slot.incarnation, slot.attempt_sequence, slot);
    }
    registry.refresh_tick(&CancellationToken::new()).await;
    assert_eq!(polls.load(Ordering::SeqCst), 2);
    server.await.unwrap();
    assert_eq!(transport.gets.load(Ordering::SeqCst), 2);
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "a report must never spend a saved reset"
    );
    assert_eq!(
        coordinator
            .sibling_with_headroom("another-account", Instant::now())
            .as_deref(),
        Some("synthetic-account")
    );
    assert_eq!(reports.load(Ordering::SeqCst), 0);
}

/// Lists no saved reset, and once `hold` is set waits for `release` and lists one.
#[derive(Default)]
struct SlowCredits {
    hold: std::sync::atomic::AtomicBool,
    asked: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait]
impl ResetTransport for SlowCredits {
    async fn fetch_credits(&self, _: &ResetRequest) -> Result<CreditsHttpResponse, FetchError> {
        let mut body = r#"{"credits":[],"available_count":0}"#;
        if self.hold.load(Ordering::SeqCst) {
            self.asked.notify_one();
            self.release.notified().await;
            body = r#"{"credits":[{"id":"new","status":"available",
                "expires_at":"2099-01-01T00:00:00Z"}],"available_count":1}"#;
        }
        Ok(CreditsHttpResponse {
            body: body.as_bytes().to_vec(),
            date_header: None,
        })
    }

    async fn consume(
        &self,
        _: &ResetRequest,
        _: &str,
        _: Option<&str>,
    ) -> Result<Vec<u8>, FetchError> {
        panic!("nothing here may use a saved reset");
    }
}

/// A poll reads its usage and then waits for the saved resets. A model reply
/// that reports more use in between is the newer reading, and stays.
#[tokio::test]
async fn a_poll_that_waits_for_credits_does_not_undo_a_newer_reply() {
    let scratch = crate::tests::ResetTempDir::with_prefix("usage-observe", "slow-credits");
    let (base, _) = crate::vercel::testkit::routes(|path, _| {
        assert_eq!(path, "/backend-api/wham/usage");
        let body = r#"{"rate_limit":{"limit_reached":false,"primary_window":{
            "used_percent":40,"limit_window_seconds":604800,"reset_at":1793774164}}}"#;
        (200, body.as_bytes().to_vec())
    })
    .await;
    let transport = Arc::new(SlowCredits::default());
    let coordinator = ResetCoordinator::new(RedemptionJournal::new(
        scratch.path().join("redemptions.json"),
    ));
    let loader = VaultHandleLoader::default();
    let credential = "chatgpt:openai:synthetic";
    loader.install_rows_for_test(&[(credential, "oauth")]);
    let provider = CodexProvider::new_for_test(
        CodexConfig::default(),
        Some(Arc::new(Source(Arc::default()))),
        transport.clone(),
        Arc::new(coordinator.unwrap()),
        loader,
        scratch.path().to_path_buf(),
    )
    .with_vault_base_for_test(format!("{base}/backend-api"));
    let registry = Arc::new(crate::Registry::new(vec![Box::new(provider)]));
    registry.refresh_tick(&CancellationToken::new()).await;

    transport.hold.store(true, Ordering::SeqCst);
    crate::tests::force_due(&registry, PROVIDER_NAME);
    let poll = tokio::spawn({
        let registry = Arc::clone(&registry);
        async move { registry.refresh_tick(&CancellationToken::new()).await }
    });
    transport.asked.notified().await;
    // Ahead of the clock, so that the usage reply is older on a slow machine too.
    let reported_at = Utc::now().timestamp_millis() + 30_000;
    let result = registry.observe_calls(
        ObservationWriter::Broca,
        vec![serde_json::json!({
            "provider":"codex","credentialId":credential,"observedAtMs":reported_at,
            "headers":{"x-codex-primary-used-percent":"60",
                "x-codex-primary-window-minutes":"10080",
                "x-codex-primary-reset-at":"1793774164"}})],
    );
    assert_eq!(result.accepted, 1, "{result:?}");
    transport.release.notify_one();
    poll.await.unwrap();

    let entry = registry.get_usage(None).await.remove(0);
    assert!(entry.stale.is_none(), "the newest reading isn't stale");
    let resets = entry.saved_resets.as_ref().unwrap();
    assert_eq!(
        resets.available_count, 1,
        "the poll's saved resets are lost"
    );
    let week = entry.usage.unwrap().primary.unwrap();
    assert_eq!(week.used_percent, 60.0, "the older reading came back");
    assert_eq!(
        entry.fetched_at,
        DateTime::from_timestamp_millis(reported_at).map(crate::rfc3339_canonical)
    );
    assert!(
        registry.drop_page(None).await.drops.is_empty(),
        "nothing came back to the account"
    );
}
