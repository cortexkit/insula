use super::super::tests::{accept_authenticated, loopback_listener, reply_route, LoopbackDir};
use super::super::VaultClient;
use quota_core::copilot::CopilotProvider;
use quota_core::credential_source::{CopilotUsageError, CredentialSource, VaultGetError};
use quota_core::provider::{CredentialHandle, FetchError, UsageProvider};
use quota_core::vault_handles::VaultHandleLoader;
use quota_core::Registry;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use subc_protocol::{Frame, FrameType};
use subc_transport::{read_frame, write_frame};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const ID: &str = "copilot:github:fixture";
const PREMIUM: &str = include_str!("../../../tests/fixtures/copilot_usage/premium.json");
const FREE: &str = include_str!("../../../tests/fixtures/copilot_usage/free.json");
const TOKEN_BASED: &str = include_str!("../../../tests/fixtures/copilot_usage/token-based.json");
const ENDED: &str = include_str!("../../../tests/fixtures/copilot_usage/subscription-ended.json");
const REFUSAL: &str = include_str!("../../../tests/fixtures/copilot_usage/refusal.json");
const THROTTLED: &str = include_str!("../../../tests/fixtures/copilot_usage/throttled.json");
const NOT_FOUND: &str = include_str!("../../../tests/fixtures/copilot_usage/not-found.json");
const LIST: &str = r#"{"result":{"grants":1,"grant_tuples":[],"view":"synthetic","credentials":[
    {"id":"copilot:github:fixture","type":"oauth","state":"active","record_version":7,"account_id":" fixture-owner "}
]}}"#;

async fn reply(stream: &mut TcpStream, method: &str, ty: FrameType, body: &str) {
    let request = read_frame(stream).await.unwrap().unwrap();
    assert_eq!(request.header.ty, FrameType::Request);
    let value: Value = serde_json::from_slice(&request.body).unwrap();
    let params = if method == "credential.copilot_usage" {
        json!({"credential_id": ID})
    } else {
        json!({})
    };
    assert_eq!(value, json!({"method": method, "params": params}));
    let response = Frame::build(
        ty,
        request.header.flags,
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        body.as_bytes().to_vec(),
    )
    .unwrap();
    write_frame(stream, &response).await.unwrap();
}

async fn with_samples(
    samples: Vec<&'static str>,
) -> (Arc<VaultClient>, LoopbackDir, JoinHandle<()>) {
    let (listener, path, key, daemon_id, dir) = loopback_listener("copilot-usage").await;
    let server = tokio::spawn(async move {
        let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
        reply_route(&mut stream, 7, 1).await;
        reply(
            &mut stream,
            "credential.list_scoped",
            FrameType::Response,
            LIST,
        )
        .await;
        for sample in samples {
            reply(
                &mut stream,
                "credential.copilot_usage",
                FrameType::Response,
                sample,
            )
            .await;
        }
        // An auth report or a token read would be an unexpected final request.
        assert!(read_frame(&mut stream).await.unwrap().is_none());
    });
    (Arc::new(VaultClient::new(path)), dir, server)
}

async fn provider(client: Arc<VaultClient>) -> CopilotProvider {
    let loader = Arc::new(VaultHandleLoader::default());
    loader.install_snapshot(
        CredentialSource::list_scoped(client.as_ref())
            .await
            .unwrap(),
        std::time::Instant::now(),
    );
    CopilotProvider::new_with_handle_loader(Some(client), loader)
}

#[tokio::test]
async fn all_seven_vault_samples_use_the_copilot_lane() {
    let (client, _dir, server) = with_samples(vec![
        PREMIUM,
        FREE,
        TOKEN_BASED,
        ENDED,
        REFUSAL,
        THROTTLED,
        NOT_FOUND,
    ])
    .await;
    let provider = provider(client.clone()).await;
    let handles = provider.handles().unwrap();
    assert_eq!(handles.len(), 1);
    let handle = &handles[0];
    assert_eq!(handle.vault_credential_id(), Some(ID));
    for (primary, secondary) in [
        (Some(20.0), Some(50.0)),
        (Some(50.0), Some(0.0)),
        (None, None),
    ] {
        let attempt = provider.fetch_handle(handle).await;
        let observed = attempt.observed.unwrap();
        assert_eq!(observed.account_id.as_deref(), Some("fixture-owner"));
        assert_eq!(observed.record_version, Some(7));
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert_eq!(
            attempt.value_observed_at.unwrap().timestamp_millis(),
            1_782_864_000_000
        );
        let usage = attempt.usage.unwrap();
        assert_eq!(usage.primary.map(|window| window.used_percent), primary);
        assert_eq!(usage.secondary.map(|window| window.used_percent), secondary);
    }
    let ended = provider.fetch_handle(handle).await;
    assert!(matches!(ended.usage, Err(FetchError::NoQuotaReported(_))));
    assert!(!ended.sign_in_rejected);
    let refusal = provider.fetch_handle(handle).await;
    assert!(
        matches!(refusal.usage, Err(FetchError::ProviderStatus(403, ref text)) if text.is_empty())
    );
    assert!(matches!(
        client.copilot_usage(ID).await,
        Err(CopilotUsageError::RateLimited {
            retry_after_ms: 900_000
        })
    ));
    let missing = provider.fetch_handle(handle).await;
    assert_eq!(
        missing.usage.unwrap_err().error_class(),
        "credential_absent"
    );
    assert!(!client.copilot_usage_unsupported());
    client.state.invalidate_current_connection().await;
    server.await.unwrap();
}

const QUOTA_INTERVAL: Duration = Duration::from_secs(900);

fn next_due(registry: &Registry, expected_delay: Duration) -> std::time::Instant {
    let slots = registry.slot_store().lock().unwrap().snapshot();
    let [(_, slot)] = slots.as_slice() else {
        panic!("expected one Copilot sign-in")
    };
    assert_eq!(
        slot.next_due_at
            .duration_since(slot.last_poll_completed_at.unwrap()),
        expected_delay
    );
    slot.next_due_at
}

async fn advance_to(at: std::time::Instant) {
    tokio::time::pause();
    let delay = at.saturating_duration_since(tokio::time::Instant::now().into_std());
    tokio::time::advance(delay).await;
    tokio::time::resume();
}

#[tokio::test]
async fn copilot_vault_throttle_waits_and_keeps_the_last_reading() {
    const SHORT_WAIT: &str = r#"{"result":{"error":{"code":"rate_limited","class":"transient","retry_after_ms":18765}}}"#;
    let (client, _dir, server) = with_samples(vec![PREMIUM, SHORT_WAIT, FREE]).await;
    let registry = Registry::new(vec![Box::new(provider(client.clone()).await)]);
    let cancel = CancellationToken::new();
    registry.refresh_tick(&cancel).await;
    let initial = registry.get_usage(Some("copilot")).await.remove(0);
    assert_eq!(initial.account.as_deref(), Some("fixture-owner"));
    let published = serde_json::to_value(&initial).unwrap();
    assert_eq!(
        published["fetchedAt"],
        "2026-07-01T00:00:00.000000000+00:00"
    );
    assert!(published.get("stale").is_none());
    let due = next_due(&registry, QUOTA_INTERVAL);
    advance_to(due - Duration::from_secs(2)).await;
    registry.refresh_tick(&cancel).await;
    assert_eq!(
        next_due(&registry, QUOTA_INTERVAL),
        due,
        "an ordinary tick must not re-read the vault early"
    );

    advance_to(due).await;
    registry.refresh_tick(&cancel).await;
    let held = serde_json::to_value(registry.get_usage(Some("copilot")).await.remove(0)).unwrap();
    assert_eq!(held["usage"], published["usage"]);
    assert_eq!(held["fetchedAt"], published["fetchedAt"]);
    assert_eq!(held["stale"]["class"], "upstream_failed");
    let short_wait = Duration::from_millis(18_765);
    let due = next_due(&registry, short_wait);
    advance_to(due - Duration::from_secs(2)).await;
    registry.refresh_tick(&cancel).await;
    assert_eq!(next_due(&registry, short_wait), due);
    advance_to(due).await;
    registry.refresh_tick(&cancel).await;
    let fresh = registry.get_usage(Some("copilot")).await.remove(0);
    assert_eq!(fresh.usage.unwrap().primary.unwrap().used_percent, 50.0);
    assert!(fresh.stale.is_none());
    client.state.invalidate_current_connection().await;
    server.await.unwrap();
}

#[tokio::test]
async fn copilot_cold_throttle_and_github_failures_stay_in_band() {
    const GITHUB_429: &str = r#"{"result":{"status":429,"observed_at_ms":1782864000000}}"#;
    const GITHUB_503: &str = r#"{"result":{"status":503,"observed_at_ms":1782864000000}}"#;
    const GITHUB_401: &str = r#"{"result":{"status":401,"observed_at_ms":1782864000000}}"#;
    let (client, _dir, server) =
        with_samples(vec![THROTTLED, GITHUB_429, GITHUB_503, GITHUB_401]).await;
    let provider = provider(client.clone()).await;
    let handle = provider.handles().unwrap().remove(0);
    let registry = Registry::new(vec![Box::new(provider)]);
    let cancel = CancellationToken::new();
    registry.refresh_tick(&cancel).await;
    let cold = registry.get_usage(Some("copilot")).await.remove(0);
    assert!(cold.usage.is_none());
    assert_eq!(cold.error_class.as_deref(), Some("upstream_failed"));
    assert_eq!(
        cold.error.as_deref(),
        Some("Wait a few minutes for Copilot limits.")
    );
    for status in [429, 503, 401] {
        advance_to(next_due(&registry, QUOTA_INTERVAL)).await;
        registry.refresh_tick(&cancel).await;
        let failed = registry.get_usage(Some("copilot")).await.remove(0);
        assert_eq!(
            failed.error.as_deref(),
            Some(format!("provider returned HTTP {status} (no response body)").as_str())
        );
        assert!(failed.usage.is_none());
        if status != 401 {
            assert_eq!(failed.error_class.as_deref(), Some("upstream_failed"));
        }
        next_due(&registry, QUOTA_INTERVAL);
        assert_eq!(
            registry.slot_store().lock().unwrap().snapshot()[0].0.handle,
            handle
        );
    }
    assert!(!client.copilot_usage_unsupported());
    client.state.invalidate_current_connection().await;
    server.await.unwrap();
}

#[tokio::test]
async fn copilot_older_vault_enables_local_lane_only_until_the_binding_changes() {
    let (listener, path, key, daemon_id, _dir) = loopback_listener("older-copilot-vault").await;
    let server = tokio::spawn(async move {
        let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
        reply_route(&mut stream, 7, 1).await;
        reply(
            &mut stream,
            "credential.list_scoped",
            FrameType::Response,
            LIST,
        )
        .await;
        reply(
            &mut stream,
            "credential.copilot_usage",
            FrameType::Response,
            r#"{"result":{"error":{"code":"unknown_method","class":"transient"}}}"#,
        )
        .await;
        reply(
            &mut stream,
            "credential.copilot_usage",
            FrameType::Error,
            r#"{"code":"unknown_method","class":"transient"}"#,
        )
        .await;
        reply(
            &mut stream,
            "credential.copilot_usage",
            FrameType::Error,
            r#"{"code":"unknown_method","message":"unknown method 'credential.copilot_usage'"}"#,
        )
        .await;
        reply(
            &mut stream,
            "credential.list_scoped",
            FrameType::Error,
            r#"{"code":"unknown_channel"}"#,
        )
        .await;
        reply_route(&mut stream, 7, 2).await;
        reply(
            &mut stream,
            "credential.list_scoped",
            FrameType::Response,
            LIST,
        )
        .await;
        reply(
            &mut stream,
            "credential.copilot_usage",
            FrameType::Response,
            PREMIUM,
        )
        .await;
    });
    let client = Arc::new(VaultClient::new(path));
    let provider = provider(client.clone()).await;
    let [handle] = provider.handles().unwrap().try_into().unwrap();
    for _ in 0..2 {
        assert_eq!(
            client.copilot_usage(ID).await,
            Err(CopilotUsageError::Vault(VaultGetError::Transient))
        );
        assert_eq!(provider.handles().unwrap(), std::slice::from_ref(&handle));
    }
    assert_eq!(
        provider
            .fetch_handle(&handle)
            .await
            .usage
            .unwrap_err()
            .to_string(),
        "This Credential Vault can't read Copilot limits yet. Update CortexKit."
    );
    for _ in 0..3 {
        assert_eq!(
            client.copilot_usage(ID).await,
            Err(CopilotUsageError::Unsupported)
        );
        assert_eq!(provider.handles().unwrap(), [CredentialHandle::implicit()]);
    }
    CredentialSource::list_scoped(client.as_ref())
        .await
        .unwrap();
    assert_eq!(provider.handles().unwrap(), std::slice::from_ref(&handle));
    assert!(provider.fetch_handle(&handle).await.usage.is_ok());
    assert_eq!(client.connections_established(), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn copilot_reads_share_the_vault_route_retry_and_timeout() {
    let (listener, path, key, daemon_id, _dir) = loopback_listener("copilot-retry").await;
    let server = tokio::spawn(async move {
        let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
        reply_route(&mut stream, 7, 1).await;
        reply(
            &mut stream,
            "credential.copilot_usage",
            FrameType::Error,
            r#"{"code":"unknown_channel"}"#,
        )
        .await;
        reply_route(&mut stream, 7, 2).await;
        reply(
            &mut stream,
            "credential.copilot_usage",
            FrameType::Response,
            REFUSAL,
        )
        .await;
        let unanswered = read_frame(&mut stream).await.unwrap().unwrap();
        assert_eq!(unanswered.header.epoch, 2);
        assert_eq!(
            serde_json::from_slice::<Value>(&unanswered.body).unwrap(),
            json!({
                "method": "credential.copilot_usage", "params": {"credential_id": ID}
            })
        );
        assert!(read_frame(&mut stream).await.unwrap().is_none());

        let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
        reply_route(&mut stream, 7, 3).await;
        reply(
            &mut stream,
            "credential.copilot_usage",
            FrameType::Response,
            PREMIUM,
        )
        .await;
    });
    let client = VaultClient::with_timeout(path, Duration::from_secs(1));
    assert_eq!(client.copilot_usage(ID).await.unwrap().status, 403);
    assert_eq!(client.connections_established(), 1);
    assert_eq!(
        client.copilot_usage(ID).await,
        Err(CopilotUsageError::Vault(VaultGetError::Unreachable))
    );
    assert_eq!(client.copilot_usage(ID).await.unwrap().status, 200);
    assert_eq!(client.connections_established(), 2);
    server.await.unwrap();
}
