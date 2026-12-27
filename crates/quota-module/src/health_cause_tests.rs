use super::{tests::healthy_snapshot, tests::test_vault, *};
use quota_core::{
    health::HealthSnapshot,
    vault_handles::{NOT_GRANTED, VAULT_LOCKED},
};
use serde_json::Value;
use std::time::Duration;

pub(super) async fn health_check_response(
    registry: &Arc<Registry>,
    serve: &ServeCounters,
) -> Vec<u8> {
    let (tx, mut rx) = mpsc::channel(4);
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        control_flags(),
        0,
        0,
        42,
        serde_json::to_vec(&ModuleControlRequest::HealthCheck {}).unwrap(),
    )
    .unwrap();
    handle_control_request(frame, &tx, registry, &test_vault(), serve)
        .await
        .unwrap();
    let response = rx.try_recv().expect("a response frame was sent");
    assert_eq!(response.header.ty, FrameType::Response);
    assert_eq!(response.header.channel, 0);
    assert_eq!(response.header.corr, 42);
    response.body
}

#[test]
fn health_reports_all_applicable_causes_without_changing_legacy_fields() {
    let legacy = |snapshot: &HealthSnapshot, live: Option<&LiveQuotaConfig>| {
        serde_json::to_value(health_report(
            snapshot,
            &test_vault(),
            &ServeCounters::default(),
            &Default::default(),
            live,
        ))
        .unwrap()
    };
    let healthy = healthy_snapshot();
    let baseline = legacy(&healthy, None);
    assert_eq!(baseline["status"], "ok");
    assert!(baseline.get("detail").is_none());
    assert!(baseline.get("causes").is_none());
    let check = |snapshot: &HealthSnapshot,
                 live: Option<&LiveQuotaConfig>,
                 status: &str,
                 detail: &str,
                 causes: Value,
                 metric_changes: Value| {
        let mut expected = baseline.clone();
        expected["status"] = json!(status);
        expected["detail"] = json!(detail);
        if !causes.is_null() {
            expected["causes"] = causes;
        }
        expected["metrics"]
            .as_object_mut()
            .unwrap()
            .extend(metric_changes.as_object().unwrap().clone());
        assert_eq!(legacy(snapshot, live), expected, "{detail}");
    };

    let stopped = "refresher stalled: last tick 5s ago";
    let poisoned = "slot store mutex poisoned: a serving/refresher task panicked";
    let denied = "The Credential Vault doesn't let Usage Limits read any sign-in, so limits are missing. 3 providers are read without it.";
    let locked =
        "The Credential Vault is locked, so limits are missing or old. Run `ck auth unlock`.";
    let silent = "The Credential Vault doesn't answer, so limits are missing.";
    let held = "No saved reset is used by itself, because the settings file isn't valid JSONC. `ck doctor` names the file.";
    let failed_inside = json!({"code": "failed_inside", "group": "defect"});
    let readings_stopped = json!({"code": "readings_stopped", "group": "defect", "values": {"since": 1_800_000_000_123u64}});
    let vault_no_access = json!({"code": "vault_no_access", "group": "permission"});
    let vault_locked = json!({"code": "vault_locked", "group": "vault_locked"});
    let vault_silent = json!({"code": "vault_silent", "group": "wait"});
    let resets_held_back = json!({"code": "resets_held_back", "group": "settings"});

    check(
        &HealthSnapshot {
            cache_poisoned: true,
            ..healthy_snapshot()
        },
        None,
        "failing",
        poisoned,
        json!([failed_inside]),
        json!({}),
    );
    check(
        &HealthSnapshot {
            refresher_stalled: true,
            ..healthy_snapshot()
        },
        None,
        "degraded",
        stopped,
        json!([readings_stopped]),
        json!({"refresherStalled": true}),
    );
    let mut vault = healthy_snapshot();
    vault.vault_enumeration_failure = Some(NOT_GRANTED.into());
    check(
        &vault,
        None,
        "degraded",
        denied,
        json!([vault_no_access]),
        json!({"vaultEnumerationFailure": NOT_GRANTED}),
    );
    vault.vault_enumeration_failure = Some(VAULT_LOCKED.into());
    check(
        &vault,
        None,
        "degraded",
        locked,
        json!([vault_locked]),
        json!({"vaultEnumerationFailure": VAULT_LOCKED}),
    );
    vault.vault_silent = true;
    check(
        &vault,
        None,
        "degraded",
        locked,
        json!([vault_locked]),
        json!({"vaultEnumerationFailure": VAULT_LOCKED}),
    );
    vault.vault_enumeration_failure = None;
    check(
        &vault,
        None,
        "degraded",
        silent,
        json!([vault_silent]),
        json!({}),
    );

    let armed = serde_json::from_value(json!({"codex": {"auto_use_resets": 3600}})).unwrap();
    let live = LiveQuotaConfig::new(armed).with_user_file(Arc::new(|| {
        Err("the settings file isn't valid JSONC".into())
    }));
    let config_metrics = json!({
        "codexAutoUseResetsSecs": 0, "codexRedeemOnAccountWallMinResetSecs": 0,
        "codexResetsArmed": false, "claudeAutoUseResetsSecs": 0, "claudeResetsArmed": false,
        "source": "file", "loadedAt": null, "lastError": "the settings file isn't valid JSONC"
    });
    check(
        &healthy,
        Some(&live),
        "ok",
        held,
        json!([resets_held_back]),
        json!({"quotaConfig": config_metrics}),
    );

    let missing = HealthSnapshot {
        fresh: 2,
        unconfigured: vec!["not-set-up".into()],
        ..healthy_snapshot()
    };
    check(
        &missing,
        None,
        "ok",
        "2 serving, 0 degraded, 1 unconfigured of 3; 0 of 0 cookie logins stale",
        Value::Null,
        json!({"fresh": 2, "unconfigured": ["not-set-up"]}),
    );

    let mut combined = HealthSnapshot {
        vault_enumeration_failure: Some(NOT_GRANTED.into()),
        vault_silent: true,
        ..healthy_snapshot()
    };
    check(
        &combined,
        Some(&live),
        "degraded",
        denied,
        json!([vault_no_access, resets_held_back]),
        json!({"vaultEnumerationFailure": NOT_GRANTED, "quotaConfig": config_metrics}),
    );
    combined.refresher_stalled = true;
    let changes = json!({"refresherStalled": true, "vaultEnumerationFailure": NOT_GRANTED, "quotaConfig": config_metrics});
    check(
        &combined,
        Some(&live),
        "degraded",
        stopped,
        json!([readings_stopped, vault_no_access, resets_held_back]),
        changes.clone(),
    );
    combined.cache_poisoned = true;
    check(
        &combined,
        Some(&live),
        "failing",
        poisoned,
        json!([
            failed_inside,
            readings_stopped,
            vault_no_access,
            resets_held_back
        ]),
        changes,
    );
}

#[tokio::test(start_paused = true)]
async fn health_stall_since_uses_captured_wall_time() {
    let registry = Arc::new(Registry::new(vec![]));
    let started_at = 1_700_000_000_321i64;
    let serve = ServeCounters {
        process_started_at: chrono::DateTime::from_timestamp_millis(started_at).unwrap(),
        ..Default::default()
    };
    let day = Duration::from_secs(86_400);
    tokio::time::advance(day).await;
    let body: Value =
        serde_json::from_slice(&health_check_response(&registry, &serve).await).unwrap();
    assert_eq!(body["status"], "degraded");
    assert_eq!(body["detail"], "refresher never ticked since startup");
    assert_eq!(body["metrics"]["lastTickAgeSecs"], Value::Null);
    assert_eq!(body["metrics"]["refresherStalled"], true);
    assert_eq!(
        body["causes"],
        json!([{"code": "readings_stopped", "group": "defect", "values": {"since": started_at}}])
    );

    let before = chrono::Utc::now();
    registry.refresh_tick(&CancellationToken::new()).await;
    let after = chrono::Utc::now();
    let last_tick = registry
        .health()
        .last_tick_wall_time
        .expect("the refresh turn recorded a tick");
    assert!((before..=after).contains(&last_tick));
    for days in 1..=2 {
        // Move only the steady clock. The timestamp must not be reconstructed
        // from the report time minus the age, even after a long stall.
        tokio::time::advance(day).await;
        let body: Value =
            serde_json::from_slice(&health_check_response(&registry, &serve).await).unwrap();
        let age = days * day.as_secs();
        assert_eq!(body["status"], "degraded");
        assert_eq!(
            body["detail"],
            format!("refresher stalled: last tick {age}s ago")
        );
        assert_eq!(body["metrics"]["lastTickAgeSecs"], age);
        assert_eq!(body["metrics"]["refresherStalled"], true);
        assert_eq!(
            body["causes"],
            json!([{"code": "readings_stopped", "group": "defect", "values": {"since": last_tick.timestamp_millis()}}])
        );
    }
}
