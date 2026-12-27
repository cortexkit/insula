use super::*;
use crate::model::ProviderUsage;
use crate::provider::{CredentialHandle, FetchAttempt, UsageProvider};
use crate::store::SlotKey;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

const AT: i64 = 1_790_394_000_000;
const CREDENTIAL: &str = "chatgpt:openai:synthetic";

/// A poll whose windows state a reset, or state none.
struct Poll(&'static str, bool);
#[async_trait::async_trait]
impl UsageProvider for Poll {
    fn name(&self) -> &str {
        self.0
    }
    fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
        Ok(vec![CredentialHandle::scoped(CREDENTIAL, "oauth")])
    }
    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        let mut entry: ProviderUsage = serde_json::from_value(json!({
            "provider":self.0,"account":"synthetic-account","source":"oauth",
            "accountInfo":{"email":"synthetic@example.invalid"},
            "usage":{"primary":{"usedPercent":40,"windowMinutes":300,"resetsAt":"2026-09-26T06:00:00Z"},
                "secondary":{"usedPercent":70,"windowMinutes":10080,"resetsAt":"2026-09-30T04:00:00Z"}}
        })).unwrap();
        if !self.1 {
            for window in crate::model::windows_mut(entry.usage.as_mut().unwrap()) {
                window.resets_at = None;
            }
        }
        FetchAttempt::from_provider_usage(Ok(entry))
            .with_value_observed_at(DateTime::from_timestamp_millis(AT - 1000).unwrap())
    }
}

async fn registry(provider: &'static str) -> Registry {
    registry_polling(Poll(provider, true)).await
}

async fn registry_polling(poll: Poll) -> Registry {
    let registry = Registry::new(vec![Box::new(poll)]);
    registry.refresh_tick(&CancellationToken::new()).await;
    registry
}

fn row(provider: &str) -> Value {
    json!({"provider":provider,"credentialId":CREDENTIAL,"observedAtMs":AT,
        "headers":{"anthropic-ratelimit-unified-5h-utilization":"0.6",
            "x-codex-primary-used-percent":"80","x-codex-primary-window-minutes":"10080",
            "x-codex-primary-reset-at":"1790740800"}})
}

fn ignored(registry: &Registry, writer: ObservationWriter, row: Value, reason: &str) {
    let result = registry.observe_calls(writer, vec![row]);
    assert_eq!(result.accepted, 0);
    assert_eq!(result.ignored.len(), 1);
    assert_eq!(result.ignored[0].reason, reason);
}

#[test]
fn observation_sources_cannot_call_reset_policy() {
    for source in [
        include_str!("call_observations.rs"),
        include_str!("codex_call_windows.rs"),
    ] {
        let body = crate::tests::production_body(source);
        for forbidden in [
            "ResetCoordinator",
            "UsageFacts",
            "observe_headroom",
            "observe_handle",
            "process_tick",
        ] {
            assert!(
                !body.contains(forbidden),
                "observation source refers to {forbidden}"
            );
        }
    }
}

#[tokio::test]
async fn claustrum_requires_matching_vouch() {
    let registry = registry("claude").await;
    ignored(
        &registry,
        ObservationWriter::Claustrum,
        row("claude"),
        "vouch_mismatch",
    );
    let mut bad = row("claude");
    bad["vouched"] = json!({"principal":"enrolled:synthetic","credentialId":"wrong"});
    ignored(
        &registry,
        ObservationWriter::Claustrum,
        bad,
        "vouch_mismatch",
    );
    let mut good = row("claude");
    good["vouched"] = json!({"principal":"enrolled:synthetic","credentialId":CREDENTIAL});
    assert_eq!(
        registry
            .observe_calls(ObservationWriter::Claustrum, vec![good])
            .accepted,
        1
    );
    assert_eq!(
        registry.call_observation_metrics().vouched_principals["enrolled:synthetic"],
        1
    );
}

#[tokio::test]
async fn only_claustrum_may_vouch() {
    let registry = registry("claude").await;
    let mut bad = row("claude");
    bad["vouched"] = json!({"principal":"enrolled:synthetic","credentialId":CREDENTIAL});
    ignored(
        &registry,
        ObservationWriter::Broca,
        bad.clone(),
        "vouch_mismatch",
    );
    bad["vouched"] = Value::Null;
    ignored(&registry, ObservationWriter::Broca, bad, "vouch_mismatch");
}

#[tokio::test]
async fn credential_id_is_required_even_with_a_matching_account() {
    let registry = registry("claude").await;
    let before = registry.usage_snapshot(None).await.to_envelope();
    for writer in [ObservationWriter::Broca, ObservationWriter::Claustrum] {
        let mut bad = row("claude");
        bad.as_object_mut().unwrap().remove("credentialId");
        bad["account"] = json!("synthetic-account");
        if writer == ObservationWriter::Claustrum {
            bad["vouched"] = json!({"principal":"enrolled:synthetic","credentialId":CREDENTIAL});
        }
        let result = registry.observe_calls(writer, vec![bad]);
        assert_eq!(result.accepted, 0);
        assert_eq!(
            serde_json::to_value(&result.ignored).unwrap(),
            json!([{"reason":"invalid_observation"}])
        );
        assert_eq!(before, registry.usage_snapshot(None).await.to_envelope());
    }
}

#[tokio::test]
async fn unknown_credential_cannot_fall_back_to_account() {
    let registry = registry("claude").await;
    let mut bad = row("claude");
    bad["credentialId"] = json!("missing");
    bad["account"] = json!("synthetic-account");
    ignored(
        &registry,
        ObservationWriter::Broca,
        bad,
        "unknown_credential",
    );
    assert_eq!(
        registry
            .observe_calls(ObservationWriter::Broca, vec![row("claude")])
            .accepted,
        1
    );
}

#[tokio::test]
async fn account_mismatch_refuses_without_mutation() {
    let registry = registry("claude").await;
    let before = registry.usage_snapshot(None).await.to_envelope();
    let mut bad = row("claude");
    bad["account"] = json!("another-account");
    ignored(&registry, ObservationWriter::Broca, bad, "account_mismatch");
    assert_eq!(before, registry.usage_snapshot(None).await.to_envelope());
}

#[tokio::test]
async fn future_reading_is_refused() {
    let registry = registry("claude").await;
    let mut bad = row("claude");
    bad["observedAtMs"] = json!(Utc::now().timestamp_millis() + 61_000);
    ignored(&registry, ObservationWriter::Broca, bad, "future_reading");
}

#[tokio::test]
async fn early_new_period_refuses_whole_row_for_both_providers() {
    for provider in ["claude", "codex"] {
        let registry = registry(provider).await;
        let before = registry.usage_snapshot(None).await.to_envelope();
        let mut bad = row(provider);
        bad["headers"] = json!({
            "anthropic-ratelimit-unified-5h-utilization":"0.01",
            "anthropic-ratelimit-unified-5h-reset":"1791345600",
            "x-codex-primary-used-percent":"1","x-codex-primary-window-minutes":"10080",
            "x-codex-primary-reset-at":"1791345600"});
        ignored(
            &registry,
            ObservationWriter::Broca,
            bad.clone(),
            "early_new_period",
        );
        assert_eq!(before, registry.usage_snapshot(None).await.to_envelope());
        bad["observedAtMs"] = json!(1790740800000_i64);
        assert_eq!(
            registry
                .observe_calls(ObservationWriter::Broca, vec![bad])
                .accepted,
            1
        );
    }
}

/// A reply with no reset can't show a new period began: it may not lower the
/// held usage, and when it raises it the poll's reset time stays.
#[tokio::test]
async fn a_reply_without_a_reset_keeps_the_period_and_cannot_lower_usage() {
    let registry = registry("codex").await;
    let mut lower = row("codex");
    lower["headers"] = json!({"x-codex-primary-used-percent":"10",
        "x-codex-primary-window-minutes":"10080","x-codex-primary-reset-at":""});
    ignored(
        &registry,
        ObservationWriter::Broca,
        lower,
        "window_regressed",
    );
    let mut higher = row("codex");
    higher["headers"] = json!({"x-codex-primary-used-percent":"90",
        "x-codex-primary-window-minutes":"10080"});
    assert_eq!(
        registry
            .observe_calls(ObservationWriter::Broca, vec![higher])
            .accepted,
        1
    );
    let entries = registry.get_usage(None).await;
    let weekly = entries[0]
        .usage
        .as_ref()
        .unwrap()
        .secondary
        .as_ref()
        .unwrap();
    assert_eq!(weekly.used_percent, 90.0);
    assert_eq!(weekly.resets_at.as_deref(), Some("2026-09-30T04:00:00Z"));
}

/// After a poll without a reset, only a reply that states a real one shows that
/// a new period began. Zero and negative numbers mean that none is set.
#[tokio::test]
async fn a_reset_that_is_no_time_cannot_lower_an_undated_poll() {
    let lower = |provider: &str, reset: &str| {
        let mut lower = row(provider);
        lower["headers"] = json!({
            "anthropic-ratelimit-unified-5h-utilization":"0.05",
            "anthropic-ratelimit-unified-5h-reset":reset,
            "x-codex-primary-used-percent":"5","x-codex-primary-window-minutes":"300",
            "x-codex-primary-reset-at":reset});
        lower
    };
    for provider in ["claude", "codex"] {
        for reset in ["0", "-1", ""] {
            let registry = registry_polling(Poll(provider, false)).await;
            ignored(
                &registry,
                ObservationWriter::Broca,
                lower(provider, reset),
                "window_regressed",
            );
        }
        let registry = registry_polling(Poll(provider, false)).await;
        let result = registry.observe_calls(
            ObservationWriter::Broca,
            vec![lower(provider, "1790412000")],
        );
        assert_eq!(result.accepted, 1, "{provider}");
    }
}

#[tokio::test]
async fn codex_matches_length_not_primary_slot_and_never_adds_periods() {
    let registry = registry("codex").await;
    assert_eq!(
        registry
            .observe_calls(ObservationWriter::Broca, vec![row("codex")])
            .accepted,
        1
    );
    let entries = registry.get_usage(None).await;
    let usage = entries[0].usage.as_ref().unwrap();
    assert_eq!(usage.primary.as_ref().unwrap().used_percent, 40.0);
    assert_eq!(usage.secondary.as_ref().unwrap().used_percent, 80.0);
    let mut unknown = row("codex");
    unknown["observedAtMs"] = json!(AT + 1000);
    unknown["headers"]["x-codex-primary-window-minutes"] = json!("60");
    ignored(
        &registry,
        ObservationWriter::Broca,
        unknown,
        "no_usable_window",
    );
}

#[tokio::test]
async fn malformed_and_oversize_rows_do_not_refuse_siblings() {
    let registry = registry("claude").await;
    let mut oversized = row("claude");
    oversized["frame"] = json!({"padding":"x".repeat(16 * 1024)});
    let mut wrong_frame = row("claude");
    wrong_frame["frame"] = json!([]);
    let result = registry.observe_calls(
        ObservationWriter::Broca,
        vec![oversized, wrong_frame, row("claude")],
    );
    assert_eq!(result.accepted, 1);
    assert_eq!(
        result.ignored.iter().map(|i| i.reason).collect::<Vec<_>>(),
        vec!["invalid_observation"; 2]
    );
    assert_eq!(
        registry.call_observation_metrics().by_writer["reserved:broca"],
        3
    );
}

#[tokio::test(start_paused = true)]
async fn codex_cadence_exception_tracks_live_config() {
    let mut registry = registry("codex").await;
    let config = crate::config::LiveQuotaConfig::from(crate::config::QuotaConfig::default());
    registry.live_config = Some(config.clone());
    // A reply reading 30 s after the poll holds the next poll to 30 s past the
    // normal one. So at the normal due time, only armed Codex resets (which skip
    // the call-based poll delay) make the poll due.
    tokio::time::advance(std::time::Duration::from_secs(30)).await;
    assert_eq!(
        registry
            .observe_calls(ObservationWriter::Broca, vec![row("codex")])
            .accepted,
        1
    );
    let key = SlotKey::new("codex", CredentialHandle::scoped(CREDENTIAL, "oauth"));
    let slot = registry.store.lock().unwrap().get(&key).unwrap().clone();
    let last = slot.last_poll_completed_at.unwrap();
    let now = last + std::time::Duration::from_secs(60);
    let due = || {
        crate::requests::select_due_round_robin(
            &registry.providers,
            vec![(key.clone(), slot.clone())],
            now,
            None,
            registry.codex_resets_armed(),
            crate::refresh::CONCURRENCY_CAP,
        )
        .0
        .len()
    };
    assert_eq!(due(), 0);
    let armed = crate::config::QuotaConfig {
        codex: crate::config::CodexConfig {
            auto_use_resets: 1,
            ..crate::config::CodexConfig::default()
        },
        ..Default::default()
    };
    let temp = crate::tests::ResetTempDir::with_prefix("usage-observe", "live-config");
    let path = temp.path().join("quota.json");
    std::fs::write(&path, "{}").unwrap();
    let mut reloader = crate::config::ConfigReloader::new(
        path.clone(),
        Box::new(|s| serde_json::from_str(s).map_err(|e| e.to_string())),
        config.clone(),
    );
    reloader.check();
    std::fs::write(
        &path,
        serde_json::to_vec(&json!({"codex":{"auto_use_resets":armed.codex.auto_use_resets}}))
            .unwrap(),
    )
    .unwrap();
    reloader.check();
    assert_eq!(
        due(),
        1,
        "arming resets must restore the normal poll immediately"
    );
    std::fs::write(&path, "{}").unwrap();
    reloader.check();
    assert_eq!(due(), 0);
    assert_eq!(
        slot.poll_due_at("codex", now, false),
        slot.last_call_observation_at.unwrap() + crate::refresh::BASE_INTERVAL
    );
}

/// A replaced credential is read in the turn that lists it, also while model
/// replies keep reporting. Without a replacement the replies still hold the poll.
#[tokio::test(start_paused = true)]
async fn a_replaced_record_is_polled_although_replies_keep_arriving() {
    use crate::credential_source::{
        CredentialSource, ScopedRowState, ScopedSnapshot, VaultCredential, VaultGetError,
    };
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Lists and serves the one credential at the current version.
    struct Vault(AtomicU64);
    #[async_trait::async_trait]
    impl CredentialSource for Vault {
        async fn get_scoped(&self, _: &str, _: u64) -> Result<VaultCredential, VaultGetError> {
            Ok(crate::vercel::testkit::credential(
                "synthetic",
                self.0.load(Ordering::SeqCst),
            ))
        }
        async fn list_scoped(&self) -> Result<ScopedSnapshot, VaultGetError> {
            Ok(ScopedSnapshot {
                grants: 1,
                rows: vec![ScopedRowState {
                    same_key: None,
                    incarnation: None,
                    credential_id: CREDENTIAL.into(),
                    credential_type: "oauth".into(),
                    record_version: self.0.load(Ordering::SeqCst),
                    state: "active".into(),
                    account_id: Some("synthetic-account".into()),
                    person_id: None,
                }],
            })
        }
    }

    struct VaultPoll {
        poll: Poll,
        vault: Arc<dyn CredentialSource>,
        polls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl UsageProvider for VaultPoll {
        fn name(&self) -> &str {
            self.poll.name()
        }
        fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
            self.poll.handles()
        }
        async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
            self.polls.fetch_add(1, Ordering::SeqCst);
            crate::credential_source::get_vault_credential(&self.vault, handle, 0)
                .await
                .unwrap();
            self.poll.fetch_handle(handle).await
        }
    }

    let vault = Arc::new(Vault(AtomicU64::new(1)));
    let polls = Arc::new(AtomicUsize::new(0));
    let mut registry = Registry::new(vec![Box::new(VaultPoll {
        poll: Poll("claude", true),
        vault: vault.clone(),
        polls: Arc::clone(&polls),
    })]);
    registry.attach_vault_handle_loader(Arc::default());
    registry.attach_credential_source(vault.clone());
    let tick = || async { registry.refresh_tick(&CancellationToken::new()).await };

    tick().await;
    tokio::time::advance(std::time::Duration::from_secs(100)).await;
    assert_eq!(
        registry
            .observe_calls(ObservationWriter::Broca, vec![row("claude")])
            .accepted,
        1
    );
    tokio::time::advance(std::time::Duration::from_secs(90)).await;
    tick().await;
    assert_eq!(polls.load(Ordering::SeqCst), 1, "a reply holds the poll");

    vault.0.store(2, Ordering::SeqCst);
    tick().await;
    assert_eq!(
        polls.load(Ordering::SeqCst),
        2,
        "the new record is read now"
    );
    tick().await;
    assert_eq!(polls.load(Ordering::SeqCst), 2, "and read once");

    // The turn that lists the record may have no room for it. A reply that comes
    // before the next turn doesn't put it off.
    let key = SlotKey::new("claude", CredentialHandle::scoped(CREDENTIAL, "oauth"));
    let now = scheduler_now();
    let mut slot = registry.store.lock().unwrap().get(&key).unwrap().clone();
    slot.last_accelerated_listed_version = Some(3);
    slot.wish_for_poll_at(now);
    slot.last_call_observation_at = Some(now);
    assert_eq!(slot.poll_due_at("claude", now, false), now);
}

/// The weekly window as the registry publishes it.
async fn published_weekly(registry: &Registry) -> f64 {
    registry.get_usage(None).await[0]
        .usage
        .as_ref()
        .unwrap()
        .secondary
        .as_ref()
        .unwrap()
        .used_percent
}

/// The reset cannot move backwards, even on a reply that reports higher use.
#[tokio::test]
async fn external_audit_an_earlier_reset_anchor_cannot_lower_usage() {
    let registry = registry("codex").await;
    assert_eq!(published_weekly(&registry).await, 70.0);
    for (percent, reset) in [("30", "1790737200"), ("80", "1790740799")] {
        let mut earlier = row("codex");
        earlier["headers"]["x-codex-primary-used-percent"] = json!(percent);
        earlier["headers"]["x-codex-primary-reset-at"] = json!(reset);
        ignored(
            &registry,
            ObservationWriter::Broca,
            earlier,
            "window_regressed",
        );
    }
    assert_eq!(published_weekly(&registry).await, 70.0);
}

/// Same-period decreases within the rounding tolerance cannot add up.
///
#[tokio::test]
async fn external_audit_in_tolerance_decreases_do_not_accumulate() {
    let registry = registry("codex").await;
    let mut accepted = 0;
    for step in 1..=20_i64 {
        let mut lower = row("codex");
        lower["observedAtMs"] = json!(AT + step * 1000);
        lower["headers"] = json!({
            "x-codex-primary-used-percent": (70 - step).to_string(),
            "x-codex-primary-window-minutes":"10080",
            "x-codex-primary-reset-at":"1790740800"});
        accepted += registry
            .observe_calls(ObservationWriter::Broca, vec![lower])
            .accepted;
    }
    assert_eq!(accepted, 1);
    assert_eq!(published_weekly(&registry).await, 69.0);
}

#[tokio::test]
async fn a_reply_only_period_has_no_rounding_allowance_until_polled() {
    let registry = registry("codex").await;
    let mut reply = row("codex");
    reply["observedAtMs"] = json!(1_790_740_800_000_i64);
    reply["headers"]["x-codex-primary-reset-at"] = json!("1791345600");
    reply["headers"]["x-codex-primary-used-percent"] = json!("10");
    assert_eq!(
        registry
            .observe_calls(ObservationWriter::Broca, vec![reply.clone()])
            .accepted,
        1
    );

    reply["observedAtMs"] = json!(1_790_740_801_000_i64);
    reply["headers"]["x-codex-primary-used-percent"] = json!("11");
    assert_eq!(
        registry
            .observe_calls(ObservationWriter::Broca, vec![reply.clone()])
            .accepted,
        1
    );

    reply["observedAtMs"] = json!(1_790_740_802_000_i64);
    reply["headers"]["x-codex-primary-used-percent"] = json!("10.5");
    ignored(
        &registry,
        ObservationWriter::Broca,
        reply,
        "window_regressed",
    );
    assert_eq!(published_weekly(&registry).await, 11.0);
}

/// Answers each poll with the next of `readings`, a five-hour and a weekly
/// percent, and holds the answer while `answers` is locked.
struct SlowPoll {
    readings: std::sync::Mutex<Vec<Value>>,
    asked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    answers: std::sync::Arc<tokio::sync::Mutex<()>>,
}

#[async_trait::async_trait]
impl UsageProvider for SlowPoll {
    fn name(&self) -> &str {
        "codex"
    }
    fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
        Ok(vec![CredentialHandle::scoped(CREDENTIAL, "oauth")])
    }
    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        let usage = self.readings.lock().unwrap().remove(0);
        let nth = self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) as i64;
        drop(self.answers.lock().await);
        let entry: ProviderUsage = serde_json::from_value(json!({
            "provider":"codex","account":"synthetic-account","source":"oauth","usage":usage
        }))
        .unwrap();
        FetchAttempt::from_provider_usage(Ok(entry))
            .with_value_observed_at(DateTime::from_timestamp_millis(AT + nth * 1000).unwrap())
    }
}

const FIVE_HOURS: i64 = 300;
const WEEK: i64 = 10080;

fn polled(minutes: i64, percent: f64) -> Value {
    let resets_at = if minutes == WEEK {
        "2026-09-30T04:00:00Z"
    } else {
        "2026-09-26T06:00:00Z"
    };
    json!({"usedPercent":percent,"windowMinutes":minutes,"resetsAt":resets_at})
}

/// The slot, the length and the percent of each window in a reply.
type Named = &'static [(&'static str, i64, u32)];

fn reply(at: i64, windows: Named) -> Value {
    let mut row = json!({"provider":"codex","credentialId":CREDENTIAL,"observedAtMs":at,
        "headers":{}});
    for (slot, minutes, percent) in windows {
        row["headers"][format!("x-codex-{slot}-used-percent")] = json!(percent.to_string());
        row["headers"][format!("x-codex-{slot}-window-minutes")] = json!(minutes.to_string());
    }
    row
}

/// A poll has read 45% and 95% but isn't finished when a newer reply comes. The
/// reply wins for the windows that it names. The other one is the poll's, and
/// later replies are measured against the poll.
#[tokio::test(start_paused = true)]
async fn a_reply_that_overtakes_a_poll_wins_only_for_the_windows_it_names() {
    use std::sync::atomic::Ordering;
    let cases: [(Named, f64, f64); 4] = [
        (&[("primary", FIVE_HOURS, 60)], 60.0, 95.0),
        (&[("primary", WEEK, 97)], 45.0, 97.0),
        (&[("secondary", WEEK, 97)], 45.0, 97.0),
        (
            &[("primary", WEEK, 97), ("secondary", FIVE_HOURS, 60)],
            60.0,
            97.0,
        ),
    ];
    for (named, five_hours, week) in cases {
        for swapped in [false, true] {
            let (first, second) = (polled(FIVE_HOURS, 45.0), polled(WEEK, 95.0));
            let (first, second) = if swapped {
                (second, first)
            } else {
                (first, second)
            };
            let (asked, answers) = (std::sync::Arc::default(), std::sync::Arc::default());
            let registry = Registry::new(vec![Box::new(SlowPoll {
                readings: std::sync::Mutex::new(vec![
                    json!({"primary":polled(FIVE_HOURS, 40.0),"secondary":polled(WEEK, 40.0)}),
                    json!({"primary":first,"secondary":second}),
                ]),
                asked: std::sync::Arc::clone(&asked),
                answers: std::sync::Arc::clone(&answers),
            })]);
            let cancel = CancellationToken::new();
            registry.refresh_tick(&cancel).await;
            tokio::time::advance(std::time::Duration::from_secs(61)).await;
            let held = answers.lock().await;
            let meanwhile = async {
                while asked.load(Ordering::SeqCst) < 2 {
                    tokio::task::yield_now().await;
                }
                let row = reply(AT + 2000, named);
                let result = registry.observe_calls(ObservationWriter::Broca, vec![row]);
                assert_eq!(result.accepted, 1, "{named:?}");
                drop(held);
            };
            tokio::join!(registry.refresh_tick(&cancel), meanwhile);

            let entry = registry.get_usage(None).await.remove(0);
            assert!(entry.stale.is_none());
            assert_eq!(
                entry.fetched_at,
                DateTime::from_timestamp_millis(AT + 2000).map(crate::rfc3339_canonical)
            );
            let usage = entry.usage.unwrap();
            for (minutes, percent) in [(FIVE_HOURS, five_hours), (WEEK, week)] {
                let window = [&usage.primary, &usage.secondary]
                    .into_iter()
                    .flatten()
                    .find(|window| window.window_minutes == Some(minutes))
                    .unwrap();
                assert_eq!(window.used_percent, percent, "{named:?} {minutes}");
            }
            ignored(
                &registry,
                ObservationWriter::Broca,
                reply(AT + 3000, &[("primary", WEEK, 50)]),
                "window_regressed",
            );
        }
    }
}

/// The poll has seen the next period, and the reply still speaks of the last
/// one. Its figure doesn't belong to the poll's reset.
#[test]
fn a_newer_reply_about_an_ended_period_leaves_the_polls_window() {
    let at = |seconds| DateTime::from_timestamp(AT / 1000 + seconds, 0);
    let usage = |percent: f64, resets_at: &str| -> crate::model::Usage {
        serde_json::from_value(json!({"primary":
            {"usedPercent":percent,"windowMinutes":FIVE_HOURS,"resetsAt":resets_at}}))
        .unwrap()
    };
    for (poll_reset, percent, baseline) in [
        ("2026-09-26T11:00:00Z", 1.0, 1.0),
        // The same reset a second later isn't another period.
        ("2026-09-26T06:00:01Z", 41.0, 1.0),
    ] {
        let mut polled = usage(1.0, poll_reset);
        let held = usage(41.0, "2026-09-26T06:00:00Z");
        let replied_at = [at(2), None];
        let (floor, _) = lay_newer_replies_over(&mut polled, at(1), &held, replied_at, "codex");
        let window = polled.primary.unwrap();
        assert_eq!(window.used_percent, percent, "{poll_reset}");
        assert_eq!(window.resets_at.as_deref(), Some(poll_reset));
        assert_eq!(floor, [Some(baseline), None]);
    }
}
