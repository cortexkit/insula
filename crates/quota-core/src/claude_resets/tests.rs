use super::mock::{self, MockAnthropic, MockSource, ACCOUNT, BEARER, ORGANIZATION};
use super::*;
use crate::codex_resets::{RedemptionJournal, SavedResetResult};
use crate::provider::{CredentialHandle, UsageProvider};
use serde_json::json;
use std::sync::Arc;

fn at(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .unwrap()
        .with_timezone(&Utc)
}

fn now() -> DateTime<Utc> {
    at("2026-10-06T12:00:00Z")
}

#[test]
fn kinds_follow_claude_codes_rule_including_fable_and_the_clears_fallback() {
    for (grant, kind) in [
        // Giving back the weekly model limit wins over everything else.
        (
            json!({"gives_back_weekly": true, "type": "session", "clears": ["five_hour"]}),
            "model_weekly",
        ),
        (
            json!({"gives_back_weekly": false, "type": "weekly"}),
            "weekly",
        ),
        (
            json!({"type": "session", "clears": ["seven_day"]}),
            "session",
        ),
        (json!({"type": "full", "clears": ["five_hour"]}), "full"),
        // Without a known type, the windows cleared decide.
        (json!({"clears": ["five_hour"]}), "session"),
        (
            json!({"type": "future_kind", "clears": ["five_hour"]}),
            "session",
        ),
        (json!({"clears": ["seven_day", "seven_day_opus"]}), "weekly"),
        (json!({"clears": ["five_hour", "seven_day"]}), "full"),
        (json!({"clears": []}), "full"),
        (json!({}), "full"),
        // Window keys Claude Code does not know are dropped before deciding.
        (
            json!({"clears": ["five_hour", "made_up_window"]}),
            "session",
        ),
        (json!({"clears": ["made_up_window"]}), "full"),
    ] {
        assert_eq!(grant_kind(&grant), kind, "{grant}");
    }
}

fn held_grant(id: &str, kind: &'static str, ends_at: Option<&str>) -> HeldGrant {
    HeldGrant {
        id: id.to_string(),
        kind,
        resets_left: 1,
        starts_at: Some(at("2020-01-01T00:00:00Z")),
        ends_at: ends_at.map(at),
        paused: false,
        usable_now: true,
        use_requires_limit: true,
        unavailable_reason: None,
    }
}

#[test]
fn the_grant_chosen_is_the_soonest_expiring_available_one_of_its_kind() {
    let mut paused = held_grant("paused", "session", Some("2026-10-07T00:00:00Z"));
    paused.paused = true;
    let mut unusable = held_grant("unusable", "session", Some("2026-10-07T00:00:00Z"));
    unusable.usable_now = false;
    let mut blocked = held_grant("blocked", "session", Some("2026-10-07T00:00:00Z"));
    blocked.unavailable_reason = Some("blocked_five_hour".into());
    let mut used = held_grant("used", "session", Some("2026-10-07T00:00:00Z"));
    used.resets_left = 0;
    let mut future = held_grant("future", "session", Some("2026-10-07T00:00:00Z"));
    future.starts_at = Some(at("2026-10-06T13:00:00Z"));
    let held = HeldResets {
        grants: vec![
            paused,
            unusable,
            blocked,
            used,
            future,
            held_grant("expired", "session", Some("2026-10-06T11:00:00Z")),
            held_grant("other-kind", "weekly", Some("2026-10-07T00:00:00Z")),
            held_grant("no-expiry", "session", None),
            held_grant("later", "session", Some("2026-10-20T00:00:00Z")),
            held_grant("sooner", "session", Some("2026-10-10T00:00:00Z")),
        ],
        ..HeldResets::default()
    };
    assert_eq!(choose_grant(&held, "session", now()).unwrap().id, "sooner");
    assert_eq!(
        choose_grant(&held, "weekly", now()).unwrap().id,
        "other-kind"
    );
    assert!(choose_grant(&held, "full", now()).is_none());

    // Claude refuses anything but its next grant, so that one wins when it
    // is available, and is passed over when it is not.
    let mut preferred = held.clone();
    preferred.next_grant_id = Some("later".into());
    assert_eq!(
        choose_grant(&preferred, "session", now()).unwrap().id,
        "later"
    );
    preferred.next_grant_id = Some("paused".into());
    assert_eq!(
        choose_grant(&preferred, "session", now()).unwrap().id,
        "sooner"
    );

    // Only unusable grants of the kind: nothing to spend.
    let only_unusable = HeldResets {
        grants: held.grants[..6].to_vec(),
        ..HeldResets::default()
    };
    assert!(choose_grant(&only_unusable, "session", now()).is_none());
}

#[test]
fn held_grants_need_a_claude_shaped_id_and_never_print_it() {
    let block = mock::eligible(
        vec![
            mock::grant("good_id-1", "2099-01-01T00:00:00Z", json!({})),
            mock::grant("Bad Id", "2099-01-01T00:00:00Z", json!({})),
            mock::grant(&"x".repeat(41), "2099-01-01T00:00:00Z", json!({})),
            json!({"resets_left": 1, "paused": false}),
        ],
        Some("not a valid id"),
    );
    let held = held_resets(Some(&block)).unwrap();
    assert_eq!(held.grants.len(), 1);
    assert_eq!(held.grants[0].id, "good_id-1");
    assert_eq!(held.next_grant_id, None);
    assert!(!format!("{held:?}").contains("good_id-1"));
    assert!(held_resets(Some(&json!({"eligible": false, "grants": []}))).is_none());
}

#[test]
fn each_redemption_result_maps_to_its_published_outcome() {
    use crate::codex_resets::SavedResetError as E;
    let reply = |body: Value| map_reply(body.to_string().as_bytes());
    assert_eq!(reply(json!({"result": "reset"})), Ok(ConsumeOutcome::Reset));
    assert_eq!(
        reply(json!({"result": "already_used", "reason": "already_used"})),
        Ok(ConsumeOutcome::AlreadyRedeemed)
    );
    assert_eq!(
        reply(json!({"result": "not_limited", "reason": "not_limited"})),
        Ok(ConsumeOutcome::NothingToReset)
    );
    assert_eq!(
        reply(json!({"result": "cooldown", "cooldown_until": "2026-10-06T13:00:00Z"})),
        Err(E::ProviderCooldown(Some(at("2026-10-06T13:00:00Z"))))
    );
    assert_eq!(
        reply(json!({"result": "cooldown", "cooldown_until": null})),
        Err(E::ProviderCooldown(None))
    );
    assert_eq!(
        reply(json!({"result": "ineligible", "reason": "tier"})),
        Err(E::ProviderDeclined {
            result: "ineligible".into(),
            reason: Some("tier".into())
        })
    );
    assert_eq!(
        reply(json!({"result": "unavailable", "reason": "Not A Code <x>"})),
        Err(E::ProviderDeclined {
            result: "unavailable".into(),
            reason: Some("unrecognized".into())
        })
    );
    assert!(matches!(
        reply(json!({"result": "something_new"})),
        Err(E::UndecidedRefusal(_))
    ));
    assert!(matches!(
        map_reply(b"not json"),
        Err(E::UndecidedRefusal(_))
    ));

    assert!(matches!(
        map_failure(FetchError::ProviderStatus(429, "slow down".into())),
        E::UnavailableRefusal(_)
    ));
    for undecided in [
        FetchError::ProviderStatus(503, "down".into()),
        FetchError::Unreachable("connection reset".into()),
    ] {
        assert!(matches!(map_failure(undecided), E::ResetAnswerMissing(_)));
    }
    for refused in [401, 403, 400] {
        assert!(matches!(
            map_failure(FetchError::ProviderStatus(refused, "no".into())),
            E::ProviderRefused(_)
        ));
    }
}

fn handle() -> CredentialHandle {
    CredentialHandle::scoped(mock::CREDENTIAL_ID, "oauth")
}

struct Fixture {
    server: MockAnthropic,
    source: Arc<MockSource>,
    provider: crate::anthropic::AnthropicProvider,
    journal: std::path::PathBuf,
    _temp: crate::tests::ResetTempDir,
}

impl Fixture {
    async fn new(block: Value) -> Self {
        Self::for_account(block, None).await
    }

    /// As `new`, with the vault serving `account_id` instead of [`ACCOUNT`].
    async fn for_account(block: Value, account_id: Option<&str>) -> Self {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-claude-reset", "journal");
        let journal = temp.path().join("redemptions.json");
        let server = MockAnthropic::start(mock::usage_body(block)).await;
        let source = Arc::new(MockSource {
            account_id: account_id.map(str::to_string),
            ..MockSource::default()
        });
        let provider = Self::provider(&server, &source, &journal).await;
        Self {
            server,
            source,
            provider,
            journal,
            _temp: temp,
        }
    }

    /// A provider over the same journal, as after a restart, that has polled.
    async fn provider(
        server: &MockAnthropic,
        source: &Arc<MockSource>,
        journal: &std::path::Path,
    ) -> crate::anthropic::AnthropicProvider {
        let provider = crate::anthropic::AnthropicProvider::redemption_fixture(
            source.clone(),
            &server.base,
            journal.to_path_buf(),
            None,
        );
        let attempt = provider.fetch_handle(&handle()).await;
        assert!(attempt.usage.is_ok(), "the fixture poll must succeed");
        provider
    }

    async fn spend(&self, request_id: &str, kind: &str) -> SavedResetResult {
        let result = self
            .provider
            .use_saved_reset(&handle(), ACCOUNT, None, request_id, Some(kind))
            .await;
        // Let a dispatched vault auth-failure report reach the mock.
        tokio::task::yield_now().await;
        result
    }
}

/// The real provider behind two sign-ins of one account.
struct TwoSignIns(crate::anthropic::AnthropicProvider, &'static str);

#[async_trait::async_trait]
impl UsageProvider for TwoSignIns {
    fn name(&self) -> &str {
        "claude"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
        Ok(vec![handle(), CredentialHandle::scoped(self.1, "oauth")])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> crate::provider::FetchAttempt {
        self.0.fetch_handle(handle).await
    }

    async fn use_saved_reset(
        &self,
        handle: &CredentialHandle,
        account_id: &str,
        person_id: Option<&str>,
        request_id: &str,
        kind: Option<&str>,
    ) -> SavedResetResult {
        self.0
            .use_saved_reset(handle, account_id, person_id, request_id, kind)
            .await
    }
}

/// Only the newer of the two readings states a grant, and `usage.get` shows
/// that one. The press must reach it, no matter in which order the two
/// sign-ins are listed.
#[tokio::test]
async fn a_press_uses_the_sign_in_whose_reading_is_shown() {
    const OTHER_BEARER: &str = "synthetic-other-bearer";
    for other_id in ["oauth:anthropic:a-first", "oauth:anthropic:z-last"] {
        for other_is_newer in [true, false] {
            let grant = mock::grant(
                "grant-shown",
                "2099-01-01T00:00:00Z",
                json!({"type": "session"}),
            );
            let with_grant = mock::usage_body(mock::eligible(vec![grant], None));
            let without = mock::usage_body(mock::eligible(vec![], None));
            let (first, other) = if other_is_newer {
                (without, with_grant)
            } else {
                (with_grant, without)
            };
            let server = MockAnthropic::start(first).await;
            server.set_usage_for(OTHER_BEARER, other);
            let temp = crate::tests::ResetTempDir::with_prefix("ck-claude-reset", "two");
            let source = Arc::new(MockSource {
                other: Some((other_id, OTHER_BEARER, ACCOUNT)),
                ..MockSource::default()
            });
            let provider = crate::anthropic::AnthropicProvider::redemption_fixture(
                source,
                &server.base,
                temp.path().join("redemptions.json"),
                None,
            );
            let registry = crate::Registry::new(vec![Box::new(TwoSignIns(provider, other_id))]);
            registry
                .refresh_tick(&tokio_util::sync::CancellationToken::new())
                .await;
            let set_newer = |newer: &str| {
                let mut store = registry.store.lock().unwrap();
                for (key, mut slot) in store.snapshot() {
                    let age = if key.handle.stable_id() == newer {
                        1
                    } else {
                        90
                    };
                    slot.last_success_wall = Some(Utc::now() - chrono::Duration::seconds(age));
                    assert!(store.publish_if_current(
                        &key,
                        slot.incarnation,
                        slot.attempt_sequence,
                        slot
                    ));
                }
            };
            let (newer, older) = if other_is_newer {
                (other_id, mock::CREDENTIAL_ID)
            } else {
                (mock::CREDENTIAL_ID, other_id)
            };
            set_newer(newer);
            let shown = registry.get_usage(Some("claude")).await;
            assert_eq!(shown.len(), 1);
            assert_eq!(shown[0].credential_ref.as_deref(), Some(newer));

            let press = || {
                registry.use_saved_reset(
                    "claude",
                    ACCOUNT,
                    None,
                    "phone-request-0001",
                    Some("session"),
                )
            };
            let (outcome, at, _) = press().await.unwrap();
            assert_eq!(outcome, ConsumeOutcome::Reset, "{newer} is shown");
            assert_eq!(server.redeems().len(), 1);
            assert!(server.redeems()[0].contains("\"grant_id\":\"grant-shown\""));

            // The same request again is answered by the journal, although the
            // other sign-in is the one shown now.
            set_newer(older);
            assert_eq!(press().await.unwrap(), (outcome, at, false));
            assert_eq!(server.redeems().len(), 1);
        }
    }
}

fn two_session_grants() -> Value {
    mock::eligible(
        vec![
            mock::grant(
                "grant-later",
                "2099-02-01T00:00:00Z",
                json!({"type": "session"}),
            ),
            mock::grant(
                "grant-sooner",
                "2099-01-01T00:00:00Z",
                json!({"type": "session"}),
            ),
            mock::grant(
                "grant-weekly",
                "2098-01-01T00:00:00Z",
                json!({"type": "weekly"}),
            ),
        ],
        None,
    )
}

/// A login with several organizations has one account id per organization,
/// `<account uuid>:<organization uuid>`, and one OAuth token for all of them.
/// The profile names only one organization, so the spend must address the
/// one in the account id, without asking the profile.
#[tokio::test]
async fn a_per_organization_account_spends_under_its_own_organization() {
    const OTHER_ORG: &str = "00000000-0000-4000-8000-0000000000c3";
    let account = format!("00000000-0000-4000-8000-0000000000b2:{OTHER_ORG}");
    let fixture = Fixture::for_account(two_session_grants(), Some(&account)).await;
    let result = fixture
        .provider
        .use_saved_reset(
            &handle(),
            &account,
            None,
            "phone-request-0001",
            Some("session"),
        )
        .await;
    assert_eq!(
        result.result.map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::Reset)
    );
    let redeems = fixture.server.redeems();
    assert_eq!(redeems.len(), 1);
    assert!(
        redeems[0].starts_with(&format!(
            "POST /api/organizations/{OTHER_ORG}/reset_rate_limits "
        )),
        "{}",
        redeems[0]
    );
    assert_eq!(fixture.server.profile_reads(), 0);
}

/// An account id with a colon that is not two uuids names no usable
/// organization; the spend stops before any request rather than falling back
/// to the profile's organization, which may be a different one.
#[tokio::test]
async fn a_malformed_per_organization_account_spends_nothing() {
    for account in [
        "00000000-0000-4000-8000-0000000000b2:not-an-organization",
        "not-an-account:00000000-0000-4000-8000-0000000000c3",
        "00000000-0000-4000-8000-0000000000b2:{00000000-0000-4000-8000-0000000000c3}",
    ] {
        let fixture = Fixture::for_account(two_session_grants(), Some(account)).await;
        let result = fixture
            .provider
            .use_saved_reset(
                &handle(),
                account,
                None,
                "phone-request-0001",
                Some("session"),
            )
            .await;
        assert!(
            matches!(
                result.result,
                Err(crate::codex_resets::SavedResetError::ProviderUnavailable(_))
            ),
            "{account}"
        );
        assert!(!result.consume_attempted, "{account}");
        assert!(fixture.server.redeems().is_empty(), "{account}");
        assert_eq!(fixture.server.profile_reads(), 0, "{account}");
    }
}

#[tokio::test]
async fn a_spend_posts_the_chosen_grant_under_the_profiles_organization() {
    let fixture = Fixture::new(two_session_grants()).await;
    let result = fixture.spend("phone-request-0001", "session").await;
    assert_eq!(
        result.result.map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::Reset)
    );
    assert!(result.consume_attempted);
    let redeems = fixture.server.redeems();
    assert_eq!(redeems.len(), 1);
    let request = redeems[0].to_ascii_lowercase();
    assert!(request.starts_with(&format!(
        "post /api/organizations/{ORGANIZATION}/reset_rate_limits http/1.1\r\n"
    )));
    assert!(request.contains(&format!("authorization: bearer {BEARER}\r\n")));
    assert!(request.contains("anthropic-beta: oauth-2025-04-20\r\n"));
    assert!(request.contains("user-agent: claude-cli/2.1.282 (external, cli)\r\n"));
    let body: Value = serde_json::from_str(redeems[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(
        body,
        json!({"program": "cedar_ember", "grant_id": "grant-sooner",
               "request_id": "phone-request-0001"})
    );
    assert_eq!(fixture.server.profile_reads(), 1);
    // Once decided, the journal needs only the outcome, not the grant.
    let journal = std::fs::read_to_string(&fixture.journal).unwrap();
    assert!(journal.contains("\"provider\": \"claude\""), "{journal}");
    assert!(!journal.contains("grant-"), "{journal}");
}

#[tokio::test]
async fn the_next_grant_is_preferred_over_the_soonest_expiring_one() {
    let mut block = two_session_grants();
    block["next_grant_id"] = json!("grant-later");
    let fixture = Fixture::new(block).await;
    fixture.spend("phone-request-0001", "session").await;
    assert!(fixture.server.redeems()[0].contains("\"grant_id\":\"grant-later\""));
}

#[tokio::test]
async fn a_retried_request_id_replays_its_outcome_without_a_second_post() {
    let fixture = Fixture::new(two_session_grants()).await;
    assert_eq!(
        fixture
            .spend("phone-request-0001", "session")
            .await
            .result
            .map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::Reset)
    );
    let retry = fixture.spend("phone-request-0001", "session").await;
    assert_eq!(
        retry.result.map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::Reset)
    );
    assert!(!retry.consume_attempted);
    // After a restart the journal alone still answers the retry.
    let restarted = Fixture::provider(&fixture.server, &fixture.source, &fixture.journal).await;
    let replay = restarted
        .use_saved_reset(
            &handle(),
            ACCOUNT,
            None,
            "phone-request-0001",
            Some("session"),
        )
        .await;
    assert_eq!(
        replay.result.map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::Reset)
    );
    assert!(!replay.consume_attempted);
    assert_eq!(fixture.server.redeems().len(), 1);
}

#[tokio::test]
async fn the_spend_bound_blocks_a_second_claude_redeem_for_the_same_account() {
    let fixture = Fixture::new(two_session_grants()).await;
    fixture.spend("phone-request-0001", "session").await;
    let second = fixture.spend("phone-request-0002", "weekly").await;
    assert!(
        matches!(second.result, Err(SavedResetError::RecentlySpent(_))),
        "{:?}",
        second.result
    );
    assert!(!second.consume_attempted);
    assert_eq!(fixture.server.redeems().len(), 1);
}

#[tokio::test]
async fn no_available_grant_of_the_kind_is_nothing_to_reset_without_a_post() {
    let fixture = Fixture::new(two_session_grants()).await;
    let result = fixture.spend("phone-request-0001", "model_weekly").await;
    assert_eq!(
        result.result.map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::NothingToReset)
    );
    assert!(!result.consume_attempted);
    assert!(fixture.server.redeems().is_empty());
    assert!(
        !fixture.journal.exists()
            || !std::fs::read_to_string(&fixture.journal)
                .unwrap()
                .contains("phone-request-0001")
    );
    let unknown = fixture.spend("phone-request-0002", "everything").await;
    assert!(matches!(
        unknown.result,
        Err(SavedResetError::InvalidRequest(_))
    ));
}

#[tokio::test]
async fn a_401_reports_the_served_bearer_and_a_403_does_not() {
    let fixture = Fixture::new(two_session_grants()).await;
    fixture.server.set_reply(403, r#"{"error":"forbidden"}"#);
    let forbidden = fixture.spend("phone-request-0001", "session").await;
    assert!(matches!(
        forbidden.result,
        Err(SavedResetError::ProviderRefused(_))
    ));
    assert!(forbidden.consume_attempted);
    assert!(fixture.source.reports.lock().unwrap().is_empty());

    // The refused id is still pending, so retrying it is the same redemption
    // and is sent again rather than blocked by the spend bound.
    fixture.server.set_reply(401, r#"{"error":"expired"}"#);
    let rejected = fixture.spend("phone-request-0001", "session").await;
    assert!(matches!(
        rejected.result,
        Err(SavedResetError::ProviderRefused(_))
    ));
    assert_eq!(
        *fixture.source.reports.lock().unwrap(),
        vec![(401, mock::RECORD_VERSION)]
    );
    assert_eq!(fixture.server.redeems().len(), 2);
}

#[tokio::test]
async fn a_rate_limited_or_failing_redeem_is_retryable_with_the_same_grant() {
    let fixture = Fixture::new(two_session_grants()).await;
    fixture.server.set_reply(429, "{}");
    let limited = fixture.spend("phone-request-0001", "session").await;
    assert!(matches!(
        limited.result,
        Err(SavedResetError::UnavailableRefusal(_))
    ));
    // A poll between the attempts now offers a different grant first; the
    // retry of the same request id must still name the grant it sent.
    let mut block = two_session_grants();
    block["next_grant_id"] = json!("grant-later");
    fixture.server.set_usage(mock::usage_body(block));
    assert!(fixture.provider.fetch_handle(&handle()).await.usage.is_ok());
    fixture.server.set_reply(503, "{}");
    let failing = fixture.spend("phone-request-0001", "session").await;
    assert!(matches!(
        failing.result,
        Err(SavedResetError::ResetAnswerMissing(_))
    ));
    fixture.server.set_reply(200, r#"{"result":"reset"}"#);
    assert_eq!(
        fixture
            .spend("phone-request-0001", "session")
            .await
            .result
            .map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::Reset)
    );
    let redeems = fixture.server.redeems();
    assert_eq!(redeems.len(), 3);
    assert!(redeems
        .iter()
        .all(|request| request.contains("\"grant_id\":\"grant-sooner\"")));
}

/// A first send of `phone-request-0001` whose reply is lost, after which the
/// grant it named is gone from the next poll (the send landed after all), and
/// the module restarts. Returns the fixture and the restarted provider.
async fn restarted_after_a_lost_reply(
    remaining: Vec<serde_json::Value>,
) -> (Fixture, crate::anthropic::AnthropicProvider) {
    let fixture = Fixture::new(two_session_grants()).await;
    fixture.server.set_reply(503, "{}");
    let lost = fixture.spend("phone-request-0001", "session").await;
    assert!(lost.consume_attempted);
    assert!(matches!(
        lost.result,
        Err(SavedResetError::ResetAnswerMissing(_))
    ));
    let journal: Value = serde_json::from_slice(&std::fs::read(&fixture.journal).unwrap()).unwrap();
    assert_eq!(journal[0]["provider"], "claude");
    assert_eq!(journal[0]["claude_grant_id"], "grant-sooner");
    fixture
        .server
        .set_usage(mock::usage_body(mock::eligible(remaining, None)));
    fixture.server.set_reply(200, r#"{"result":"reset"}"#);
    let restarted = Fixture::provider(&fixture.server, &fixture.source, &fixture.journal).await;
    (fixture, restarted)
}

/// The grant each redemption request named, in the order they arrived.
fn redeemed_grants(server: &MockAnthropic) -> Vec<String> {
    server
        .redeems()
        .iter()
        .map(|request| {
            let body: serde_json::Value =
                serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            body["grant_id"].as_str().unwrap().to_string()
        })
        .collect()
}

/// A retried request id names the grant its first send named, even after a
/// restart.
#[tokio::test]
async fn external_audit_a_restarted_retry_names_the_grant_its_first_send_named() {
    let (fixture, restarted) = restarted_after_a_lost_reply(vec![
        mock::grant(
            "grant-later",
            "2099-02-01T00:00:00Z",
            json!({"type": "session"}),
        ),
        mock::grant(
            "grant-weekly",
            "2098-01-01T00:00:00Z",
            json!({"type": "weekly"}),
        ),
    ])
    .await;
    let retry = restarted
        .use_saved_reset(
            &handle(),
            ACCOUNT,
            None,
            "phone-request-0001",
            Some("session"),
        )
        .await;
    assert!(retry.consume_attempted);
    assert_eq!(
        redeemed_grants(&fixture.server),
        vec!["grant-sooner", "grant-sooner"],
        "the restarted retry of one request id named a different grant"
    );
}

/// A restarted retry with no grant of its kind left still resolves the
/// attempt its first send left pending.
#[tokio::test]
async fn external_audit_a_restarted_retry_without_inventory_resolves_its_pending_attempt() {
    let (fixture, restarted) = restarted_after_a_lost_reply(vec![mock::grant(
        "grant-weekly",
        "2098-01-01T00:00:00Z",
        json!({"type": "weekly"}),
    )])
    .await;
    let retry = restarted
        .use_saved_reset(
            &handle(),
            ACCOUNT,
            None,
            "phone-request-0001",
            Some("session"),
        )
        .await;
    let status = RedemptionJournal::new(fixture.journal.clone())
        .records()
        .unwrap()
        .into_iter()
        .find(|record| record.redeem_request_id == "phone-request-0001")
        .expect("the first send left a journal record")
        .status;
    assert!(retry.consume_attempted);
    assert_eq!(
        retry.result.map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::Reset)
    );
    assert_eq!(status, crate::codex_resets::JournalStatus::Resolved);
    assert_eq!(
        redeemed_grants(&fixture.server),
        vec!["grant-sooner", "grant-sooner"]
    );
}

#[tokio::test]
async fn a_legacy_pending_request_without_a_grant_expires_without_a_post() {
    let fixture = Fixture::new(two_session_grants()).await;
    let current = chrono::Utc::now();
    let old_id = "phone-legacy-request";
    let write_pending = |at: chrono::DateTime<chrono::Utc>| {
        let at = at.to_rfc3339();
        std::fs::write(
            &fixture.journal,
            json!([{
                "provider": "claude", "account_id": ACCOUNT, "redeem_request_id": old_id,
                "created_at": at, "last_attempt_at": at, "attempt_count": 1,
                "status": "pending", "outcome": null, "manual": true,
            }])
            .to_string(),
        )
        .unwrap();
    };
    write_pending(current);
    let early = fixture.spend("phone-new-request", "session").await;
    assert!(matches!(
        early.result,
        Err(SavedResetError::ProviderUnavailable(_))
    ));
    assert!(!early.consume_attempted);
    assert!(fixture.server.redeems().is_empty());

    write_pending(current - chrono::Duration::minutes(31));
    let fresh = fixture.spend("phone-new-request", "session").await;
    assert!(fresh.consume_attempted);
    assert_eq!(
        fresh.result.map(|(outcome, _)| outcome),
        Ok(ConsumeOutcome::Reset)
    );
    let records = RedemptionJournal::new(fixture.journal.clone())
        .records()
        .unwrap();
    assert_eq!(
        records[0].status,
        crate::codex_resets::JournalStatus::Abandoned
    );
    assert_eq!(records[0].outcome, None);
    let replay = fixture.spend(old_id, "session").await;
    assert!(matches!(
        replay.result,
        Err(SavedResetError::ProviderUnavailable(_))
    ));
    assert!(!replay.consume_attempted);
    let requests = fixture.server.redeems();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("\"request_id\":\"phone-new-request\""));
}

#[tokio::test]
async fn a_claude_refusal_does_not_publish_the_pending_grant() {
    let fixture = Fixture::new(two_session_grants()).await;
    fixture
        .server
        .set_reply(403, r#"{"error":"grant-sooner was rejected"}"#);
    let result = fixture.spend("phone-request-0001", "session").await;
    let Err(SavedResetError::ProviderRefused(excerpt)) = result.result else {
        panic!("expected a provider refusal");
    };
    assert!(excerpt.contains("was rejected"));
    assert!(!excerpt.contains("grant-sooner"));
}

#[test]
fn journal_records_are_scoped_by_provider_and_old_journals_still_read() {
    let temp = crate::tests::ResetTempDir::with_prefix("ck-claude-reset", "scope");
    let path = temp.path().join("redemptions.json");
    // A record written before providers were recorded is Codex's.
    std::fs::write(
        &path,
        r#"[{"account_id":"shared","redeem_request_id":"old-request-1","created_at":"2026-10-06T11:50:00+00:00","status":"resolved","outcome":"reset"}]"#,
    )
    .unwrap();
    let journal = RedemptionJournal::new(path.clone());
    let records = journal.records().unwrap();
    assert_eq!(records[0].provider, "codex");
    // The Codex record's bound does not block the same account id on Claude,
    // and Claude's record does not reach the automatic Codex policy.
    assert!(matches!(
        journal
            .reserve_manual_with_reset(
                "claude",
                "shared",
                "claude-request",
                now(),
                Some("synthetic-grant")
            )
            .unwrap(),
        crate::codex_resets::ManualReservation::Pending { .. }
    ));
    assert!(matches!(
        journal
            .reserve_manual("shared", "codex-request", now())
            .unwrap(),
        crate::codex_resets::ManualReservation::RecentlySpent(_)
    ));
    let coordinator = crate::codex_resets::ResetCoordinator::new(journal).unwrap();
    let bounds = coordinator
        .automatic_bounds("codex", ["other"].into_iter(), now())
        .unwrap();
    assert!(
        bounds.refusal("other", now()).is_none(),
        "the Claude request does not hold Codex back"
    );
    // A Codex record keeps its old bytes: no provider key is written for it.
    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written.matches("\"provider\"").count(), 1, "{written}");
}

/// Move the journal's only request past the 30-minute bound.
fn age_the_request(journal: &std::path::Path) {
    let mut records: Value = serde_json::from_slice(&std::fs::read(journal).unwrap()).unwrap();
    let past = json!((Utc::now() - chrono::Duration::minutes(31)).to_rfc3339());
    records[0]["created_at"] = past.clone();
    records[0]["last_attempt_at"] = past;
    std::fs::write(journal, records.to_string()).unwrap();
}

/// A first request answered with `status` and `reply`, then a press half an hour
/// later, when only `grant-later` is left. Returns the grants that were sent.
async fn grants_sent_around_an_answer(status: u16, reply: &str) -> (Fixture, Vec<String>) {
    let fixture = Fixture::new(two_session_grants()).await;
    fixture.server.set_reply(status, reply);
    assert!(fixture
        .spend("phone-request-0001", "session")
        .await
        .result
        .is_err());
    fixture.server.set_usage(mock::usage_body(mock::eligible(
        vec![mock::grant(
            "grant-later",
            "2099-02-01T00:00:00Z",
            json!({"type": "session"}),
        )],
        None,
    )));
    assert!(fixture.provider.fetch_handle(&handle()).await.usage.is_ok());

    // The bound holds whatever the first answer was.
    assert!(matches!(
        fixture.spend("phone-request-0002", "session").await.result,
        Err(SavedResetError::RecentlyReset(_))
    ));
    age_the_request(&fixture.journal);
    fixture.server.set_reply(200, r#"{"result":"reset"}"#);
    let later = fixture.spend("phone-request-0003", "session").await;
    assert_eq!(later.result.unwrap().0, ConsumeOutcome::Reset);
    let sent = redeemed_grants(&fixture.server);
    (fixture, sent)
}

#[tokio::test]
async fn a_declined_request_does_not_block_a_later_spend() {
    for reply in [
        r#"{"result":"unavailable","reason":"expired"}"#,
        r#"{"result":"ineligible","reason":"tier"}"#,
    ] {
        let (fixture, sent) = grants_sent_around_an_answer(200, reply).await;
        assert_eq!(sent, ["grant-sooner", "grant-later"], "{reply}");
        // Neither the abandoned nor the finished request keeps its grant id.
        let journal = std::fs::read_to_string(&fixture.journal).unwrap();
        assert!(!journal.contains("grant-"), "{journal}");
        // The declined press never turns into a spend or a success.
        assert!(fixture
            .spend("phone-request-0001", "session")
            .await
            .result
            .is_err());
        assert_eq!(redeemed_grants(&fixture.server).len(), 2);
    }
}

/// These answers don't say that nothing was spent, so the request is finished
/// under its own grant before anything else can be spent.
#[tokio::test]
async fn an_undecided_request_is_still_finished_first() {
    for (status, reply) in [
        (503, "{}"),
        (429, "{}"),
        (403, "{}"),
        (200, r#"{"result":"cooldown"}"#),
        (200, r#"{"result":"something_new"}"#),
    ] {
        let (_, sent) = grants_sent_around_an_answer(status, reply).await;
        assert_eq!(sent, ["grant-sooner", "grant-sooner"], "{status} {reply}");
    }
}

/// A retry after the refusal makes the outcome unknown again when its own reply
/// is lost.
#[tokio::test]
async fn a_lost_reply_after_a_refusal_is_undecided_again() {
    let fixture = Fixture::new(two_session_grants()).await;
    fixture.server.set_reply(200, r#"{"result":"unavailable"}"#);
    let declined = fixture.spend("phone-request-0001", "session").await;
    assert!(matches!(
        declined.result,
        Err(SavedResetError::ProviderDeclined { .. })
    ));
    fixture.server.set_reply(503, "{}");
    assert!(fixture
        .spend("phone-request-0001", "session")
        .await
        .result
        .is_err());
    age_the_request(&fixture.journal);
    fixture
        .server
        .set_usage(mock::usage_body(mock::eligible(vec![], None)));
    assert!(fixture.provider.fetch_handle(&handle()).await.usage.is_ok());
    fixture.server.set_reply(200, r#"{"result":"reset"}"#);
    assert!(fixture
        .spend("phone-request-0002", "session")
        .await
        .result
        .is_ok());
    assert_eq!(redeemed_grants(&fixture.server), ["grant-sooner"; 3]);
}
