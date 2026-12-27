//! One Codex row per person for ChatGPT workspace seats.
//!
//! Two people in one ChatGPT workspace each have their own allowance, but the
//! vault names both sign-ins by the workspace. Once the vault names every
//! sign-in's person, the workspace is published one row per person and its
//! saved-reset rules apply per person; until then it stays one merged row.

use super::*;
use crate::codex_resets::{seat_key, ManualReservation, Reservation, SavedResetError};
use crate::vault_handles::CodexWorkspacePeople;

const WORKSPACE: &str = "workspace-synthetic-shared";
const FIRST: &str = "person-synthetic-first";
const SECOND: &str = "person-synthetic-second";
const ORIGINAL: &str = "chatgpt:openai:first";
const OTHER_SEAT: &str = "chatgpt:openai:second";
const COPY: &str = "chatgpt:openai:first-copy";
const UNSETTLED: &str = "chatgpt:openai:unsettled";

/// A ChatGPT row of the shared workspace as the vault lists it.
fn seat_row(credential_id: &str, person: Option<&str>, state: &str) -> ScopedRowState {
    ScopedRowState {
        same_key: None,
        incarnation: None,
        credential_id: credential_id.to_string(),
        credential_type: "oauth".to_string(),
        record_version: 1,
        state: state.to_string(),
        account_id: Some(WORKSPACE.to_string()),
        person_id: person.map(str::to_string),
    }
}

fn listed(rows: Vec<ScopedRowState>) -> Arc<VaultHandleLoader> {
    let loader = Arc::new(VaultHandleLoader::default());
    loader.install_snapshot(ScopedSnapshot { grants: 1, rows }, Instant::now());
    loader
}

/// A Codex stand-in that reads its sign-ins from the vault listing and reports
/// every one as the shared workspace. `failing` sign-ins answer like a
/// signed-out login; `local_lane` adds the `~/.codex` lane for the workspace.
struct SeatProvider {
    loader: Arc<VaultHandleLoader>,
    failing: HashSet<&'static str>,
    local_lane: bool,
    used_percent: Arc<Mutex<f64>>,
}

impl SeatProvider {
    fn new(loader: Arc<VaultHandleLoader>) -> Self {
        Self {
            loader,
            failing: HashSet::new(),
            local_lane: false,
            used_percent: Arc::new(Mutex::new(50.0)),
        }
    }
}

#[async_trait]
impl UsageProvider for SeatProvider {
    fn name(&self) -> &str {
        crate::codex::PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        let mut handles = self.loader.codex_handles()?;
        if self.local_lane {
            handles.push(CredentialHandle::implicit());
        }
        Ok(handles)
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let id = handle.vault_credential_id().unwrap_or("local");
        if self.failing.contains(id) {
            return FetchAttempt::failure(
                observed(Some(WORKSPACE)),
                None,
                FetchError::NoSession("signed out".into()),
            );
        }
        let used_percent = *self.used_percent.lock().unwrap();
        let observation = AccountObservation {
            person_id: self.loader.codex_seat_person(id, WORKSPACE),
            ..AccountObservation::new(Some(WORKSPACE.to_string()), None)
        };
        let mut attempt = FetchAttempt::success(
            Some(observation),
            if handle.is_vault() { "vault" } else { "oauth" },
            Usage {
                primary: Some(RateWindow {
                    window_kind: None,
                    used_percent,
                    raw_used_percent: None,
                    resets_at: Some("2026-07-14T17:00:00Z".to_string()),
                    window_minutes: Some(300),
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: None,
                }),
                ..Usage::default()
            },
        );
        attempt.account_info = Some(AccountInfo {
            email: Some(format!("{}@example.com", id.replace(':', "-"))),
            ..AccountInfo::default()
        });
        // Every sign-in read in one turn describes the same moment, so two
        // sign-ins of one seat tie and the row's winner is the stable one.
        let minutes_after = if used_percent < 50.0 { 1 } else { 0 };
        attempt.value_observed_at = Some(reset_now() + chrono::Duration::minutes(minutes_after));
        attempt
    }
}

fn seat_registry(provider: SeatProvider) -> Registry {
    let loader = Arc::clone(&provider.loader);
    let mut registry = Registry::new(vec![Box::new(provider)]);
    registry.attach_vault_handle_loader(loader);
    registry
}

/// The published Codex rows as (account, personId, email), and whether Codex
/// claims a complete account set.
async fn published(registry: &Registry) -> (Vec<(String, Option<String>, String)>, bool) {
    tick(registry).await;
    let snapshot = registry.usage_snapshot(Some("codex")).await;
    let mut rows: Vec<_> = snapshot
        .entries
        .iter()
        .map(|entry| {
            (
                entry.account.clone().unwrap_or_default(),
                entry.person_id.clone(),
                entry
                    .account_info
                    .as_ref()
                    .and_then(|info| info.email.clone())
                    .unwrap_or_default(),
            )
        })
        .collect();
    rows.sort();
    let complete = snapshot
        .complete_providers
        .iter()
        .any(|name| name == "codex");
    (rows, complete)
}

fn persons(rows: &[(String, Option<String>, String)]) -> Vec<Option<&str>> {
    rows.iter().map(|row| row.1.as_deref()).collect()
}

#[tokio::test]
async fn a_usage_reply_keeps_one_vault_view_and_does_not_certify_an_unreconciled_list() {
    let loader = listed(vec![seat_row(ORIGINAL, Some(FIRST), "active")]);
    let registry = seat_registry(SeatProvider::new(loader.clone()));
    tick(&registry).await;

    let changed = loader.clone();
    crate::BEFORE_FETCHED_AT_FORMAT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            changed.install_snapshot(
                scoped_snapshot(
                    1,
                    vec![
                        seat_row(ORIGINAL, Some(FIRST), "active"),
                        seat_row(OTHER_SEAT, None, "active"),
                    ],
                ),
                scheduler_now(),
            );
        }));
    });
    let merged_during_reply = registry.usage_snapshot(Some("codex")).await;
    crate::BEFORE_FETCHED_AT_FORMAT.with(|hook| *hook.borrow_mut() = None);
    assert_eq!(merged_during_reply.entries.len(), 1);
    assert_eq!(
        merged_during_reply.entries[0].person_id.as_deref(),
        Some(FIRST)
    );
    assert_eq!(merged_during_reply.complete_providers, ["codex"]);

    loader.install_snapshot(
        scoped_snapshot(
            1,
            vec![
                seat_row(ORIGINAL, Some(FIRST), "active"),
                seat_row(OTHER_SEAT, Some(SECOND), "active"),
            ],
        ),
        scheduler_now(),
    );
    let unreconciled = registry.usage_snapshot(Some("codex")).await;
    assert_eq!(unreconciled.entries.len(), 1);
    assert!(unreconciled.complete_providers.is_empty());
    let (rows, complete) = published(&registry).await;
    assert_eq!(persons(&rows), [Some(FIRST), Some(SECOND)]);
    assert!(complete);
}

#[tokio::test(start_paused = true)]
async fn a_workspace_name_does_not_identify_a_replaced_codex_seat() {
    let loader = listed(vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(OTHER_SEAT, Some(SECOND), "active"),
    ]);
    let registry = seat_registry(SeatProvider::new(loader.clone()));
    tick(&registry).await;

    let mut replacement = seat_row(ORIGINAL, Some("person-synthetic-third"), "active");
    replacement.record_version = 2;
    loader.install_snapshot(
        scoped_snapshot(
            1,
            vec![replacement, seat_row(OTHER_SEAT, Some(SECOND), "active")],
        ),
        scheduler_now(),
    );
    for _ in 0..2 {
        registry
            .store
            .lock()
            .unwrap()
            .mark_account_due("codex", WORKSPACE, scheduler_now());
        tick(&registry).await;
    }
    let snapshot = registry.usage_snapshot(Some("codex")).await;
    let current = snapshot
        .entries
        .iter()
        .find(|row| row.person_id.as_deref() == Some("person-synthetic-third"))
        .unwrap();
    assert_eq!(
        current
            .usage
            .as_ref()
            .unwrap()
            .primary
            .as_ref()
            .unwrap()
            .used_percent,
        50.0
    );

    let reply = serde_json::json!({
        "provider": "codex", "credentialId": ORIGINAL, "account": WORKSPACE,
        "observedAtMs": Utc::now().timestamp_millis(),
        "headers": {"x-codex-primary-used-percent": "80", "x-codex-primary-window-minutes": "300"},
    });
    let result = registry.observe_calls(
        crate::call_observations::ObservationWriter::Broca,
        vec![reply],
    );
    assert_eq!(result.ignored[0].reason, "account_mismatch");
}

#[tokio::test]
async fn two_seats_named_by_their_people_publish_one_row_each() {
    let loader = listed(vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(OTHER_SEAT, Some(SECOND), "active"),
    ]);
    let registry = seat_registry(SeatProvider::new(loader));
    let (rows, complete) = published(&registry).await;
    assert_eq!(persons(&rows), [Some(FIRST), Some(SECOND)], "{rows:?}");
    assert!(rows.iter().all(|row| row.0 == WORKSPACE));
    // Each seat's label comes from its own sign-in.
    assert_eq!(rows[0].2, "chatgpt-openai-first@example.com");
    assert_eq!(rows[1].2, "chatgpt-openai-second@example.com");
    assert!(complete, "a split workspace is still a known account set");
}

#[tokio::test]
async fn one_seat_without_a_person_keeps_the_workspace_on_one_merged_row() {
    let loader = listed(vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(OTHER_SEAT, None, "active"),
    ]);
    let registry = seat_registry(SeatProvider::new(loader));
    let (rows, complete) = published(&registry).await;
    assert_eq!(persons(&rows), [None], "{rows:?}");
    assert_eq!(rows[0].0, WORKSPACE);
    assert!(complete);
}

#[tokio::test]
async fn a_shared_copy_folds_into_the_seat_of_its_original() {
    let loader = listed(vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(COPY, Some(FIRST), "active"),
    ]);
    let registry = seat_registry(SeatProvider::new(loader));
    let (rows, complete) = published(&registry).await;
    assert_eq!(persons(&rows), [Some(FIRST)], "{rows:?}");
    assert!(complete);
}

#[tokio::test]
async fn a_needs_reauth_seat_without_a_person_keeps_the_workspace_merged() {
    let loader = listed(vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(OTHER_SEAT, Some(SECOND), "active"),
        seat_row(UNSETTLED, None, "needs_reauth"),
    ]);
    let mut provider = SeatProvider::new(loader);
    provider.failing.insert(UNSETTLED);
    let registry = seat_registry(provider);
    let (rows, _) = published(&registry).await;
    assert_eq!(persons(&rows), [None], "{rows:?}");
}

/// The listing says whose sign-in has ended, so the entry does, too.
#[tokio::test]
async fn an_ended_sign_in_keeps_its_account_and_person() {
    let loader = listed(vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(OTHER_SEAT, Some(SECOND), "needs_reauth"),
    ]);
    let registry = seat_registry(SeatProvider::new(loader));
    let (rows, complete) = published(&registry).await;
    assert_eq!(persons(&rows), [Some(FIRST), Some(SECOND)], "{rows:?}");
    assert!(rows.iter().all(|row| row.0 == WORKSPACE));
    assert!(complete);
    let entries = registry.usage_snapshot(Some("codex")).await.entries;
    let ended = entries
        .iter()
        .find(|entry| entry.person_id.as_deref() == Some(SECOND))
        .unwrap();
    assert_eq!(ended.error_class.as_deref(), Some("credential_unusable"));
    assert_eq!(ended.credential_ref.as_deref(), Some(OTHER_SEAT));
}

/// Both seats were read before their sign-ins ended. Each keeps its own row, now
/// with the verdict.
#[tokio::test]
async fn seats_that_end_after_a_reading_keep_their_people() {
    let seats = |state| {
        vec![
            seat_row(ORIGINAL, Some(FIRST), state),
            seat_row(OTHER_SEAT, Some(SECOND), state),
        ]
    };
    let loader = listed(seats("active"));
    let registry = seat_registry(SeatProvider::new(Arc::clone(&loader)));
    let (rows, complete) = published(&registry).await;
    assert_eq!(persons(&rows), [Some(FIRST), Some(SECOND)], "{rows:?}");
    assert!(complete);

    loader.install_snapshot(
        ScopedSnapshot {
            grants: 1,
            rows: seats("needs_reauth"),
        },
        Instant::now(),
    );
    for turn in 1..=2 {
        let (rows, complete) = published(&registry).await;
        assert_eq!(
            persons(&rows),
            [Some(FIRST), Some(SECOND)],
            "turn {turn}: {rows:?}"
        );
        assert!(rows.iter().all(|row| row.0 == WORKSPACE));
        assert!(complete, "turn {turn}");
        let entries = registry.usage_snapshot(Some("codex")).await.entries;
        for entry in entries {
            assert_eq!(entry.error_class.as_deref(), Some("credential_unusable"));
            assert!(entry.usage.is_none());
            assert!(
                entry.fetched_at.is_some(),
                "the listing names the same seat"
            );
        }
    }
}

#[tokio::test]
async fn a_retired_row_without_a_person_does_not_block_the_split() {
    let loader = listed(vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(OTHER_SEAT, Some(SECOND), "active"),
        seat_row(UNSETTLED, None, "retired"),
    ]);
    let registry = seat_registry(SeatProvider::new(loader));
    let (rows, complete) = published(&registry).await;
    assert_eq!(persons(&rows), [Some(FIRST), Some(SECOND)], "{rows:?}");
    assert!(complete);
}

#[tokio::test]
async fn one_known_person_publishes_one_row_with_that_person() {
    let loader = listed(vec![seat_row(ORIGINAL, Some(FIRST), "active")]);
    let registry = seat_registry(SeatProvider::new(loader));
    let (rows, complete) = published(&registry).await;
    assert_eq!(persons(&rows), [Some(FIRST)], "{rows:?}");
    assert!(complete);
}

/// The local `~/.codex` login carries no person, so beside the seats of a
/// split workspace it would publish a third, personless reading of an
/// allowance a seat already shows.
#[tokio::test]
async fn the_local_lane_never_speaks_for_a_split_workspace() {
    let loader = listed(vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(OTHER_SEAT, Some(SECOND), "active"),
    ]);
    let mut provider = SeatProvider::new(loader);
    provider.local_lane = true;
    let registry = seat_registry(provider);
    let (rows, complete) = published(&registry).await;
    assert_eq!(persons(&rows), [Some(FIRST), Some(SECOND)], "{rows:?}");
    assert!(
        complete,
        "the seats publish the account the local lane names"
    );
}

#[test]
fn the_split_decision_reads_every_codex_row_of_the_workspace() {
    let loader = listed(vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(OTHER_SEAT, Some(SECOND), "needs_reauth"),
        ScopedRowState {
            account_id: Some("workspace-synthetic-other".to_string()),
            ..seat_row(UNSETTLED, None, "active")
        },
    ]);
    // A personless row of ANOTHER workspace does not hold this one back.
    assert_eq!(
        loader.codex_workspace_people(&format!(" {WORKSPACE} ")),
        CodexWorkspacePeople::Known([FIRST, SECOND].map(str::to_string).into())
    );
    assert_eq!(
        loader.codex_seat_person(OTHER_SEAT, WORKSPACE).as_deref(),
        Some(SECOND)
    );
    assert_eq!(
        loader.codex_workspace_people("workspace-synthetic-other"),
        CodexWorkspacePeople::NotKnown
    );
    assert_eq!(loader.codex_seat_person(UNSETTLED, WORKSPACE), None);
}

/// The Codex provider keys its reset rules on the seat for a vault sign-in of
/// a known workspace, and on the account alone for the local lane.
#[test]
fn the_codex_provider_keys_resets_on_the_seat() {
    let loader = listed(vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(OTHER_SEAT, Some(SECOND), "active"),
    ]);
    let provider = crate::codex::CodexProvider::new_with_handle_loader(
        crate::config::CodexConfig::default(),
        None,
        loader,
    );
    let seat = CredentialHandle::scoped(ORIGINAL, "oauth");
    assert_eq!(
        provider.seat_for(Some(&seat), WORKSPACE),
        seat_key(WORKSPACE, Some(FIRST))
    );
    assert_eq!(
        provider.seat_for(Some(&CredentialHandle::implicit()), WORKSPACE),
        WORKSPACE
    );
    assert_eq!(provider.seat_for(None, WORKSPACE), WORKSPACE);
}

#[test]
fn malformed_person_ids_in_a_direct_listing_keep_the_workspace_merged() {
    for malformed in ["person with spaces", "person=x"] {
        let loader = listed(vec![seat_row(ORIGINAL, Some(malformed), "active")]);
        assert_eq!(loader.codex_seat_person(ORIGINAL, WORKSPACE), None);
    }
}

// ---- Saved-reset rules per seat ----

fn first_seat() -> String {
    seat_key(WORKSPACE, Some(FIRST))
}

fn second_seat() -> String {
    seat_key(WORKSPACE, Some(SECOND))
}

/// Seat one is at its limit while seat two of the same workspace has room:
/// seat one keeps its banked reset, exactly as two separate accounts would.
#[tokio::test]
async fn a_walled_seat_keeps_its_reset_while_another_seat_has_room() {
    let temp = ResetTempDir::new("seat-sibling-room");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    coordinator.observe_headroom(
        &second_seat(),
        &reset_facts(44.0, false),
        false,
        None,
        Instant::now(),
    );
    let result = coordinator
        .process_tick(
            &first_seat(),
            walled_tick_far_from_expiry(reset_now()),
            &transport,
            &request_for(WORKSPACE),
        )
        .await;
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "a seat's banked reset was spent while another seat had room"
    );
    assert!(!result.trigger.exhaustion_trigger);
}

#[test]
fn the_spend_bound_on_one_seat_does_not_hold_another_seat() {
    let temp = ResetTempDir::new("seat-spend-bound");
    let journal = temp.journal();
    let now = reset_now();
    spend(&journal, &first_seat(), "seat-one-0001", now);
    assert!(
        matches!(
            journal
                .reserve_manual(
                    &second_seat(),
                    "seat-two-0001",
                    now + chrono::Duration::minutes(1)
                )
                .unwrap(),
            ManualReservation::Pending { .. }
        ),
        "the other seat has its own 30-minute bound"
    );
    assert!(matches!(
        journal
            .reserve_manual(
                &first_seat(),
                "seat-one-0002",
                now + chrono::Duration::minutes(1)
            )
            .unwrap(),
        ManualReservation::RecentlySpent(_)
    ));
}

/// Reserve, attempt and resolve one manual spend for `key` at `at`.
fn spend(journal: &RedemptionJournal, key: &str, request_id: &str, at: chrono::DateTime<Utc>) {
    let ManualReservation::Pending { request_id: id, .. } =
        journal.reserve_manual(key, request_id, at).unwrap()
    else {
        panic!("expected a new reservation for {key}");
    };
    journal.record_attempt(key, &id, at).unwrap();
    journal.resolve(key, &id, ConsumeOutcome::Reset).unwrap();
}

/// A merged-row spend went out with whichever seat's sign-in served the row,
/// so after the workspace splits it holds every seat for the bound.
#[test]
fn a_merged_row_spend_holds_every_seat_after_the_split() {
    let temp = ResetTempDir::new("merged-then-split");
    let journal = temp.journal().with_resolution_time(reset_now());
    spend(&journal, WORKSPACE, "merged-0001", reset_now());
    for seat in [first_seat(), second_seat()] {
        assert!(
            matches!(
                journal
                    .reserve_manual(
                        &seat,
                        "seat-0001",
                        reset_now() + chrono::Duration::minutes(5)
                    )
                    .unwrap(),
                ManualReservation::RecentlySpent(_)
            ),
            "{seat} must be held by the merged-row spend"
        );
    }
    assert!(matches!(
        journal
            .reserve_manual(
                &first_seat(),
                "seat-0002",
                reset_now() + chrono::Duration::minutes(31)
            )
            .unwrap(),
        ManualReservation::Pending { .. }
    ));
}

/// And back: a seat's spend holds the merged row when the workspace merges
/// again, because the merged row may be served by that seat's sign-in.
#[test]
fn a_seat_spend_holds_the_merged_row_after_a_merge() {
    let temp = ResetTempDir::new("split-then-merged");
    let journal = temp.journal().with_resolution_time(reset_now());
    spend(&journal, &first_seat(), "seat-0001", reset_now());
    assert!(matches!(
        journal
            .reserve_manual(
                WORKSPACE,
                "merged-0001",
                reset_now() + chrono::Duration::minutes(5)
            )
            .unwrap(),
        ManualReservation::RecentlySpent(_)
    ));
}

async fn leave_a_pending_attempt_and_check_the_automatic_bound(
    journal: &RedemptionJournal,
    pending_key: &str,
    next_key: &str,
) {
    let now = Utc::now();
    // Outside the ten-minute provider-wide floor but inside the seat's bound.
    let attempted_at = now - chrono::Duration::minutes(20);
    let Reservation::New(id) = journal.reserve(pending_key, attempted_at).unwrap() else {
        panic!("expected a new reservation for {pending_key}");
    };
    journal
        .record_attempt(pending_key, &id, attempted_at)
        .unwrap();
    let before = journal.records().unwrap();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let result = coordinator
        .process_tick(
            next_key,
            reset_tick_input(now, reset_facts(50.0, false)),
            &transport,
            &request_for(WORKSPACE),
        )
        .await;
    assert!(result.journal_ok && result.trigger.expiry_trigger);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    assert_eq!(journal.records().unwrap(), before);
    assert_eq!(
        journal.reserve(next_key, now).unwrap(),
        Reservation::SpendBound
    );
    assert_eq!(
        journal.reserve(pending_key, now).unwrap(),
        Reservation::ExistingPending(id)
    );
}

#[tokio::test]
async fn a_pending_merged_spend_blocks_automatic_spend_on_a_seat() {
    let temp = ResetTempDir::new("pending-merged-then-split");
    let journal = temp.journal();
    leave_a_pending_attempt_and_check_the_automatic_bound(&journal, WORKSPACE, &first_seat()).await;

    // The pending request must not stop an unrelated workspace from spending.
    let other = "workspace-synthetic-other";
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let result = coordinator
        .process_tick(
            other,
            reset_tick_input(Utc::now(), reset_facts(50.0, false)),
            &transport,
            &request_for(other),
        )
        .await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
    assert_eq!(result.outcome, Some(ConsumeOutcome::Reset));
    assert_eq!(journal.records().unwrap().len(), 2);
}

#[tokio::test]
async fn a_pending_seat_spend_blocks_automatic_spend_on_the_merged_row() {
    let temp = ResetTempDir::new("pending-split-then-merged");
    leave_a_pending_attempt_and_check_the_automatic_bound(
        &temp.journal(),
        &first_seat(),
        WORKSPACE,
    )
    .await;
}

/// A journal written before seats existed: its records carry no person and
/// are the merged form of their account.
#[test]
fn an_old_journal_record_without_a_person_loads_as_the_merged_form() {
    let temp = ResetTempDir::new("old-journal-record");
    let journal = temp.journal();
    let resolved = reset_now() - chrono::Duration::minutes(5);
    std::fs::write(
        journal.path(),
        serde_json::to_vec(&serde_json::json!([{
            "account_id": WORKSPACE,
            "redeem_request_id": "phone-request-0001",
            "created_at": resolved.to_rfc3339(),
            "last_attempt_at": resolved.to_rfc3339(),
            "attempt_count": 1,
            "status": "resolved",
            "outcome": "reset",
            "resolved_at": resolved.to_rfc3339(),
            "manual": true
        }]))
        .unwrap(),
    )
    .unwrap();
    let records = journal.records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].person_id, None);
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    assert_eq!(
        coordinator
            .saved_reset_outcome(WORKSPACE, "phone-request-0001")
            .unwrap()
            .map(|(outcome, _)| outcome),
        Some(ConsumeOutcome::Reset),
        "the merged row replays its own request id"
    );
    assert_eq!(
        coordinator
            .saved_reset_outcome(&first_seat(), "phone-request-0001")
            .unwrap(),
        None,
        "request-id replay is per seat"
    );
    assert!(matches!(
        journal
            .reserve_manual(&first_seat(), "seat-0001", reset_now())
            .unwrap(),
        ManualReservation::RecentlySpent(_)
    ));
}

#[test]
fn a_legacy_account_with_a_seat_suffix_counts_for_bounds_but_never_replays() {
    let temp = ResetTempDir::new("ambiguous-legacy-journal-record");
    let journal = temp.journal();
    let now = reset_now();
    let colliding_key = first_seat();
    let pending = |account: &str, id: &str| {
        serde_json::json!({
            "account_id": account,
            "redeem_request_id": id,
            "created_at": now.to_rfc3339(),
            "last_attempt_at": now.to_rfc3339(),
            "attempt_count": 1,
            "status": "pending"
        })
    };
    let write = |account: &str, id: &str| {
        std::fs::write(
            journal.path(),
            serde_json::to_vec(&[pending(account, id)]).unwrap(),
        )
        .unwrap();
    };
    write(&colliding_key, "old-request-0001");
    assert_eq!(
        journal
            .inspect_account(&colliding_key, now)
            .unwrap()
            .pending_id,
        None,
        "a legacy account spelling must not replay as a different account's seat"
    );
    assert!(matches!(
        journal.reserve(&colliding_key, now).unwrap(),
        Reservation::ProviderFloor(_)
    ));
    assert!(matches!(
        journal
            .reserve(
                &seat_key(&colliding_key, Some(SECOND)),
                now + chrono::Duration::minutes(11)
            )
            .unwrap(),
        Reservation::SpendBound
    ));

    let malformed = "legacy\tworkspace";
    write(malformed, "old-request-0001");
    assert!(matches!(
        journal.reserve(malformed, now).unwrap(),
        Reservation::SpendBound
    ));

    write(WORKSPACE, "old-request-0001");
    assert!(matches!(
        journal.reserve(&seat_key(WORKSPACE, None), now).unwrap(),
        Reservation::ExistingPending(id) if id == "old-request-0001"
    ));
}

/// A legacy account can be spelled like a real seat of another workspace. Its
/// redemption is still another account's, and that seat's own reading says
/// nothing about it, so it fences the seat for the whole cross-account bound.
#[tokio::test]
async fn a_legacy_account_spelled_like_a_seat_still_fences_that_seat() {
    let seat = first_seat();
    for (account, expected_posts) in [
        (seat.as_str(), 0),
        // Control: a real account read after its reset releases the fence.
        ("other-workspace", 1),
    ] {
        let temp = ResetTempDir::new("legacy-account-cross-account-fence");
        let journal = temp.journal();
        // Past the provider-wide floor, inside the cross-account bound.
        let at = (Utc::now() - chrono::Duration::minutes(15)).to_rfc3339();
        std::fs::write(
            journal.path(),
            serde_json::to_vec(&serde_json::json!([{
                "account_id": account,
                "redeem_request_id": "old-request-0001",
                "created_at": at,
                "last_attempt_at": at,
                "attempt_count": 1,
                "status": "resolved",
                "outcome": "reset",
                "resolved_at": at
            }]))
            .unwrap(),
        )
        .unwrap();
        let coordinator = ResetCoordinator::new(journal).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        if account != seat {
            observe_walled(&coordinator, account, lifts_in_days(2));
        }
        observe_walled(&coordinator, &seat, lifts_in_days(5));
        tick_account(
            &coordinator,
            &transport,
            &seat,
            exhaustion_tick(lifts_in_days(5)),
        )
        .await;
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            expected_posts,
            "earlier reset recorded for {account:?}"
        );
    }
}

// ---- usage.use_saved_reset through the real Codex provider ----

struct SeatVaultSource {
    sign_ins: Mutex<HashMap<&'static str, (u64, Option<&'static str>)>>,
}

impl SeatVaultSource {
    fn new(seats: &[(&'static str, Option<&'static str>)]) -> Self {
        Self {
            sign_ins: Mutex::new(
                seats
                    .iter()
                    .map(|(id, person)| (*id, (1, *person)))
                    .collect(),
            ),
        }
    }
}

#[async_trait]
impl CredentialSource for SeatVaultSource {
    async fn get_scoped(
        &self,
        credential_id: &str,
        _min_ttl_ms: u64,
    ) -> Result<VaultCredential, VaultGetError> {
        let (version, person) = self
            .sign_ins
            .lock()
            .unwrap()
            .get(credential_id)
            .copied()
            .ok_or(VaultGetError::NotFound)?;
        Ok(VaultCredential {
            payload: format!("token-{credential_id}").into_bytes(),
            expires_at_ms: None,
            record_version: version,
            account_id: Some(WORKSPACE.to_string()),
            person_id: person.map(str::to_string),
            project_id: None,
            email: None,
            org_name: None,
        })
    }
}

struct RealSeats {
    registry: Registry,
    transport: Arc<MockResetTransport>,
    journal: RedemptionJournal,
    _temp: ResetTempDir,
}

/// A registry over the real Codex provider whose vault holds one sign-in per
/// `(credential id, person)`, read once with resets disarmed.
async fn real_seats(seats: &[(&'static str, Option<&'static str>)]) -> RealSeats {
    let temp = ResetTempDir::new("seat-manual-reset");
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = spawn_walled_usage_server(listener, seats.len());
    // No local login: the vault seats are the only lanes.
    let home = temp.dir.join("codex-home");
    std::fs::create_dir_all(&home).unwrap();
    let loader = listed(
        seats
            .iter()
            .map(|(id, person)| seat_row(id, *person, "active"))
            .collect(),
    );
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Outcome(
        ConsumeOutcome::Reset,
    )));
    let journal = temp.journal().with_resolution_time(reset_now());
    let provider = crate::codex::CodexProvider::new_for_test(
        crate::config::CodexConfig {
            auto_use_resets: 0,
            ..crate::config::CodexConfig::default()
        },
        Some(Arc::new(SeatVaultSource::new(seats))),
        transport.clone(),
        Arc::new(ResetCoordinator::new(journal.clone()).unwrap()),
        Arc::clone(&loader),
        home,
    )
    .with_vault_base_for_test(format!("http://{address}/backend-api"));
    let mut registry = Registry::new(vec![Box::new(provider)]);
    registry.attach_vault_handle_loader(loader);
    tick(&registry).await;
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("every seat must be read")
        .unwrap();
    RealSeats {
        registry,
        transport,
        journal,
        _temp: temp,
    }
}

const SPLIT: &[(&str, Option<&str>)] = &[(ORIGINAL, Some(FIRST)), (OTHER_SEAT, Some(SECOND))];

#[tokio::test]
async fn a_split_workspace_refuses_a_spend_that_names_no_person() {
    let seats = real_seats(SPLIT).await;
    assert_eq!(
        seats
            .registry
            .use_saved_reset("codex", WORKSPACE, None, "phone-request-0001", None)
            .await,
        Err(SavedResetError::PersonRequired)
    );
    assert_eq!(seats.transport.posts.load(Ordering::SeqCst), 0);
    assert!(seats.journal.records().unwrap().is_empty());
}

#[tokio::test]
async fn a_person_named_for_a_merged_row_is_an_unknown_account() {
    let seats = real_seats(&[(ORIGINAL, Some(FIRST)), (OTHER_SEAT, None)]).await;
    assert_eq!(
        seats
            .registry
            .use_saved_reset("codex", WORKSPACE, Some(FIRST), "phone-request-0001", None)
            .await,
        Err(SavedResetError::UnknownAccount),
        "a named person is never widened to the workspace"
    );
    assert_eq!(seats.transport.posts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_person_the_workspace_does_not_have_is_an_unknown_account() {
    let seats = real_seats(SPLIT).await;
    assert_eq!(
        seats
            .registry
            .use_saved_reset(
                "codex",
                WORKSPACE,
                Some("person-synthetic-stranger"),
                "phone-request-0001",
                None
            )
            .await,
        Err(SavedResetError::UnknownAccount)
    );
    assert_eq!(seats.transport.posts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_seat_spend_is_journaled_per_person_and_replays_per_seat() {
    let seats = real_seats(SPLIT).await;
    let first = seats
        .registry
        .use_saved_reset("codex", WORKSPACE, Some(FIRST), "phone-request-0001", None)
        .await
        .unwrap();
    assert_eq!(first.0, ConsumeOutcome::Reset);
    assert_eq!(seats.transport.posts.load(Ordering::SeqCst), 1);
    let records = seats.journal.records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].account_id, WORKSPACE);
    assert_eq!(records[0].person_id.as_deref(), Some(FIRST));

    // The same request id and person replays without a second POST.
    assert_eq!(
        seats
            .registry
            .use_saved_reset("codex", WORKSPACE, Some(FIRST), "phone-request-0001", None)
            .await,
        Ok(first)
    );
    assert_eq!(seats.transport.posts.load(Ordering::SeqCst), 1);

    // The other seat has its own request ids and its own spend bound.
    seats
        .registry
        .use_saved_reset("codex", WORKSPACE, Some(SECOND), "phone-request-0001", None)
        .await
        .unwrap();
    assert_eq!(seats.transport.posts.load(Ordering::SeqCst), 2);
}

/// The registry of a module that has just started, over the journal of `seats`:
/// nothing has been read and the vault hasn't answered.
fn just_started(seats: &RealSeats) -> Registry {
    let loader = Arc::new(VaultHandleLoader::default());
    loader.await_first_answer();
    let provider = crate::codex::CodexProvider::new_for_test(
        crate::config::CodexConfig::default(),
        Some(Arc::new(SeatVaultSource::new(SPLIT))),
        seats.transport.clone(),
        Arc::new(ResetCoordinator::new(seats.journal.clone()).unwrap()),
        Arc::clone(&loader),
        seats._temp.dir.join("codex-home"),
    );
    let mut registry = Registry::new(vec![Box::new(provider)]);
    registry.attach_vault_handle_loader(loader);
    registry
}

/// The apps drop a request whose account is unknown, and the next press is then
/// a new one.
#[tokio::test]
async fn a_repeat_right_after_a_start_gets_its_answer_or_is_kept() {
    let seats = real_seats(SPLIT).await;
    let ask = |registry: Registry, person: Option<&'static str>, id: &'static str| async move {
        registry
            .use_saved_reset("codex", WORKSPACE, person, id, None)
            .await
    };
    let first = seats
        .registry
        .use_saved_reset("codex", WORKSPACE, Some(FIRST), "phone-request-0001", None)
        .await
        .unwrap();
    // Sent for the second person, and the answer was lost.
    seats
        .journal
        .reserve_manual(
            &seat_key(WORKSPACE, Some(SECOND)),
            "phone-request-0002",
            reset_now(),
        )
        .unwrap();
    let before = seats.journal.records().unwrap();

    for person in [Some(FIRST), None] {
        let repeat = ask(just_started(&seats), person, "phone-request-0001").await;
        assert_eq!(repeat, Ok(first), "{person:?}");
    }
    for (person, id) in [
        (Some(SECOND), "phone-request-0002"),
        (None, "phone-request-0002"),
        (Some(FIRST), "phone-request-0003"),
        (None, "phone-request-0003"),
    ] {
        let kept = ask(just_started(&seats), person, id).await;
        assert!(
            matches!(kept, Err(SavedResetError::ProviderUnavailable(_))),
            "{person:?} {id}: {kept:?}"
        );
    }
    assert_eq!(seats.transport.posts.load(Ordering::SeqCst), 1);
    assert_eq!(seats.journal.records().unwrap(), before);
}

/// A newer record of a workspace can be a renewed token or another person's sign-in.
/// Only when the vault names the people can the two be told apart.
#[tokio::test]
async fn a_reading_outlives_a_newer_record_only_if_its_person_is_known() {
    for (person, same) in [(Some(FIRST), true), (None, false)] {
        let loader = listed(vec![seat_row(ORIGINAL, person, "active")]);
        let registry = seat_registry(SeatProvider::new(Arc::clone(&loader)));
        tick(&registry).await;
        let key = SlotKey::new("codex", CredentialHandle::scoped(ORIGINAL, "oauth"));
        let mut read = registry.store.lock().unwrap().get(&key).unwrap().clone();
        read.observation.as_mut().unwrap().record_version = Some(1);
        assert!(registry.listing_shows_the_same_sign_in(&key, &read));

        let mut renewed = seat_row(ORIGINAL, person, "active");
        renewed.record_version = 2;
        let rows = vec![renewed];
        loader.install_snapshot(ScopedSnapshot { grants: 1, rows }, Instant::now());
        let shown = registry.listing_shows_the_same_sign_in(&key, &read);
        assert_eq!(shown, same, "{person:?}");
    }
}

/// The workspace was split when the request was sent, and is one row now. Its
/// account is still here, so the answer must let the caller send the request again.
#[tokio::test]
async fn a_repeat_is_kept_when_its_workspace_is_one_row_again() {
    let seats = real_seats(&[(ORIGINAL, Some(FIRST)), (OTHER_SEAT, None)]).await;
    let first = seat_key(WORKSPACE, Some(FIRST));
    let id = "phone-request-0001";
    seats
        .journal
        .reserve_manual(&first, id, reset_now())
        .unwrap();
    let kept = seats
        .registry
        .use_saved_reset("codex", WORKSPACE, None, id, None)
        .await;
    assert!(
        matches!(kept, Err(SavedResetError::ProviderUnavailable(_))),
        "{kept:?}"
    );
    assert_eq!(seats.transport.posts.load(Ordering::SeqCst), 0);
}

/// A sign-in that fails still belongs to its account, and one that nobody could
/// read yet may belong to any.
#[tokio::test]
async fn an_account_is_unknown_only_when_every_sign_in_is_known() {
    let ask = |registry: Registry, account: &'static str| async move {
        registry
            .use_saved_reset("codex", account, None, "phone-request-0001", None)
            .await
    };
    let failing = |person: Option<&'static str>| {
        let mut provider = SeatProvider::new(listed(vec![seat_row(ORIGINAL, person, "active")]));
        provider.failing.insert(ORIGINAL);
        seat_registry(provider)
    };
    let registry = failing(Some(FIRST));
    tick(&registry).await;
    let known = ask(registry, WORKSPACE).await;
    assert!(
        matches!(known, Err(SavedResetError::ProviderUnavailable(_))),
        "{known:?}"
    );

    let registry = failing(Some(FIRST));
    tick(&registry).await;
    assert_eq!(
        ask(registry, "workspace-synthetic-other").await,
        Err(SavedResetError::UnknownAccount)
    );

    // Listed without an account, and never read.
    let mut unnamed = seat_row(ORIGINAL, None, "active");
    unnamed.account_id = None;
    let registry = seat_registry(SeatProvider::new(listed(vec![unnamed])));
    tick(&registry).await;
    let key = SlotKey::new("codex", CredentialHandle::scoped(ORIGINAL, "oauth"));
    {
        let mut store = registry.store.lock().unwrap();
        let held = store.get(&key).unwrap().clone();
        let mut unread = ProviderSlot::due_now(Instant::now(), held.incarnation);
        unread.attempt_sequence = held.attempt_sequence;
        assert!(store.publish_if_current(&key, held.incarnation, held.attempt_sequence, unread));
    }
    let unread = ask(registry, "workspace-synthetic-other").await;
    assert!(
        matches!(unread, Err(SavedResetError::ProviderUnavailable(_))),
        "{unread:?}"
    );
}

/// The served sign-in must still be the named person's: another person signing
/// in on the same vault record is never charged for the seat.
#[tokio::test]
async fn a_seat_spend_refuses_a_sign_in_that_changed_person() {
    let seats = real_seats(SPLIT).await;
    // The listing still says the first person, but the record now serves the second.
    let replaced = CredentialHandle::scoped(ORIGINAL, "oauth");
    let provider = crate::codex::CodexProvider::new_for_test(
        crate::config::CodexConfig::default(),
        Some(Arc::new(SeatVaultSource::new(&[(ORIGINAL, Some(SECOND))]))),
        seats.transport.clone(),
        Arc::new(ResetCoordinator::new(seats.journal.clone()).unwrap()),
        VaultHandleLoader::default(),
        seats._temp.dir.join("codex-home"),
    );
    let result = provider
        .use_saved_reset(
            &replaced,
            WORKSPACE,
            Some(FIRST),
            "phone-request-0001",
            None,
        )
        .await;
    assert_eq!(result.result, Err(SavedResetError::UnknownAccount));
    assert_eq!(seats.transport.posts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn automatic_spends_and_rows_wait_until_the_credential_confirms_the_listed_seat() {
    use crate::config::{CodexConfig, LiveQuotaConfig, QuotaConfig};

    let temp = ResetTempDir::new("seat-automatic-identity");
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = spawn_walled_usage_server(listener, 4);
    let loader = listed(vec![seat_row(ORIGINAL, Some(FIRST), "active")]);
    let source = Arc::new(SeatVaultSource::new(&[(ORIGINAL, Some(FIRST))]));
    let config = LiveQuotaConfig::daemon_managed();
    let journal = temp.journal();
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Outcome(
        ConsumeOutcome::Reset,
    )));
    let provider = crate::codex::CodexProvider::new_for_test(
        config.clone(),
        Some(source.clone()),
        transport.clone(),
        Arc::new(ResetCoordinator::new(journal.clone()).unwrap()),
        loader.clone(),
        temp.dir.join("absent-codex-home"),
    )
    .with_vault_base_for_test(format!("http://{address}/backend-api"));
    let mut registry = Registry::new(vec![Box::new(provider)]);
    registry.attach_vault_handle_loader(loader.clone());

    let (rows, _) = published(&registry).await;
    assert_eq!(persons(&rows), [Some(FIRST)]);
    config.apply_managed(Ok(QuotaConfig {
        codex: CodexConfig {
            auto_use_resets: 60,
            ..CodexConfig::default()
        },
        ..QuotaConfig::default()
    }));

    for (version, person) in [(2, Some(SECOND)), (3, None)] {
        source
            .sign_ins
            .lock()
            .unwrap()
            .insert(ORIGINAL, (version, person));
        force_due(&registry, "codex");
        tick(&registry).await;
        let snapshot = registry.usage_snapshot(Some("codex")).await;
        let usage_rows = snapshot
            .entries
            .iter()
            .filter(|row| row.usage.is_some())
            .count();
        assert_eq!(
            (transport.posts.load(Ordering::SeqCst), usage_rows),
            (0, 0),
            "a credential that does not confirm the listed person must not spend or serve usage",
        );
        assert!(!snapshot
            .complete_providers
            .iter()
            .any(|name| name == "codex"));
        assert!(journal.records().unwrap().is_empty());
    }

    source
        .sign_ins
        .lock()
        .unwrap()
        .insert(ORIGINAL, (4, Some(SECOND)));
    let mut updated = seat_row(ORIGINAL, Some(SECOND), "active");
    updated.record_version = 4;
    loader.install_snapshot(
        ScopedSnapshot {
            grants: 1,
            rows: vec![updated],
        },
        Instant::now(),
    );
    force_due(&registry, "codex");
    let (rows, complete) = published(&registry).await;
    assert!(complete);
    assert_eq!(persons(&rows), [Some(SECOND)]);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
    assert_eq!(
        journal.records().unwrap()[0].person_id.as_deref(),
        Some(SECOND)
    );
    server.abort();
}

#[tokio::test]
async fn a_cached_reading_waits_for_a_fetch_after_the_listing_changes_person() {
    let temp = ResetTempDir::new("seat-listing-changed-before-fetch");
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = spawn_walled_usage_server(listener, 1);
    let loader = listed(vec![seat_row(ORIGINAL, Some(FIRST), "active")]);
    let provider = crate::codex::CodexProvider::new_for_test(
        crate::config::CodexConfig::default(),
        Some(Arc::new(SeatVaultSource::new(&[(ORIGINAL, Some(FIRST))]))),
        Arc::new(MockResetTransport::new(MockConsumeBehavior::Outcome(
            ConsumeOutcome::Reset,
        ))),
        Arc::new(ResetCoordinator::new(temp.journal()).unwrap()),
        loader.clone(),
        temp.dir.join("absent-codex-home"),
    )
    .with_vault_base_for_test(format!("http://{address}/backend-api"));
    let mut registry = Registry::new(vec![Box::new(provider)]);
    registry.attach_vault_handle_loader(loader.clone());

    tick(&registry).await;
    server.await.unwrap();
    let unchanged = registry.usage_snapshot(Some("codex")).await;
    assert_eq!(unchanged.entries.len(), 1);
    assert_eq!(unchanged.entries[0].person_id.as_deref(), Some(FIRST));
    assert!(unchanged.entries[0].usage.is_some());
    assert_eq!(unchanged.complete_providers, ["codex"]);

    let mut updated = seat_row(ORIGINAL, Some(SECOND), "active");
    updated.record_version = 2;
    loader.install_snapshot(
        ScopedSnapshot {
            grants: 1,
            rows: vec![updated],
        },
        Instant::now(),
    );
    let changed = registry.usage_snapshot(Some("codex")).await;
    assert!(
        changed.entries.is_empty(),
        "no cached usage may be served for the newly listed person"
    );
    assert!(changed.complete_providers.is_empty());
}

// ---- Nothing changes until the vault sends a person ----

/// With no person anywhere, every output is what it is with no vault listing
/// at all, which is the path that existed before seats: the usage rows, the
/// completeness claim, the drop ring, the journal and the reset reply.
#[tokio::test]
async fn nothing_changes_until_the_vault_sends_a_person() {
    let personless = listed(vec![
        seat_row(ORIGINAL, None, "active"),
        seat_row(OTHER_SEAT, None, "active"),
    ]);
    let with_listing = SeatProvider::new(Arc::clone(&personless));
    let percent_with = Arc::clone(&with_listing.used_percent);
    let with_listing = seat_registry(with_listing);
    // The same sign-ins, with the registry given no listing to read people from.
    let without = SeatProvider::new(personless);
    let percent_without = Arc::clone(&without.used_percent);
    let without = Registry::new(vec![Box::new(without)]);

    let mut outputs = Vec::new();
    for (registry, percent) in [(&with_listing, &percent_with), (&without, &percent_without)] {
        tick(registry).await;
        // A second reading lower than the first is a drop.
        *percent.lock().unwrap() = 10.0;
        force_due(registry, "codex");
        tick(registry).await;
        let snapshot = registry.usage_snapshot(Some("codex")).await;
        let mut usage = serde_json::to_value(&snapshot.entries).unwrap();
        for entry in usage.as_array_mut().unwrap() {
            entry.as_object_mut().unwrap().remove("fetchedAt");
        }
        let mut drops = serde_json::to_value(registry.drop_page(None).await.drops).unwrap();
        for drop in drops.as_array_mut().unwrap() {
            drop.as_object_mut().unwrap().remove("at");
        }
        outputs.push((usage, snapshot.complete_providers, drops));
    }
    assert_eq!(outputs[0], outputs[1]);
    let (usage, _, drops) = &outputs[0];
    assert_eq!(
        usage.as_array().unwrap().len(),
        1,
        "one merged row: {usage}"
    );
    assert_eq!(
        drops.as_array().unwrap().len(),
        1,
        "one folded drop: {drops}"
    );
    for text in [usage.to_string(), drops.to_string()] {
        assert!(!text.contains("personId"), "{text}");
    }

    // The coordinator key of a merged row is the account itself, so journal
    // records keep their bytes.
    assert_eq!(seat_key(WORKSPACE, None), WORKSPACE);
    let temp = ResetTempDir::new("personless-journal");
    let journal = temp.journal().with_resolution_time(reset_now());
    spend(
        &journal,
        &seat_key(WORKSPACE, None),
        "phone-request-0001",
        reset_now(),
    );
    let bytes = std::fs::read_to_string(journal.path()).unwrap();
    assert!(!bytes.contains("person"), "{bytes}");
}

/// The notice about a used reset names the account only when there are several.
#[tokio::test]
async fn several_accounts_are_counted_like_the_rows() {
    let two_seats = vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(OTHER_SEAT, Some(SECOND), "active"),
    ];
    let one_seat_twice = vec![
        seat_row(ORIGINAL, Some(FIRST), "active"),
        seat_row(COPY, Some(FIRST), "active"),
    ];
    for (rows, several) in [(two_seats, true), (one_seat_twice, false)] {
        let registry = seat_registry(SeatProvider::new(listed(rows)));
        let (shown, _) = published(&registry).await;
        assert_eq!(registry.has_several_accounts("codex"), several, "{shown:?}");
        assert_eq!(shown.len() > 1, several);
        assert!(!registry.has_several_accounts("claude"));
    }
}
