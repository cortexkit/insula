//! `usage.use_saved_reset` and `usage.get` for a ChatGPT workspace published one
//! row per person.

use super::saved_reset_tests::{bind, call, callosum};
use super::*;
use quota_core::codex_resets::{
    seat_key, CreditsHttpResponse, Press, RedemptionJournal, ResetCoordinator, ResetRequest,
    ResetTransport, SavedResetResult, CONSUME_TIMEOUT,
};
use quota_core::credential_source::{ScopedRowState, ScopedSnapshot};
use quota_core::provider::{
    AccountObservation, CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider,
};
use std::sync::atomic::AtomicUsize;

pub(super) const WORKSPACE: &str = "workspace-synthetic-shared";
pub(super) const FIRST: &str = "person-synthetic-first";
pub(super) const SECOND: &str = "person-synthetic-second";
pub(super) const SEAT_REQUEST: &str = "phone-seat-0001";
const FIRST_SIGN_IN: &str = "chatgpt:openai:first";
const SECOND_SIGN_IN: &str = "chatgpt:openai:second";
/// The press time every spend is decided at, and the journal's resolution
/// clock, so replies and journal bytes are reproducible.
const PRESSED_AT: &str = "2026-07-14T12:00:00Z";

/// Answers every consume with `reset` and counts the POSTs.
#[derive(Default)]
struct CountingTransport {
    posts: AtomicUsize,
}

#[async_trait::async_trait]
impl ResetTransport for CountingTransport {
    async fn fetch_credits(&self, _: &ResetRequest) -> Result<CreditsHttpResponse, FetchError> {
        Err(FetchError::Upstream("not read in these tests".into()))
    }

    async fn consume(
        &self,
        _: &ResetRequest,
        _: &str,
        _: Option<&str>,
    ) -> Result<Vec<u8>, FetchError> {
        self.posts.fetch_add(1, Ordering::SeqCst);
        Ok(br#"{"code":"reset","windows_reset":["primary"]}"#.to_vec())
    }
}

/// A Codex stand-in with two vault sign-ins of the shared workspace. Saved
/// resets are spent through a real coordinator and journal, keyed on the seat
/// the registry names, so replay and the spend bound behave as in production.
struct SeatLanes {
    coordinator: ResetCoordinator,
    transport: Arc<CountingTransport>,
    /// The person each sign-in's fetch confirms, as the real provider stamps
    /// it: only when the workspace is split into seats.
    seat_persons: [Option<String>; 2],
}

#[async_trait::async_trait]
impl UsageProvider for SeatLanes {
    fn name(&self) -> &str {
        "codex"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok([FIRST_SIGN_IN, SECOND_SIGN_IN]
            .map(|id| CredentialHandle::scoped(id, "oauth"))
            .to_vec())
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let first = handle.vault_credential_id() == Some(FIRST_SIGN_IN);
        let mut entry = ProviderUsage::healthy(
            "codex",
            Some(WORKSPACE.into()),
            "vault",
            serde_json::from_value(
                json!({"primary":{"usedPercent": if first { 40.0 } else { 75.0 },
                "windowMinutes":300,"resetsAt":"2026-07-14T17:00:00Z"}}),
            )
            .unwrap(),
        );
        entry.saved_resets = Some(quota_core::model::SavedResets {
            available_count: 1,
            soonest_expires_at: Some("2026-08-01T00:00:00Z".into()),
            credits: vec![],
            kinds: vec![],
        });
        let mut attempt = FetchAttempt::from_provider_usage(Ok(entry));
        attempt.observed = Some(AccountObservation {
            person_id: self.seat_persons[usize::from(!first)].clone(),
            ..AccountObservation::new(Some(WORKSPACE.into()), Some(1))
        });
        attempt.account_info = Some(quota_core::model::AccountInfo {
            email: Some(
                if first {
                    "first@example.com"
                } else {
                    "second@example.com"
                }
                .into(),
            ),
            ..Default::default()
        });
        attempt.value_observed_at = Some(PRESSED_AT.parse().unwrap());
        attempt
    }

    async fn use_saved_reset(
        &self,
        _handle: &CredentialHandle,
        account_id: &str,
        person_id: Option<&str>,
        request_id: &str,
        _kind: Option<&str>,
    ) -> SavedResetResult {
        let request = ResetRequest {
            base_url: "https://example.invalid/backend-api".into(),
            bearer: "synthetic-bearer".into(),
            account_id: account_id.into(),
            auth_failure: None,
        };
        self.coordinator
            .use_saved_reset(
                &seat_key(account_id, person_id),
                Press {
                    request_id,
                    credit_id: None,
                },
                PRESSED_AT.parse().unwrap(),
                self.transport.as_ref(),
                &request,
                CONSUME_TIMEOUT,
            )
            .await
    }
}

pub(super) struct SeatFixture {
    pub registry: Arc<Registry>,
    transport: Arc<CountingTransport>,
    pub journal: PathBuf,
    _dir: ScratchDir,
}

impl SeatFixture {
    pub fn posts(&self) -> usize {
        self.transport.posts.load(Ordering::SeqCst)
    }
}

/// A scratch directory for one fixture's journal, removed on drop.
struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

static SCRATCH: AtomicUsize = AtomicUsize::new(0);

/// The two sign-ins as the vault lists them, each with `persons[i]`, or no
/// listing at all when `persons` is `None`.
pub(super) async fn seat_fixture(persons: Option<[Option<&str>; 2]>) -> SeatFixture {
    let dir = std::env::temp_dir().join(format!(
        "insula-codex-seats-{}-{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let journal = dir.join("redemptions.json");
    let transport = Arc::new(CountingTransport::default());
    let provider = SeatLanes {
        coordinator: ResetCoordinator::new(
            RedemptionJournal::new(journal.clone())
                .with_resolution_time(PRESSED_AT.parse().unwrap()),
        )
        .unwrap(),
        transport: Arc::clone(&transport),
        seat_persons: match persons {
            Some([Some(a), Some(b)]) if a != b => [Some(a.to_string()), Some(b.to_string())],
            _ => [None, None],
        },
    };
    let mut registry = Registry::new(vec![Box::new(provider)]);
    if let Some(persons) = persons {
        registry.install_vault_listing_for_test(ScopedSnapshot {
            grants: 1,
            rows: [FIRST_SIGN_IN, SECOND_SIGN_IN]
                .into_iter()
                .zip(persons)
                .map(|(id, person)| ScopedRowState {
                    same_key: None,
                    incarnation: None,
                    credential_id: id.into(),
                    credential_type: "oauth".into(),
                    record_version: 1,
                    state: "active".into(),
                    account_id: Some(WORKSPACE.into()),
                    person_id: person.map(str::to_string),
                })
                .collect(),
        });
    }
    let registry = Arc::new(registry);
    registry.refresh_tick(&CancellationToken::new()).await;
    SeatFixture {
        registry,
        transport,
        journal,
        _dir: ScratchDir(dir),
    }
}

pub(super) const SPLIT: Option<[Option<&str>; 2]> = Some([Some(FIRST), Some(SECOND)]);
pub(super) const MERGED: Option<[Option<&str>; 2]> = Some([Some(FIRST), None]);

pub(super) fn seat_params(person: Option<&str>) -> Value {
    let mut params = json!({"provider":"codex", "account":WORKSPACE, "request_id":SEAT_REQUEST});
    if let Some(person) = person {
        params["person_id"] = json!(person);
    }
    params
}

pub(super) async fn usage_get(wire: &mut Wire) -> Vec<u8> {
    wire.send(request(5, 1, 702, USAGE_GET_OP, false)).await;
    wire.recv().await.body
}

fn body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}

#[tokio::test]
async fn usage_get_publishes_one_row_per_known_person() {
    let fixture = seat_fixture(SPLIT).await;
    let mut wire = Wire::with_registry(false, 65536, fixture.registry.clone()).await;
    let rows: Value = serde_json::from_slice(&usage_get(&mut wire).await).unwrap();
    let rows = rows["result"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["personId"], FIRST);
    assert_eq!(rows[0]["accountInfo"]["email"], "first@example.com");
    assert_eq!(rows[1]["personId"], SECOND);
    assert!(rows.iter().all(|row| row["account"] == WORKSPACE));
    wire.stop().await;
    wire.finish().await;
}

#[tokio::test]
async fn a_seat_spend_echoes_its_person_and_replays_without_a_second_post() {
    let fixture = seat_fixture(SPLIT).await;
    let mut wire = Wire::with_registry(false, 65536, fixture.registry.clone()).await;
    bind(&mut wire, 1, callosum(), Some("fed-phone:synthetic-fp")).await;
    let first = call(&mut wire, 1, seat_params(Some(FIRST))).await;
    assert_eq!(first.header.ty, FrameType::Response);
    assert_eq!(body(&first)["result"]["person_id"], FIRST);
    assert_eq!(body(&first)["result"]["outcome"], "reset");
    assert_eq!(fixture.posts(), 1);
    let replay = call(&mut wire, 1, seat_params(Some(FIRST))).await;
    assert_eq!(replay.body, first.body);
    assert_eq!(fixture.posts(), 1, "a replay never posts again");
    wire.stop().await;
    wire.finish().await;
}

#[tokio::test]
async fn a_split_workspace_refuses_a_spend_without_a_person() {
    let fixture = seat_fixture(SPLIT).await;
    let mut wire = Wire::with_registry(false, 65536, fixture.registry.clone()).await;
    bind(&mut wire, 1, callosum(), Some("fed-phone:synthetic-fp")).await;
    let refused = call(&mut wire, 1, seat_params(None)).await;
    assert_eq!(refused.header.ty, FrameType::Error);
    assert_eq!(body(&refused)["code"], "person_required");
    assert_eq!(fixture.posts(), 0);
    wire.stop().await;
    wire.finish().await;
}

#[tokio::test]
async fn a_person_named_for_a_merged_row_is_an_unknown_account() {
    let fixture = seat_fixture(MERGED).await;
    let mut wire = Wire::with_registry(false, 65536, fixture.registry.clone()).await;
    bind(&mut wire, 1, callosum(), Some("fed-phone:synthetic-fp")).await;
    let refused = call(&mut wire, 1, seat_params(Some(FIRST))).await;
    assert_eq!(body(&refused)["code"], "unknown_account");
    assert_eq!(fixture.posts(), 0);
    wire.stop().await;
    wire.finish().await;
}

/// With no person anywhere, the wire is what it is with no vault listing at
/// all: the same `usage.get` bytes, the same reset reply and the same journal.
#[tokio::test]
async fn with_no_person_anywhere_the_wire_is_unchanged() {
    let mut outputs = Vec::new();
    for persons in [Some([None, None]), None] {
        let fixture = seat_fixture(persons).await;
        let mut wire = Wire::with_registry(false, 65536, fixture.registry.clone()).await;
        let usage = usage_get(&mut wire).await;
        bind(&mut wire, 1, callosum(), Some("fed-phone:synthetic-fp")).await;
        let reply = call(&mut wire, 1, seat_params(None)).await.body;
        assert_eq!(fixture.posts(), 1);
        let journal = std::fs::read(&fixture.journal).unwrap();
        wire.stop().await;
        wire.finish().await;
        for bytes in [&usage, &reply, &journal] {
            assert!(
                !String::from_utf8_lossy(bytes).contains("person"),
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }
        outputs.push((usage, reply, journal));
    }
    // A manual spend journals the caller's request id and the fixed press
    // time, so the journals compare byte for byte too.
    assert_eq!(outputs[0], outputs[1]);
}
