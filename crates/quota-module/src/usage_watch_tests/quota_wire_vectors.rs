//! Pin producer bytes so a consumer can review wire drift without live accounts.

use super::*;
use async_trait::async_trait;
use quota_core::model::{
    AccountInfo, Amount, CreditExpiry, ExtraWindow, Pool, PoolBasis, PoolFunding, RateWindow,
    SavedResets, Usage,
};
use quota_core::provider::{
    AccountObservation, CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider,
};
use quota_core::store::SlotKey;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio_util::sync::CancellationToken;

const FETCHED_AT: &str = "2026-01-15T12:00:00Z";
const FAILED_AT: &str = "2026-01-15T12:05:00Z";
const WATCH_EPOCH: &str = "00000000-0000-4000-8000-000000000001";
const REGENERATE: &str = "INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_vectors_match";

struct VectorProvider {
    name: &'static str,
    accounts: Vec<&'static str>,
    fail_stale: Arc<AtomicBool>,
}

fn window(used_percent: f64, minutes: i64, kind: &str, resets_at: &str) -> RateWindow {
    RateWindow {
        used_percent,
        window_minutes: Some(minutes),
        window_kind: Some(kind.into()),
        resets_at: Some(resets_at.into()),
        raw_used_percent: None,
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: None,
    }
}

#[async_trait]
impl UsageProvider for VectorProvider {
    fn name(&self) -> &str {
        self.name
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(self
            .accounts
            .iter()
            .map(|id| CredentialHandle::new(*id))
            .collect())
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let account = handle.stable_id();
        let observed = Some(AccountObservation::new(Some(account.into()), None));
        if account == "unread@example.com" {
            return FetchAttempt::failure(
                observed,
                Some("api".into()),
                FetchError::Unauthorized("synthetic credential rejected".into()),
            );
        }
        if account == "stale@example.com" && self.fail_stale.load(Ordering::SeqCst) {
            return FetchAttempt::failure(
                observed,
                Some("api".into()),
                FetchError::ProviderStatus(503, "synthetic upstream unavailable".into()),
            );
        }
        let exhausted = account == "exhausted@example.com";
        let mut usage = Usage {
            primary: Some(window(
                if exhausted { 100.0 } else { 37.5 },
                300,
                "rolling",
                "2026-01-15T17:00:00Z",
            )),
            secondary: Some(window(62.5, 10080, "weekly", "2026-01-19T12:00:00Z")),
            ..Default::default()
        };
        if self.name == "claude" {
            for window in [&mut usage.primary, &mut usage.secondary]
                .into_iter()
                .flatten()
            {
                window.model_scope = Some("all".into());
            }
        }
        if self.name == "antigravity" {
            usage.extra_rate_windows = Some(vec![ExtraWindow {
                id: Some("gemini-pro".into()),
                title: Some("Gemini Pro".into()),
                window: Some(RateWindow {
                    model_scope: Some("subset".into()),
                    ..window(12.5, 300, "rolling", "2026-01-15T17:00:00Z")
                }),
            }]);
        }
        let mut attempt = FetchAttempt::success(observed, "api", usage);
        attempt.value_observed_at = Some(FETCHED_AT.parse().unwrap());
        attempt.account_info = Some(AccountInfo {
            email: Some(account.into()),
            ..Default::default()
        });
        if account == "fresh@example.com" {
            attempt.pools = Some(vec![
                pool(
                    "subscription",
                    PoolFunding::Subscription,
                    55598241861500,
                    9,
                    "credits",
                ),
                pool("purchase", PoolFunding::Purchased, 2500, 2, "USD"),
            ]);
            attempt.saved_resets = Some(SavedResets {
                available_count: 1,
                soonest_expires_at: Some("2026-02-01T00:00:00Z".into()),
                credits: vec![CreditExpiry {
                    expires_at: "2026-02-01T00:00:00Z".into(),
                }],
                kinds: vec![],
            });
        } else if self.name == "deepseek" {
            attempt.pools = Some(vec![pool(
                "overdrawn",
                PoolFunding::Purchased,
                -2,
                2,
                "USD",
            )]);
        }
        attempt
    }
}

fn pool(id: &str, funding: PoolFunding, minor: i64, exponent: u8, unit: &str) -> Pool {
    Pool {
        id: id.into(),
        label: format!("Synthetic {id} credit"),
        funding,
        remaining: Some(Amount {
            minor,
            exponent,
            unit: unit.into(),
        }),
        total: None,
        basis: PoolBasis::Reported,
        spendable: Some(minor > 0),
        resets_at: None,
        expires_at: Some("2026-02-01T00:00:00Z".into()),
        unlimited: None,
    }
}

async fn vector_registry() -> Arc<Registry> {
    let fail_stale = Arc::new(AtomicBool::new(false));
    let providers = [
        (
            "codex",
            vec![
                "fresh@example.com",
                "exhausted@example.com",
                "unread@example.com",
            ],
        ),
        ("claude", vec!["stale@example.com"]),
        ("deepseek", vec!["overdrawn@example.com"]),
        ("antigravity", vec!["named-windows@example.com"]),
    ]
    .into_iter()
    .map(|(name, accounts)| {
        Box::new(VectorProvider {
            name,
            accounts,
            fail_stale: Arc::clone(&fail_stale),
        }) as Box<dyn UsageProvider>
    })
    .collect();
    let registry = Arc::new(Registry::new(providers));
    registry.refresh_tick(&CancellationToken::new()).await;
    fail_stale.store(true, Ordering::SeqCst);
    update_stale_slot(&registry, |slot| {
        slot.next_due_at = tokio::time::Instant::now().into_std();
    });
    registry.refresh_tick(&CancellationToken::new()).await;
    {
        // The failure transition reads the wall clock. Pin only its timestamp;
        // leave the retained reading and stale/degraded decisions to the registry.
        update_stale_slot(&registry, |slot| {
            slot.failing_since_wall = Some(FAILED_AT.parse().unwrap());
        });
    }
    registry
}

fn update_stale_slot(
    registry: &Registry,
    update: impl FnOnce(&mut quota_core::refresh::ProviderSlot),
) {
    let key = SlotKey::new("claude", CredentialHandle::new("stale@example.com"));
    let mut store = registry.slot_store().lock().unwrap();
    let mut slot = store.get(&key).unwrap().clone();
    update(&mut slot);
    assert!(store.publish_if_current(&key, slot.incarnation, slot.attempt_sequence, slot));
}

async fn generated_files() -> Vec<(&'static str, Vec<u8>)> {
    let registry = vector_registry().await;
    let serve = Arc::new(ServeCounters {
        samples: Arc::new(bus::QuotaSamples::new(WATCH_EPOCH.into())),
        ..Default::default()
    });
    let (tx, mut rx) = mpsc::channel(1);
    handle_usage_request(
        request(5, 7, 91, USAGE_GET_OP, false),
        &tx,
        &registry,
        &serve,
    )
    .await
    .unwrap();
    let response = rx.recv().await.unwrap();
    assert_eq!(response.header.ty, FrameType::Response);

    let mut entries = registry.get_usage(None).await;
    serve.samples.observe(entries.clone()).await;
    handle_usage_request(
        request(5, 7, 92, USAGE_WATCH_OP, true),
        &tx,
        &registry,
        &serve,
    )
    .await
    .unwrap();
    let read_now = serve.samples.watches.try_next().unwrap();
    assert_eq!(read_now.header.ty, FrameType::StreamData);
    let fresh = entries
        .iter_mut()
        .find(|row| row.account.as_deref() == Some("fresh@example.com"))
        .unwrap();
    fresh
        .usage
        .as_mut()
        .unwrap()
        .primary
        .as_mut()
        .unwrap()
        .used_percent = 40.0;
    serve.samples.observe(entries).await;
    let row_change = serve.samples.watches.try_next().unwrap();
    assert_eq!(row_change.header.ty, FrameType::StreamData);
    assert!(serve.samples.watches.try_next().is_none());

    let mut files = vec![
        ("usage-get.json", response.body),
        ("usage-watch-read-now.json", read_now.body),
        ("usage-watch-row-change.json", row_change.body),
        ("README.md", VECTOR_README.as_bytes().to_vec()),
    ];
    let mut sums = String::new();
    for (name, bytes) in &files {
        // Hashed in-process, so the test runs where `shasum` doesn't exist
        // (Windows CI). Hashing the generated bytes rather than the files on
        // disk also catches a stale SHA256SUMS. The output format matches
        // `shasum -a 256`, which is how consumers verify the directory.
        use sha2::Digest as _;
        let digest: String = sha2::Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        sums.push_str(&format!("{digest}  {name}\n"));
    }
    files.push(("SHA256SUMS", sums.into_bytes()));
    files
}

#[tokio::test(start_paused = true)]
async fn committed_quota_wire_vectors_match() {
    let directory =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/quota-wire-v1");
    let files = generated_files().await;
    if std::env::var_os("INSULA_WRITE_VECTORS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        std::fs::create_dir_all(&directory).unwrap();
        for (name, bytes) in &files {
            std::fs::write(directory.join(name), bytes).unwrap();
        }
    }
    let mut differences = Vec::new();
    for (name, bytes) in &files {
        if std::fs::read(directory.join(name)).ok().as_ref() != Some(bytes) {
            differences.push((*name).to_string());
        }
    }
    // An added file must join the generator and checksum manifest, rather than
    // silently shipping outside the consumer's pinned set.
    if let Ok(entries) = std::fs::read_dir(&directory) {
        for entry in entries {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            if !files.iter().any(|(expected, _)| *expected == name) {
                differences.push(name);
            }
        }
    }
    differences.sort();
    assert!(
        differences.is_empty(),
        "committed quota wire vectors differ: {}. Regenerate with: {REGENERATE}",
        differences.join(", ")
    );
}

#[test]
fn committed_quota_wire_v2_vectors_match() {
    use sha2::Digest as _;
    let directory =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/quota-wire-v2");
    // v2 records the historical success reply before redeemed_at was added.
    // Keep those published bodies pinned instead of regenerating a newer wire shape.
    let sums = std::fs::read_to_string(directory.join("SHA256SUMS")).unwrap();
    let mut names = vec!["SHA256SUMS"];
    for line in sums.lines() {
        let (expected, name) = line.split_once("  ").unwrap();
        let bytes = std::fs::read(directory.join(name)).unwrap();
        let actual = format!("{:x}", sha2::Sha256::digest(bytes));
        assert_eq!(actual, expected, "historical v2 vector changed: {name}");
        names.push(name);
    }
    for entry in std::fs::read_dir(&directory).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(
            names.contains(&name.to_str().unwrap()),
            "unlisted v2 vector: {name:?}"
        );
    }
}

const VECTOR_README: &str = "# Quota wire v1\n\n\
`usage-get.json` is the exact compact response body from the module's `usage.get` handler, driven by stub providers through the real Registry. It includes fresh 5h and weekly windows, a retained stale reading and fetchedAt, an exhausted (100%) window, subscription-funded and bought pools with expiry, saved reset expiry, a degraded account with no reading, and named extra rate windows. Amount edges include an overdrawn DeepSeek remaining balance (-2 minor, exponent 2, USD) and a large Codex balance (55598241861500 minor, exponent 9). All identities are synthetic example.com addresses; all clocks are fixed.\n\n\
`usage-watch-read-now.json` is the exact first StreamData body produced by the real watch handler: sequence 1 tells the consumer to read now, with no row identity. The epoch is a made-up UUID fixed for reproducibility.\n\n\
`usage-watch-row-change.json` is the next body from the same watch, after the real sample observer sees fresh@example.com's primary usage change. Sequence 2 names that row; notices carry invalidations, not quota snapshots.\n\n\
`README.md` is generated alongside the bodies. String fields are open vocabularies, not closed enums; consumers must tolerate unfamiliar values. See [the consumer contract](../../docs/consumer-contract.md) for semantics and reconciliation rules.\n\n\
`SHA256SUMS` covers every other file in this directory in `shasum -a 256` format. JSON files contain the frame body bytes without a trailing newline. Verify with `shasum -a 256 -c SHA256SUMS` from this directory. Regenerate all files with `INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_vectors_match`. The named drift test checks every file and the checksums byte-for-byte.\n";

const V3_README: &str = "# Quota wire v3: Claude saved resets by kind\n\nSynthetic identities only: account `synthetic-claude-account`, principal\n`reserved:callosum`, harness `fed-phone:synthetic-fp`. No credentials. Anthropic is a\nlocal stand-in serving three grants: a session reset, a weekly reset and a weekly-model\n(`model_weekly`) grant holding two resets.\n\n`usage-get-row-saved-resets.json` is the `savedResets` member of the Claude row from\n`usage.get`: `kinds` groups the counted resets by what they restore, and the kinds'\n`availableCount` values add up to the row's. Grant ids and labels never appear.\n\n`use-saved-reset-request.json` is the routed request envelope; its `params` is the\noperation request body. A Claude spend names `kind` (one of session, weekly, full,\nmodel_weekly); `error-invalid_request.json` is the reply to the same request without\nit. The remaining files answer the same request id in turn while Anthropic answers\n`cooldown` (`recently_reset` with `detail.cooldown_until`), then `ineligible` with\nreason `tier` (`provider_refused` with `detail.result` and `detail.reason`), then\n`reset`. A refused attempt leaves the request id pending, so its retry is sent again;\nonce resolved, a repeated request_id replays the stored outcome. Every success\noutcome (reset, already_redeemed, nothing_to_reset, no_credit) includes redeemed_at:\nthe original decision time in canonical RFC 3339 UTC (nanoseconds and +00:00),\nmatching last_reset_at and cooldown_until. The resolution clock for success-reset.json\nis fixed at 2026-07-14T12:00:00Z. success-replay.json replays an id resolved on\n2026-07-01T12:00:05Z, almost two weeks before the fresh result, without contacting\nAnthropic. Requests use the test process's current UTC clock; their send time is\nnot a request-body field.\nClients compare redeemed_at with their send time to distinguish an earlier result\nfrom a reset decided for the current press. Old resolved records without resolved_at\nuse their last_attempt_at as the closest recorded decision time.\n\nGenerated in process by the Rust wire tests, including SHA256SUMS. Regenerate with:\n`INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_v3_vectors_match`\n\nv1 and v2 remain as they are. Consumers may verify SHA256SUMS with `shasum -a 256 -c SHA256SUMS`.\n";

async fn generated_v3_files() -> Vec<(String, Vec<u8>)> {
    use super::claude_saved_reset_tests::{claude_fixture, claude_params};
    use super::saved_reset_tests::{bind, call, callosum};
    let fixture = claude_fixture().await;
    let mut wire = Wire::with_registry(false, 65536, fixture.registry.clone()).await;
    bind(&mut wire, 1, callosum(), Some("fed-phone:synthetic-fp")).await;
    let mut files = vec![
        ("README.md".to_owned(), V3_README.as_bytes().to_vec()),
        (
            "use-saved-reset-request.json".into(),
            serde_json::to_vec(&json!({"method":USE_SAVED_RESET_OP,"params":claude_params()}))
                .unwrap(),
        ),
    ];
    wire.send(request(5, 1, 702, USAGE_GET_OP, false)).await;
    let rows: Value = serde_json::from_slice(&wire.recv().await.body).unwrap();
    files.push((
        "usage-get-row-saved-resets.json".into(),
        serde_json::to_vec(&rows["result"][0]["savedResets"]).unwrap(),
    ));
    let mut no_kind = claude_params();
    no_kind.as_object_mut().unwrap().remove("kind");
    let frame = call(&mut wire, 1, no_kind).await;
    assert_eq!(frame.header.ty, FrameType::Error);
    files.push(("error-invalid_request.json".into(), frame.body));
    for (reply, name, ty) in [
        (
            r#"{"result":"cooldown","cooldown_until":"2099-01-01T05:00:00Z"}"#,
            "error-recently_reset.json",
            FrameType::Error,
        ),
        (
            r#"{"result":"ineligible","reason":"tier"}"#,
            "error-provider_refused.json",
            FrameType::Error,
        ),
        (
            r#"{"result":"reset"}"#,
            "success-reset.json",
            FrameType::Response,
        ),
    ] {
        fixture.server.set_reply(200, reply);
        let frame = call(&mut wire, 1, claude_params()).await;
        assert_eq!(frame.header.ty, ty, "{name}");
        files.push((name.into(), frame.body));
    }
    assert_eq!(fixture.server.redeems().len(), 3);
    // Replay an older resolved id through the handler, with no provider call.
    fixture.seed_past_resolution();
    let frame = call(&mut wire, 1, claude_params()).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    files.push(("success-replay.json".into(), frame.body));
    assert_eq!(fixture.server.redeems().len(), 3);
    wire.stop().await;
    wire.finish().await;
    let mut sums = String::new();
    for (name, bytes) in &files {
        use sha2::Digest as _;
        let digest: String = sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        sums.push_str(&format!("{digest}  {name}\n"));
    }
    files.push(("SHA256SUMS".into(), sums.into_bytes()));
    files
}

#[tokio::test]
async fn committed_quota_wire_v3_vectors_match() {
    let directory =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/quota-wire-v3");
    let files = generated_v3_files().await;
    if std::env::var_os("INSULA_WRITE_VECTORS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        std::fs::create_dir_all(&directory).unwrap();
        for (name, bytes) in &files {
            std::fs::write(directory.join(name), bytes).unwrap();
        }
    }
    let mut differences = Vec::new();
    for (name, bytes) in &files {
        if std::fs::read(directory.join(name)).ok().as_ref() != Some(bytes) {
            differences.push(name.clone());
        }
    }
    if let Ok(entries) = std::fs::read_dir(&directory) {
        for entry in entries {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            if !files.iter().any(|(expected, _)| *expected == name) {
                differences.push(name);
            }
        }
    }
    assert!(differences.is_empty(), "committed quota wire v3 vectors differ: {}. Regenerate with INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_v3_vectors_match", differences.join(", "));
}

const V4_README: &str = "# Quota wire v4: one Codex row per person\n\n\
Synthetic identities only: workspace `workspace-synthetic-shared`, persons\n\
`person-synthetic-first` and `person-synthetic-second`, emails at example.com, principal\n\
`reserved:callosum`, harness `fed-phone:synthetic-fp`. No credentials. Every clock is fixed\n\
at 2026-07-14T12:00:00Z.\n\n\
Two people in one ChatGPT workspace each have their own Codex allowance. The vault names\n\
both sign-ins by the workspace (`account`) and, once it knows them, by the person\n\
(`personId`). A workspace is published one row per person only when every sign-in of the\n\
workspace has a person; while any sign-in lacks one, the workspace is one row without\n\
`personId`, as before persons existed.\n\n\
`usage-get-seats.json` is the `usage.get` reply for a workspace whose two sign-ins name\n\
two people: two rows with the same `account` and their own `personId`.\n\
`usage-get-merged.json` is the same workspace while one sign-in has no person yet: one\n\
row and no `personId`. An absent `personId` only ever appears on such a merged row.\n\n\
`use-saved-reset-request.json` is the routed request envelope for one seat; its `params`\n\
names the seat with `person_id`. `success-reset.json` answers it and echoes `person_id`.\n\
`success-replay.json` answers the same request id and person again from the journal,\n\
without spending. `error-person_required.json` answers the same request without\n\
`person_id` while the workspace has two known people; nothing is spent.\n\
`error-unknown_account.json` answers a request naming a person while the workspace is one\n\
merged row: a named person is never widened to the workspace, and nothing is spent.\n\n\
Generated in process by the Rust wire tests, including SHA256SUMS. Regenerate with:\n\
`INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_v4_vectors_match`\n\n\
v1, v2 and v3 remain as they are. Consumers may verify SHA256SUMS with `shasum -a 256 -c SHA256SUMS`.\n";

async fn generated_v4_files() -> Vec<(String, Vec<u8>)> {
    use super::codex_seat_tests::{
        seat_fixture, seat_params, usage_get, FIRST, MERGED, SEAT_REQUEST, SPLIT,
    };
    use super::saved_reset_tests::{bind, call, callosum};
    let mut files = vec![
        ("README.md".to_owned(), V4_README.as_bytes().to_vec()),
        (
            "use-saved-reset-request.json".into(),
            serde_json::to_vec(
                &json!({"method":USE_SAVED_RESET_OP,"params":seat_params(Some(FIRST))}),
            )
            .unwrap(),
        ),
    ];
    let split = seat_fixture(SPLIT).await;
    let mut wire = Wire::with_registry(false, 65536, split.registry.clone()).await;
    files.push(("usage-get-seats.json".into(), usage_get(&mut wire).await));
    bind(&mut wire, 1, callosum(), Some("fed-phone:synthetic-fp")).await;
    let refused = call(&mut wire, 1, seat_params(None)).await;
    assert_eq!(refused.header.ty, FrameType::Error);
    files.push(("error-person_required.json".into(), refused.body));
    let spent = call(&mut wire, 1, seat_params(Some(FIRST))).await;
    assert_eq!(spent.header.ty, FrameType::Response);
    files.push(("success-reset.json".into(), spent.body));
    let replay = call(&mut wire, 1, seat_params(Some(FIRST))).await;
    assert_eq!(replay.header.ty, FrameType::Response);
    files.push(("success-replay.json".into(), replay.body));
    assert_eq!(split.posts(), 1, "{SEAT_REQUEST} is spent once");
    wire.stop().await;
    wire.finish().await;

    let merged = seat_fixture(MERGED).await;
    let mut wire = Wire::with_registry(false, 65536, merged.registry.clone()).await;
    files.push(("usage-get-merged.json".into(), usage_get(&mut wire).await));
    bind(&mut wire, 1, callosum(), Some("fed-phone:synthetic-fp")).await;
    let refused = call(&mut wire, 1, seat_params(Some(FIRST))).await;
    assert_eq!(refused.header.ty, FrameType::Error);
    files.push(("error-unknown_account.json".into(), refused.body));
    assert_eq!(merged.posts(), 0);
    wire.stop().await;
    wire.finish().await;

    let mut sums = String::new();
    for (name, bytes) in &files {
        use sha2::Digest as _;
        let digest: String = sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        sums.push_str(&format!("{digest}  {name}\n"));
    }
    files.push(("SHA256SUMS".into(), sums.into_bytes()));
    files
}

#[tokio::test]
async fn committed_quota_wire_v4_vectors_match() {
    let directory =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/quota-wire-v4");
    let files = generated_v4_files().await;
    if std::env::var_os("INSULA_WRITE_VECTORS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        std::fs::create_dir_all(&directory).unwrap();
        for (name, bytes) in &files {
            std::fs::write(directory.join(name), bytes).unwrap();
        }
    }
    let mut differences = Vec::new();
    for (name, bytes) in &files {
        if std::fs::read(directory.join(name)).ok().as_ref() != Some(bytes) {
            differences.push(name.clone());
        }
    }
    if let Ok(entries) = std::fs::read_dir(&directory) {
        for entry in entries {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            if !files.iter().any(|(expected, _)| *expected == name) {
                differences.push(name);
            }
        }
    }
    assert!(differences.is_empty(), "committed quota wire v4 vectors differ: {}. Regenerate with INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_v4_vectors_match", differences.join(", "));
}

const V5_README: &str = "# Quota wire v5: pools the provider doesn't measure\n\n\
Synthetic identities only, and a fixed clock. Every file is the exact `usage.get` reply of\n\
the module's handler, driven by a stub provider through the real Registry.\n\n\
Some accounts have an allowance for which the provider reports no usage, for example\n\
Antigravity sign-ins of a company. Such a pool is in `usage.unmeteredPools` with `id`,\n\
`title`, `charge` and `modelScope`. It is neither 0% nor 100% used. The entry is a normal\n\
reading: it has no `errorClass` and may have no window at all.\n\n\
`usage-get-unmetered.json` has two accounts of one provider. The first has two unmetered\n\
pools and no window: `included` (the account has an allowance, its use is unknown) and\n\
`pay_as_you_go` (every request costs money beyond the plan). The second has a measured\n\
window, as before.\n\n\
`usage-get-unknown-charge.json` has a `charge` value that no reader knows. It must decode,\n\
and it means the same as `pay_as_you_go`, the cautious side.\n\n\
Regenerate with:\n\
`INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_v5_vectors_match`\n\n\
v1 to v4 remain as they are. Consumers may verify SHA256SUMS with `shasum -a 256 -c SHA256SUMS`.\n";

/// Accounts of one Antigravity stub, by credential id.
struct UnmeteredProvider {
    accounts: Vec<&'static str>,
}

#[async_trait]
impl UsageProvider for UnmeteredProvider {
    fn name(&self) -> &str {
        "antigravity"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(self
            .accounts
            .iter()
            .map(|id| CredentialHandle::scoped(*id, "oauth"))
            .collect())
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        use quota_core::model::UnmeteredPool;
        let pool = |id: &str, title: &str, charge: &str| UnmeteredPool {
            id: id.into(),
            title: Some(title.into()),
            charge: charge.into(),
            model_scope: Some("subset".into()),
        };
        let (account, usage) = match handle.stable_id() {
            "antigravity:google:company" => (
                "member@example.com",
                Usage {
                    unmetered_pools: Some(vec![
                        pool("gemini", "Gemini Models", "included"),
                        pool("3p", "Third-Party Models", "pay_as_you_go"),
                    ]),
                    ..Default::default()
                },
            ),
            "antigravity:google:future" => (
                "member@example.com",
                Usage {
                    unmetered_pools: Some(vec![pool("gemini", "Gemini Models", "future_kind")]),
                    ..Default::default()
                },
            ),
            _ => (
                "personal@example.com",
                Usage {
                    extra_rate_windows: Some(vec![ExtraWindow {
                        id: Some("gemini-weekly".into()),
                        title: Some("Gemini Models weekly".into()),
                        window: Some(RateWindow {
                            model_scope: Some("subset".into()),
                            ..window(42.0, 10080, "weekly", "2026-01-19T12:00:00Z")
                        }),
                    }]),
                    ..Default::default()
                },
            ),
        };
        let observed = Some(AccountObservation::new(Some(account.into()), None));
        let mut attempt = FetchAttempt::success(observed, "vault", usage);
        attempt.value_observed_at = Some(FETCHED_AT.parse().unwrap());
        attempt
    }
}

async fn generated_v5_files() -> Vec<(String, Vec<u8>)> {
    let mut files = vec![("README.md".to_owned(), V5_README.as_bytes().to_vec())];
    for (name, accounts) in [
        (
            "usage-get-unmetered.json",
            vec!["antigravity:google:company", "antigravity:google:personal"],
        ),
        (
            "usage-get-unknown-charge.json",
            vec!["antigravity:google:future"],
        ),
    ] {
        let registry = Arc::new(Registry::new(vec![Box::new(UnmeteredProvider {
            accounts,
        })]));
        registry.refresh_tick(&CancellationToken::new()).await;
        let (tx, mut rx) = mpsc::channel(1);
        handle_usage_request(
            request(5, 7, 91, USAGE_GET_OP, false),
            &tx,
            &registry,
            &Arc::new(ServeCounters::default()),
        )
        .await
        .unwrap();
        let response = rx.recv().await.unwrap();
        assert_eq!(response.header.ty, FrameType::Response);
        files.push((name.to_owned(), response.body));
    }
    let mut sums = String::new();
    for (name, bytes) in &files {
        use sha2::Digest as _;
        let digest: String = sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        sums.push_str(&format!("{digest}  {name}\n"));
    }
    files.push(("SHA256SUMS".into(), sums.into_bytes()));
    files
}

#[tokio::test(start_paused = true)]
async fn committed_quota_wire_v5_vectors_match() {
    let directory =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/quota-wire-v5");
    let files = generated_v5_files().await;
    if std::env::var_os("INSULA_WRITE_VECTORS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        std::fs::create_dir_all(&directory).unwrap();
        for (name, bytes) in &files {
            std::fs::write(directory.join(name), bytes).unwrap();
        }
    }
    let mut differences = Vec::new();
    for (name, bytes) in &files {
        if std::fs::read(directory.join(name)).ok().as_ref() != Some(bytes) {
            differences.push(name.clone());
        }
    }
    if let Ok(entries) = std::fs::read_dir(&directory) {
        for entry in entries {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            if !files.iter().any(|(expected, _)| *expected == name) {
                differences.push(name);
            }
        }
    }
    assert!(differences.is_empty(), "committed quota wire v5 vectors differ: {}. Regenerate with INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_v5_vectors_match", differences.join(", "));
}
