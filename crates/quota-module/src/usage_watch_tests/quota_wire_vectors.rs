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

fn legacy_usage_checksums(files: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    with_checksums(project_legacy(files, true))
}

fn project_legacy(mut files: Vec<(String, Vec<u8>)>, strip_names: bool) -> Vec<(String, Vec<u8>)> {
    // Keep the older published vectors byte-for-byte; the newest set pins the
    // exact handler response including the optional vault names.
    for (name, bytes) in &mut files {
        if !name.ends_with(".json") {
            continue;
        }
        let mut reply: Value = serde_json::from_slice(bytes).unwrap();
        let mut changed = false;
        if let Some(rows) = reply.get_mut("result").and_then(Value::as_array_mut) {
            for entry in rows {
                let entry = entry.as_object_mut().unwrap();
                changed |= entry.remove("causes").is_some();
                if strip_names {
                    changed |= entry.remove("label").is_some();
                    changed |= entry.remove("sameKey").is_some();
                }
            }
        }
        if let Some(result) = reply.get_mut("result").and_then(Value::as_object_mut) {
            changed |= result.remove("causes").is_some();
        }
        if let Some(detail) = reply.get_mut("detail").and_then(Value::as_object_mut) {
            if detail.remove("causes").is_some() {
                changed = true;
                if detail.is_empty() {
                    reply.as_object_mut().unwrap().remove("detail");
                }
            }
        }
        if changed {
            *bytes = serde_json::to_vec(&reply).unwrap();
        }
    }
    files
}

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

async fn generated_files() -> Vec<(String, Vec<u8>)> {
    let registry = vector_registry().await;
    let serve = Arc::new(ServeCounters {
        samples: Arc::new(bus::QuotaSamples::new(WATCH_EPOCH.into())),
        ..Default::default()
    });
    let (tx, mut rx) = mpsc::channel(1);
    handle_usage_request(
        RouteRequest::read(request(5, 7, 91, USAGE_GET_OP, false)),
        &tx,
        &registry,
        &serve,
    )
    .await
    .unwrap();
    let response = rx.recv().await.unwrap();
    assert_eq!(response.header.ty, FrameType::Response);

    let mut entries = registry.get_usage(None).await;
    serve.samples.observe(taken(entries.clone())).await;
    handle_usage_request(
        RouteRequest::read(request(5, 7, 92, USAGE_WATCH_OP, true)),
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
    serve.samples.observe(taken(entries)).await;
    let row_change = serve.samples.watches.try_next().unwrap();
    assert_eq!(row_change.header.ty, FrameType::StreamData);
    assert!(serve.samples.watches.try_next().is_none());

    legacy_usage_checksums(vec![
        ("usage-get.json".into(), response.body),
        ("usage-watch-read-now.json".into(), read_now.body),
        ("usage-watch-row-change.json".into(), row_change.body),
        ("README.md".into(), VECTOR_README.as_bytes().to_vec()),
    ])
}

#[tokio::test(start_paused = true)]
async fn committed_quota_wire_vectors_match() {
    assert_committed_vectors(
        "quota-wire-v1",
        generated_files().await,
        "committed_quota_wire_vectors_match",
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
    legacy_usage_checksums(files)
}

#[tokio::test]
async fn committed_quota_wire_v3_vectors_match() {
    assert_committed_vectors(
        "quota-wire-v3",
        generated_v3_files().await,
        "committed_quota_wire_v3_vectors_match",
    );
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

    legacy_usage_checksums(files)
}

#[tokio::test]
async fn committed_quota_wire_v4_vectors_match() {
    assert_committed_vectors(
        "quota-wire-v4",
        generated_v4_files().await,
        "committed_quota_wire_v4_vectors_match",
    );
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
            RouteRequest::read(request(5, 7, 91, USAGE_GET_OP, false)),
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
    legacy_usage_checksums(files)
}

#[tokio::test(start_paused = true)]
async fn committed_quota_wire_v5_vectors_match() {
    assert_committed_vectors(
        "quota-wire-v5",
        generated_v5_files().await,
        "committed_quota_wire_v5_vectors_match",
    );
}

const V6_README: &str = "# Quota wire v6: one line for each stored key

These are real handler and publisher outputs, driven by synthetic vault rows and
provider readings. No keys or account details from a live vault are used.

- `usage-get-two-keys.json`: two DeepSeek rows, the second labelled `server`.
- `usage-get-one-failing.json`: the same keys, one with an error and no figures.
- `usage-get-other-computer.json`: one differently named row has the same `sameKey`
  as the bare key in the first two replies; the `server` key appears only on the
  first computer.
- `usage-get-unnamed-sign-in.json`: an unresolved Claude sign-in still prevents
  the named account from being shown or claimed complete.
- `usage-watch-key-change.json` and `bus-change.json`: the `server` line changes
  without changing its sibling. The bus notice has the headers and the event key
  that a provider with one key has; its body names the key. The two rows share
  one `seq`.

Show one line per entry. Use `(provider, account)` for verified accounts (and
`personId` for a seat) or `(provider, credentialRef)` for a stored key without
an account. Never add, average or count accountless lines as accounts. Join
accountless lines across computers only when both carry the same `sameKey`.
Never join by label or record id. Hide `label` wherever you hide `credentialRef`.

Regenerate both outputs and the checksums in this order:

```sh
INSULA_WRITE_VECTORS=1 cargo test -p quota-module --lib committed_stored_key_bus_vector_matches
INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_v6_vectors_match
```
";

const BARE_KEY: &str = "apikey:deepseek";
const SERVER_KEY: &str = "apikey:deepseek:server";
const COPIED_KEY: &str = "apikey:deepseek:desktop-copy";

struct StoredKeyVector {
    provider: &'static str,
    ids: &'static [&'static str],
    failing: bool,
}

#[async_trait]
impl UsageProvider for StoredKeyVector {
    fn name(&self) -> &str {
        self.provider
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(self
            .ids
            .iter()
            .map(|id| CredentialHandle::scoped(*id, id.split(':').next().unwrap()))
            .collect())
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let id = handle.stable_id();
        let account = (id == "oauth:anthropic:fixture").then(|| "fixture-account".to_owned());
        let observed = Some(AccountObservation::new(account, Some(1)));
        if self.failing && id == SERVER_KEY {
            return FetchAttempt::failure(
                observed,
                Some("vault".into()),
                FetchError::Unauthorized("synthetic key rejected".into()),
            );
        }
        let percent = if id == SERVER_KEY { 70.0 } else { 10.0 };
        let mut attempt = FetchAttempt::success(
            observed,
            "vault",
            Usage {
                primary: Some(window(percent, 60, "hourly", "2026-01-15T13:00:00Z")),
                ..Usage::default()
            },
        );
        attempt.value_observed_at = Some(FETCHED_AT.parse().unwrap());
        attempt
    }
}

async fn generated_v6_files() -> Vec<(String, Vec<u8>)> {
    use quota_core::credential_source::{ScopedRowState, ScopedSnapshot};
    let mut files = vec![("README.md".into(), V6_README.as_bytes().to_vec())];
    for (name, provider, ids, failing) in [
        (
            "usage-get-two-keys.json",
            "deepseek",
            &[BARE_KEY, SERVER_KEY][..],
            false,
        ),
        (
            "usage-get-one-failing.json",
            "deepseek",
            &[BARE_KEY, SERVER_KEY][..],
            true,
        ),
        (
            "usage-get-other-computer.json",
            "deepseek",
            &[COPIED_KEY][..],
            false,
        ),
        (
            "usage-get-unnamed-sign-in.json",
            "claude",
            &["oauth:anthropic", "oauth:anthropic:fixture"][..],
            false,
        ),
    ] {
        let mut registry = Registry::new(vec![Box::new(StoredKeyVector {
            provider,
            ids,
            failing,
        })]);
        registry.install_vault_listing_for_test(ScopedSnapshot {
            grants: 1,
            rows: ids
                .iter()
                .map(|id| ScopedRowState {
                    incarnation: None,
                    credential_id: (*id).into(),
                    credential_type: id.split(':').next().unwrap().into(),
                    record_version: 1,
                    state: "active".into(),
                    account_id: None,
                    person_id: None,
                    same_key: match *id {
                        BARE_KEY | COPIED_KEY => Some("9f2c41d07be85a36c1d4e0f7382b6a95".into()),
                        SERVER_KEY => Some("3b80e5a1f6974c2d8e0a5d61c7f4b392".into()),
                        _ => None,
                    },
                })
                .collect(),
        });
        registry.refresh_tick(&CancellationToken::new()).await;
        let registry = Arc::new(registry);
        let serve = Arc::new(ServeCounters {
            samples: Arc::new(bus::QuotaSamples::new(WATCH_EPOCH.into())),
            ..Default::default()
        });
        let (tx, mut rx) = mpsc::channel(1);
        handle_usage_request(
            RouteRequest::read(request(5, 7, 91, USAGE_GET_OP, false)),
            &tx,
            &registry,
            &serve,
        )
        .await
        .unwrap();
        let response = rx.recv().await.unwrap();
        assert_eq!(response.header.ty, FrameType::Response);
        files.push((name.into(), response.body));
        if name == "usage-get-two-keys.json" {
            let mut snapshot = registry.usage_snapshot(None).await;
            serve.samples.observe(snapshot.clone()).await;
            handle_usage_request(
                RouteRequest::read(request(5, 7, 92, USAGE_WATCH_OP, true)),
                &tx,
                &registry,
                &serve,
            )
            .await
            .unwrap();
            serve.samples.watches.try_next().unwrap();
            let server = snapshot
                .entries
                .iter_mut()
                .find(|row| row.credential_ref.as_deref() == Some(SERVER_KEY))
                .unwrap();
            server
                .usage
                .as_mut()
                .unwrap()
                .primary
                .as_mut()
                .unwrap()
                .used_percent = 75.0;
            serve.samples.observe(snapshot).await;
            let frame = serve.samples.watches.try_next().unwrap();
            assert_eq!(notice(frame.clone(), 5, 7, 92)["credentialRef"], SERVER_KEY);
            assert!(serve.samples.watches.try_next().is_none());
            files.push(("usage-watch-key-change.json".into(), frame.body));
        }
    }
    // The bus library test produces its bytes through the real publisher queue.
    let bus = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/quota-wire-v6/bus-change.json");
    files.push((
        "bus-change.json".into(),
        std::fs::read(bus).expect("generate the bus sample first"),
    ));
    with_checksums(project_legacy(files, false))
}

#[tokio::test(start_paused = true)]
async fn committed_quota_wire_v6_vectors_match() {
    assert_committed_vectors(
        "quota-wire-v6",
        generated_v6_files().await,
        "committed_quota_wire_v6_vectors_match",
    );
}

const V7_README: &str = "# Quota wire v7: structured causes\n\n\
`usage-get.json` shows a failed row and a stale row with its last good figures.\n\
`bus-failed.json` and `bus-stale.json` are those two rows as bus samples, with\n\
the event key, digest and headers that they have without causes, except the\n\
digest, which covers the body.\n\
`error-kind_needed.json` is a refusal before sending a consume request;\n\
`error-reset_not_on_plan.json` and `error-reset_refused.json` are decided\n\
refusals from the provider, the second one in its own words.\n\
`error-reset_answer_missing.json` follows a consume POST that received no reply.\n\
`nothing-to-reset.json` comes from a complete, empty grant inventory. The receipt\n\
time is pinned to keep this sample independent of the test clock.\n\n\
`health-vault-locked.json` shows a locked vault and an unreadable settings file.\n\
`health-ok.json` has no causes. Both are channel-0 `health.check` response bodies;\n\
the build commit and process-wide counters affected by other tests are pinned.\n\n\
These are synthetic accounts and a loopback provider, not live quotas or resets.\n";

#[tokio::test]
async fn committed_quota_wire_v7_vectors_match() {
    use super::claude_saved_reset_tests::{
        claude_fixture, claude_fixture_with_grants, claude_params, RESOLVED_AT,
    };
    use super::saved_reset_tests::{bind, call, callosum};
    let rows = vector_registry().await;
    let mut wire = Wire::with_registry(false, 65536, rows).await;
    wire.send(request(5, 1, 702, USAGE_GET_OP, false)).await;
    let usage = wire.recv().await;
    assert_eq!(usage.header.ty, FrameType::Response);
    let parsed: Value = serde_json::from_slice(&usage.body).unwrap();
    let entries = parsed["result"].as_array().unwrap();
    assert!(entries
        .iter()
        .any(|entry| entry["usage"].is_null() && entry["causes"].is_array()));
    assert!(entries.iter().any(|entry| entry["stale"].is_object()
        && entry["usage"].is_object()
        && entry["causes"].is_array()));
    let mut files = vec![
        ("README.md".into(), V7_README.as_bytes().to_vec()),
        ("usage-get.json".into(), usage.body),
    ];
    wire.stop().await;
    wire.finish().await;

    let live = claude_fixture().await;
    let mut wire = Wire::with_registry(false, 65536, live.registry.clone()).await;
    bind(&mut wire, 1, callosum(), Some("fed-phone:synthetic-fp")).await;
    let mut no_kind = claude_params();
    no_kind.as_object_mut().unwrap().remove("kind");
    let no_kind = call(&mut wire, 1, no_kind).await;
    assert_reset_cause(&no_kind, "invalid_request", "kind_needed", "no");
    assert!(live.server.redeems().is_empty());
    files.push(("error-kind_needed.json".into(), no_kind.body));

    live.server
        .set_reply(200, r#"{"result":"ineligible","reason":"tier"}"#);
    let refused = call(&mut wire, 1, claude_params()).await;
    assert_reset_cause(&refused, "provider_refused", "reset_not_on_plan", "no");
    files.push(("error-reset_not_on_plan.json".into(), refused.body));

    live.server.set_reply(
        400,
        r#"{"error":{"message":"Saved resets are paused for this account."}}"#,
    );
    let refused = call(&mut wire, 1, claude_params()).await;
    assert_reset_cause(&refused, "provider_refused", "reset_refused", "no");
    files.push(("error-reset_refused.json".into(), refused.body));

    live.server.drop_redeem_replies();
    let no_answer = call(&mut wire, 1, claude_params()).await;
    assert_reset_cause(
        &no_answer,
        "provider_unavailable",
        "reset_answer_missing",
        "unknown",
    );
    assert_eq!(live.server.redeems().len(), 3);
    files.push(("error-reset_answer_missing.json".into(), no_answer.body));
    wire.stop().await;
    wire.finish().await;

    let empty =
        claude_fixture_with_grants(quota_core::claude_resets::mock::eligible(vec![], None)).await;
    let mut wire = Wire::with_registry(false, 65536, empty.registry.clone()).await;
    bind(&mut wire, 1, callosum(), Some("fed-phone:synthetic-fp")).await;
    let reply = call(&mut wire, 1, claude_params()).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert!(empty.server.redeems().is_empty());
    let mut body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["result"]["outcome"], "nothing_to_reset");
    assert_eq!(body["result"]["causes"][0]["code"], "no_reset_left");
    assert_eq!(body["result"]["causes"][0]["started"], "no");
    assert!(
        chrono::DateTime::parse_from_rfc3339(body["result"]["redeemed_at"].as_str().unwrap())
            .is_ok()
    );
    body["result"]["redeemed_at"] = json!(RESOLVED_AT);
    files.push((
        "nothing-to-reset.json".into(),
        serde_json::to_vec(&body).unwrap(),
    ));
    wire.stop().await;
    wire.finish().await;

    // The bus library test produces these through the real publisher queue.
    let directory =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/quota-wire-v7");
    for name in ["bus-failed.json", "bus-stale.json"] {
        files.push((
            name.into(),
            std::fs::read(directory.join(name)).expect("generate the bus samples first"),
        ));
    }

    // Other programs pin the original bytes. Compare live health without the
    // settings metrics and use the pinned bytes when checking checksums.
    for (name, generated) in health_vectors().await {
        let committed = std::fs::read(directory.join(&name)).unwrap();
        let without_quota_config = |bytes: &[u8]| {
            let mut body: Value = serde_json::from_slice(bytes).unwrap();
            body["metrics"]
                .as_object_mut()
                .unwrap()
                .remove("quotaConfig");
            body
        };
        assert_eq!(
            without_quota_config(&generated),
            without_quota_config(&committed),
            "{name}"
        );
        files.push((name, committed));
    }
    assert_committed_vectors(
        "quota-wire-v7",
        with_checksums(files),
        "committed_quota_wire_v7_vectors_match",
    );
}

async fn health_vectors() -> Vec<(String, Vec<u8>)> {
    async fn health(registry: Registry) -> HealthAnswer {
        let response = crate::health_cause_tests::health_check_response(
            &Arc::new(registry),
            &ServeCounters::default(),
        )
        .await;
        let mut answer: HealthAnswer = serde_json::from_slice(&response).unwrap();
        let metrics = answer.report_mut().metrics.as_mut().unwrap();
        assert_eq!(metrics["buildCommit"], BUILD_COMMIT);
        metrics["buildCommit"] = json!("synthetic-build");
        metrics["connectionsInspected"] = json!(false);
        metrics["vaultAuthFailuresReported"] = json!(0);
        answer
    }

    let ok = health(Registry::new(vec![])).await;
    assert_eq!(ok.report().status, HealthStatus::Ok);
    assert!(ok.causes().is_none());

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("insula.jsonc");
    std::fs::write(&path, "{").unwrap();
    let armed = serde_json::from_value(json!({"codex": {"auto_use_resets": 3600}})).unwrap();
    let live = LiveQuotaConfig::new(armed).with_user_file(user_file_check(path));
    let mut registry = Registry::new(vec![]).with_live_config_for_test(live);
    registry.install_locked_vault_for_test();
    let locked = health(registry).await;
    assert_eq!(locked.report().status, HealthStatus::Degraded);
    let codes: Vec<_> = locked
        .causes()
        .unwrap()
        .iter()
        .map(|cause| cause.code.as_str())
        .collect();
    assert_eq!(codes, ["vault_locked", "resets_held_back"]);

    vec![
        (
            "health-vault-locked.json".into(),
            serde_json::to_vec(&locked).unwrap(),
        ),
        ("health-ok.json".into(), serde_json::to_vec(&ok).unwrap()),
    ]
}

fn assert_reset_cause(frame: &Frame, outer: &str, code: &str, started: &str) {
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], outer);
    assert_eq!(body["detail"]["causes"][0]["code"], code);
    assert_eq!(body["detail"]["causes"][0]["started"], started);
}
