use super::*;
use crate::vault_client::tests::{accept_authenticated, loopback_listener, LoopbackDir};
use quota_core::credential_source::get_vault_credential;
use quota_core::model::{RateWindow, Usage};
use quota_core::provider::{
    AccountObservation, CredentialHandle, FetchAttempt, HandlesError, UsageProvider,
};
use quota_core::vault_handles::VaultHandleLoader;
use quota_core::Registry;
use serde_json::json;

const FIRST: &str = "apikey:openrouter:first";
const SECOND: &str = "copilot:github:second";
const HELD: &str = "apikey:openrouter:held";

fn not_found() -> Value {
    json!({"result":{"error":{"class":"permanent","code":"not_found"}}})
}

#[derive(Clone, Copy)]
enum Access {
    None,
    Manual,
    Declared(usize),
    DeclaredWithoutFirst(usize),
}

impl Access {
    fn list(self) -> Value {
        let row = |id, kind, account| json!({"id":id,"type":kind,"record_version":1,"state":"active","account_id":account});
        let manual = json!({"selector_kind":"exact","selector":FIRST,"operation":"read"});
        let (grants, rows) = match self {
            Self::None => return not_found(),
            Self::Manual => (vec![manual], vec![row(FIRST, "apikey:openrouter", "first")]),
            Self::Declared(n) | Self::DeclaredWithoutFirst(n) => {
                let grants = DECLARED_CATEGORIES[..n].iter().map(|category| {
                    json!({"selector_kind":"category","selector":category,"operation":"read"})
                }).collect();
                let mut rows = Vec::new();
                if matches!(self, Self::Declared(_)) {
                    rows.push(row(FIRST, "apikey:openrouter", "first"));
                }
                rows.push(row(SECOND, "copilot:github", "second"));
                (grants, rows)
            }
        };
        json!({"result":{"view":"visible","grants":grants.len(),"grant_tuples":grants,"credentials":rows}})
    }
}

struct Stub {
    client: Arc<VaultClient>,
    routes: Arc<Mutex<Vec<usize>>>,
    watches: Arc<Mutex<Vec<usize>>>,
    gets: Arc<Mutex<Vec<usize>>>,
    reports: Arc<AtomicU64>,
    pending: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
    _dir: LoopbackDir,
}

impl Stub {
    async fn new(policy: Vec<Access>) -> Self {
        Self::with_readable_first(policy, &[]).await
    }

    async fn with_readable_first(policy: Vec<Access>, readable: &'static [usize]) -> Self {
        let (listener, path, key, daemon, dir) = loopback_listener("vault-judgement").await;
        let routes = Arc::new(Mutex::new(Vec::new()));
        let watches = Arc::new(Mutex::new(Vec::new()));
        let gets = Arc::new(Mutex::new(Vec::new()));
        let reports = Arc::new(AtomicU64::new(0));
        let pending = Arc::new(Notify::new());
        let (seen_routes, seen_watches, seen_gets, seen_reports, saw_pending) = (
            routes.clone(),
            watches.clone(),
            gets.clone(),
            reports.clone(),
            pending.clone(),
        );
        let task = tokio::spawn(async move {
            for connection in 0.. {
                let mut socket = accept_authenticated(&listener, &key, &daemon).await;
                // This policy is fixed once per accepted socket, even if the
                // client sends a second route.open on the socket.
                let list = policy
                    .get(connection)
                    .unwrap_or_else(|| policy.last().unwrap())
                    .list();
                while let Some(frame) = read_frame(&mut socket).await.unwrap() {
                    if frame.header.ty == FrameType::Cancel {
                        continue;
                    }
                    let body: Value = serde_json::from_slice(&frame.body).unwrap();
                    let (ty, response) = match body["method"]
                        .as_str()
                        .or_else(|| body["op"].as_str())
                        .unwrap()
                    {
                        "route.open" => {
                            seen_routes.lock().unwrap().push(connection);
                            (
                                FrameType::Response,
                                json!({"route_channel":4,"route_epoch":5}),
                            )
                        }
                        "auth.watch_scoped" => {
                            seen_watches.lock().unwrap().push(connection);
                            (
                                FrameType::StreamData,
                                json!({"kind":"changed","epoch":"test","seq":1,"view":"visible","keys":"no-keys"}),
                            )
                        }
                        "credential.list_scoped" => (FrameType::Response, list.clone()),
                        "credential.get_scoped" | "credential.copilot_usage" => {
                            seen_gets.lock().unwrap().push(connection);
                            if body["params"]["credential_id"] == HELD && connection == 0 {
                                saw_pending.notify_one();
                                continue;
                            }
                            let result = if body["params"]["credential_id"] == FIRST
                                && readable.contains(&connection)
                            {
                                json!({"result":{"payload":[116],"record_version":1,"account_id":"first"}})
                            } else {
                                not_found()
                            };
                            (FrameType::Response, result)
                        }
                        "credential.report_auth_failure" => {
                            seen_reports.fetch_add(1, Ordering::Relaxed);
                            (FrameType::Response, json!({"result":{}}))
                        }
                        method => panic!("unexpected method {method}"),
                    };
                    let response = Frame::build(
                        ty,
                        Flags::new(false, Priority::Interactive, false),
                        frame.header.channel,
                        frame.header.epoch,
                        frame.header.corr,
                        serde_json::to_vec(&response).unwrap(),
                    )
                    .unwrap();
                    write_frame(&mut socket, &response).await.unwrap();
                }
            }
        });
        Self {
            client: Arc::new(VaultClient::new(path).waiting_for_declared_permissions()),
            routes,
            watches,
            gets,
            reports,
            pending,
            task,
            _dir: dir,
        }
    }

    async fn turn(&self) -> Option<ScopedInventory> {
        self.client
            .refresh_inventory(false)
            .await
            .transpose()
            .unwrap()
    }

    fn routes(&self) -> Vec<usize> {
        self.routes.lock().unwrap().clone()
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn elapse(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}

fn assert_full(inventory: Option<ScopedInventory>) {
    let Some(ScopedInventory::Recognised(snapshot)) = inventory else {
        panic!("expected a recognised list, got {inventory:?}");
    };
    assert_eq!(
        snapshot
            .rows
            .iter()
            .map(|row| row.credential_id.as_str())
            .collect::<Vec<_>>(),
        [FIRST, SECOND]
    );
}

#[tokio::test]
async fn short_or_refused_start_rejudges_on_a_new_connection_and_reopens_the_watch() {
    for first in [Access::Manual, Access::None] {
        let stub = Stub::new(vec![first, Access::Declared(3)]).await;
        assert_eq!(stub.turn().await, Some(ScopedInventory::Unrecognised(None)));
        assert_eq!(stub.client.vault_list_watch(), "polling");
        assert_eq!(stub.routes(), [0]);
        assert_eq!(stub.turn().await, None);

        elapse(Duration::from_secs(2)).await;
        assert_full(stub.turn().await);
        assert_eq!(stub.routes(), [0, 1]);
        assert_eq!(*stub.watches.lock().unwrap(), [0]);
        assert_full(stub.turn().await);
        assert_eq!(*stub.watches.lock().unwrap(), [0, 1]);
        assert_eq!(stub.client.vault_list_watch(), "watching");
        assert_eq!(stub.client.state.warnings.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn watch_asks_again_soon_while_the_module_is_not_recognised() {
    let stub = Stub::new(vec![Access::Manual]).await;
    assert_eq!(stub.turn().await, Some(ScopedInventory::Unrecognised(None)));
    assert!(stub.turn().await.is_none(), "not on every scheduler turn");
    assert_eq!(stub.client.vault_list_reads(), 1);

    // Discard the first watch notice's wake. The recognition timer must wake
    // discovery without another watch notice or an ordinary scheduler turn.
    while tokio::time::timeout(Duration::from_millis(1), stub.client.scoped_changed())
        .await
        .is_ok()
    {}
    let woken = async {
        loop {
            stub.client.scoped_changed().await;
            if let Some(result) = stub.turn().await {
                return result;
            }
        }
    };
    elapse(Duration::from_secs(2)).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), woken)
            .await
            .unwrap(),
        ScopedInventory::Unrecognised(None),
    );
    assert_eq!(stub.client.vault_list_reads(), 2);

    elapse(RECOGNITION_GRACE).await;
    assert!(matches!(
        stub.turn().await,
        Some(ScopedInventory::Unrecognised(Some(_)))
    ));
}

#[tokio::test]
async fn a_full_list_does_not_make_later_route_judgements_sticky() {
    let stub = Stub::new(vec![
        Access::Declared(3),
        Access::Manual,
        Access::Declared(2),
    ])
    .await;
    assert_full(stub.turn().await);
    elapse(Duration::from_secs(21)).await;
    stub.client.state.invalidate_current_connection().await;
    assert_eq!(stub.turn().await, Some(ScopedInventory::Unrecognised(None)));
    assert_eq!(
        stub.client.get_scoped(SECOND, 0).await,
        Err(VaultGetError::Unreachable)
    );
    assert_eq!(
        stub.client.copilot_usage(SECOND).await,
        Err(CopilotUsageError::Vault(VaultGetError::Unreachable))
    );
    assert_eq!(
        stub.client
            .get_scoped("apikey:openrouter:never-listed", 0)
            .await,
        Err(VaultGetError::NotFound)
    );
    elapse(Duration::from_secs(1)).await;
    assert_eq!(stub.turn().await, None);
    elapse(RECOGNITION_GRACE).await;

    // Taking away one declared category after the grace is not a recognition gap.
    assert_full(stub.turn().await);
    assert_eq!(
        stub.client.get_scoped(SECOND, 0).await,
        Err(VaultGetError::NotFound)
    );
    assert_eq!(
        stub.client.copilot_usage(SECOND).await,
        Err(CopilotUsageError::Vault(VaultGetError::NotFound))
    );
    assert_eq!(stub.routes(), [0, 1, 2]);
    assert_eq!(stub.reports.load(Ordering::Relaxed), 0);
}

struct PollSource {
    client: Arc<VaultClient>,
    skip_list: AtomicBool,
}

#[async_trait]
impl CredentialSource for PollSource {
    async fn get_scoped(&self, id: &str, ttl: u64) -> Result<VaultCredential, VaultGetError> {
        self.client.get_scoped(id, ttl).await
    }

    async fn refresh_inventory(
        &self,
        slept: bool,
    ) -> Option<Result<ScopedInventory, VaultGetError>> {
        if self.skip_list.load(Ordering::Relaxed) {
            return None;
        }
        self.client.refresh_inventory(slept).await
    }
}

struct PollProvider {
    loader: Arc<VaultHandleLoader>,
    source: Arc<dyn CredentialSource>,
}

#[async_trait]
impl UsageProvider for PollProvider {
    fn name(&self) -> &str {
        "openrouter"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.loader.openrouter_handles()
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let credential = match get_vault_credential(&self.source, handle, 0).await {
            Ok(credential) => credential,
            Err(error) => return FetchAttempt::unverified_vault_failure(error),
        };
        FetchAttempt::success(
            Some(AccountObservation::new(
                credential.account_id.clone(),
                Some(credential.record_version),
            )),
            "vault",
            Usage {
                primary: Some(RateWindow {
                    window_kind: None,
                    used_percent: 42.0,
                    raw_used_percent: None,
                    resets_at: None,
                    window_minutes: Some(300),
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: None,
                }),
                ..Usage::default()
            },
        )
    }
}

fn registry(stub: &Stub) -> (Registry, Arc<PollSource>) {
    let source = Arc::new(PollSource {
        client: stub.client.clone(),
        skip_list: AtomicBool::new(false),
    });
    let loader = Arc::new(VaultHandleLoader::default());
    let mut registry = Registry::new(vec![Box::new(PollProvider {
        loader: loader.clone(),
        source: source.clone(),
    })]);
    registry.attach_vault_for_test(loader, source.clone());
    (registry, source)
}

async fn tick(registry: &Registry) {
    registry.refresh_tick(&CancellationToken::new()).await;
}

#[tokio::test]
async fn a_poll_before_the_first_list_on_a_new_connection_keeps_the_account_stale() {
    for (next, removes_first) in [
        (Access::Declared(3), false),
        (Access::DeclaredWithoutFirst(3), true),
    ] {
        let stub = Stub::with_readable_first(vec![Access::Declared(3), next], &[0]).await;
        let (registry, source) = registry(&stub);
        tick(&registry).await;
        let before = registry.usage_snapshot(None).await;
        assert_eq!(before.entries.len(), 1);
        assert_eq!(before.complete_providers, ["openrouter"]);
        assert_eq!(stub.client.vault_list_reads(), 1);

        elapse(Duration::from_secs(3600)).await;
        stub.client.state.invalidate_current_connection().await;
        source.skip_list.store(true, Ordering::Relaxed);
        tick(&registry).await;
        assert_eq!(stub.routes(), [0, 1]);
        assert_eq!(
            stub.client.vault_list_reads(),
            1,
            "the poll reached the new route before any list"
        );
        let held = registry.usage_snapshot(None).await;
        assert_eq!(held.entries.len(), 1);
        let (old, stale) = (&before.entries[0], &held.entries[0]);
        assert_eq!(stale.account.as_deref(), Some("first"));
        assert_eq!(stale.fetched_at, old.fetched_at);
        assert_eq!(
            stale
                .usage
                .as_ref()
                .unwrap()
                .primary
                .as_ref()
                .unwrap()
                .used_percent,
            42.0
        );
        assert!(stale.stale.is_some());
        assert_eq!(registry.slot_store().lock().unwrap().snapshot().len(), 1);
        assert_eq!(
            stub.client.copilot_usage(SECOND).await,
            Err(CopilotUsageError::Vault(VaultGetError::Unreachable))
        );

        source.skip_list.store(false, Ordering::Relaxed);
        tick(&registry).await;
        assert_eq!(stub.client.vault_list_reads(), 2);
        if removes_first {
            let after = registry.usage_snapshot(None).await;
            assert!(after.entries.is_empty());
            assert_eq!(after.complete_providers, ["openrouter"]);
        } else {
            assert_eq!(
                stub.client.get_scoped(FIRST, 0).await,
                Err(VaultGetError::NotFound)
            );
            assert_eq!(
                stub.client.copilot_usage(SECOND).await,
                Err(CopilotUsageError::Vault(VaultGetError::NotFound))
            );
        }
    }
}

#[tokio::test]
async fn a_late_reconnect_waits_for_the_previous_categories_without_losing_accounts() {
    let stub = Stub::with_readable_first(
        vec![
            Access::Declared(3),
            Access::DeclaredWithoutFirst(1),
            Access::Declared(3),
        ],
        &[0, 2],
    )
    .await;
    let (registry, _) = registry(&stub);
    tick(&registry).await;
    assert_eq!(
        registry.usage_snapshot(None).await.complete_providers,
        ["openrouter"]
    );
    elapse(Duration::from_secs(3600)).await;
    stub.client.state.invalidate_current_connection().await;

    tick(&registry).await;
    let held = registry.usage_snapshot(None).await;
    assert_eq!(held.entries[0].account.as_deref(), Some("first"));
    assert!(held.complete_providers.is_empty());
    assert!(held.entries[0].stale.is_some());
    elapse(RECOGNITION_RETRY).await;
    tick(&registry).await;
    let recovered = registry.usage_snapshot(None).await;
    assert_eq!(recovered.complete_providers, ["openrouter"]);
    assert_eq!(recovered.entries[0].account.as_deref(), Some("first"));
    assert!(recovered.entries[0].stale.is_none());
    assert_eq!(stub.routes(), [0, 1, 2]);
}

#[tokio::test]
async fn reconnect_grace_expires_even_when_the_vault_only_restores_one_category() {
    let stub = Stub::new(vec![Access::Declared(3), Access::Declared(1)]).await;
    assert_full(stub.turn().await);
    elapse(Duration::from_secs(3600)).await;
    stub.client.state.invalidate_current_connection().await;
    assert_eq!(stub.turn().await, Some(ScopedInventory::Unrecognised(None)));

    // A replacement during a recognition retry is still part of the same grace.
    for _ in 1..10 {
        elapse(RECOGNITION_RETRY).await;
        assert_eq!(stub.turn().await, Some(ScopedInventory::Unrecognised(None)));
    }
    elapse(RECOGNITION_RETRY).await;
    assert_full(stub.turn().await);
    assert_eq!(stub.routes(), (0..12).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_previously_removed_category_is_not_required_on_reconnect() {
    let stub = Stub::new(vec![Access::Declared(2)]).await;
    assert_eq!(stub.turn().await, Some(ScopedInventory::Unrecognised(None)));
    elapse(RECOGNITION_GRACE).await;
    assert_full(stub.turn().await);
    elapse(Duration::from_secs(3600)).await;
    stub.client.state.invalidate_current_connection().await;
    assert_full(stub.turn().await);
    assert_eq!(stub.routes(), [0, 1, 2]);
}

#[tokio::test]
async fn reopening_only_the_route_does_not_inherit_recognition_from_the_old_route() {
    let stub = Stub::new(vec![Access::Declared(3)]).await;
    assert_full(stub.turn().await);
    assert_eq!(
        stub.client.copilot_usage(SECOND).await,
        Err(CopilotUsageError::Vault(VaultGetError::NotFound)),
    );

    let connection = stub.client.state.connection().await.unwrap();
    let route = stub.client.state.route(&connection).await.unwrap();
    stub.client.state.invalidate_route(route).await;
    assert_eq!(
        stub.client.copilot_usage(SECOND).await,
        Err(CopilotUsageError::Vault(VaultGetError::Unreachable)),
    );
    assert_eq!(stub.routes(), [0, 0]);
    assert_full(stub.turn().await);
    assert_eq!(
        stub.client.copilot_usage(SECOND).await,
        Err(CopilotUsageError::Vault(VaultGetError::NotFound)),
    );
}

#[tokio::test]
async fn rejudging_fails_an_in_flight_read_without_replaying_or_reporting_it() {
    let stub = Stub::new(vec![Access::Manual, Access::Declared(3)]).await;
    assert_eq!(stub.turn().await, Some(ScopedInventory::Unrecognised(None)));
    let client = stub.client.clone();
    let reading = tokio::spawn(async move { client.get_scoped(HELD, 0).await });
    tokio::time::timeout(Duration::from_secs(2), stub.pending.notified())
        .await
        .unwrap();
    assert!(!reading.is_finished());

    elapse(Duration::from_secs(2)).await;
    assert_full(stub.turn().await);
    assert_eq!(reading.await.unwrap(), Err(VaultGetError::Unreachable));
    assert_eq!(*stub.gets.lock().unwrap(), [0]);
    assert_eq!(stub.reports.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn a_manual_build_gets_only_the_paced_rejudgements_and_one_warning() {
    let stub = Stub::new(vec![Access::Manual]).await;
    assert_eq!(stub.turn().await, Some(ScopedInventory::Unrecognised(None)));
    // Advance only the test clock between real TCP exchanges. Check every
    // intervening turn, not just the turns when a retry ought to be due.
    let retry_times = (2..=20)
        .step_by(2)
        .chain([30, 60])
        .chain((120..=600).step_by(60))
        .collect::<Vec<_>>();
    for second in 1..=600 {
        elapse(Duration::from_secs(1)).await;
        let result = stub.turn().await;
        if retry_times.contains(&second) {
            if second < 20 {
                assert_eq!(
                    result,
                    Some(ScopedInventory::Unrecognised(None)),
                    "{second}s"
                );
            } else {
                let Some(ScopedInventory::Unrecognised(Some(snapshot))) = result else {
                    panic!("expected a readable, short list at {second}s, got {result:?}");
                };
                assert_eq!(snapshot.rows[0].credential_id, FIRST);
            }
        } else {
            assert_eq!(result, None, "no new list expected at {second}s");
        }
    }
    assert_eq!(stub.routes(), (0..22).collect::<Vec<_>>());
    assert_eq!(stub.client.vault_list_reads(), 22);
    assert_eq!(*stub.watches.lock().unwrap(), [0]);
    assert_eq!(stub.client.state.warnings.lock().unwrap().len(), 1);
    assert_eq!(
        stub.client.get_scoped(FIRST, 0).await,
        Err(VaultGetError::NotFound)
    );
}
