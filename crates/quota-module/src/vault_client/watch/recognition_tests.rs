use super::*;
use crate::vault_client::tests::{accept_authenticated, loopback_listener, LoopbackDir};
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
}

impl Access {
    fn list(self) -> Value {
        let row = |id, kind| json!({"id":id,"type":kind,"record_version":1,"state":"active"});
        let manual = json!({"selector_kind":"exact","selector":FIRST,"operation":"read"});
        let (grants, rows) = match self {
            Self::None => return not_found(),
            Self::Manual => (vec![manual], vec![row(FIRST, "apikey:openrouter")]),
            Self::Declared(n) => (
                DECLARED_CATEGORIES[..n].iter().map(|category| {
                    json!({"selector_kind":"category","selector":category,"operation":"read"})
                }).collect(),
                vec![row(FIRST, "apikey:openrouter"), row(SECOND, "copilot:github")],
            ),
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
                            (FrameType::Response, not_found())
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
    let Some(ScopedInventory::Unrecognised(Some(snapshot))) = stub.turn().await else {
        panic!("a new connection with only manual access must be short after the grace");
    };
    assert_eq!(snapshot.rows.len(), 1);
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
    elapse(Duration::from_secs(9)).await;
    assert_eq!(stub.turn().await, None);
    elapse(Duration::from_secs(1)).await;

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
