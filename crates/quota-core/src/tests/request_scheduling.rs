use super::renewing_vault::{renewing_handle, RenewingVault};
use super::*;

struct PacedProvider {
    name: &'static str,
    latency: Duration,
    starts: Arc<Mutex<HashMap<CredentialHandle, usize>>>,
    vault: Option<Arc<RenewingVault>>,
}

#[async_trait]
impl UsageProvider for PacedProvider {
    fn name(&self) -> &str {
        self.name
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![handle("alpha"), self.second_handle()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        *self
            .starts
            .lock()
            .unwrap()
            .entry(handle.clone())
            .or_default() += 1;
        if let Some(vault) = self.vault.as_ref().filter(|_| handle.is_vault()) {
            let credential = vault
                .get_scoped(handle.stable_id(), credential_source::VAULT_READ_MIN_TTL_MS)
                .await
                .unwrap();
            credential_source::note_vault_read(handle, Ok(Some(credential.record_version)));
        }
        tokio::time::sleep(self.latency).await;
        FetchAttempt::success(None, "test", Usage::default())
    }
}

impl PacedProvider {
    fn second_handle(&self) -> CredentialHandle {
        if self.vault.is_some() {
            renewing_handle()
        } else {
            handle("beta")
        }
    }
}

#[tokio::test(start_paused = true)]
async fn request_cadence_over_one_hour() {
    let mut providers: Vec<Box<dyn UsageProvider>> = Vec::new();
    let mut counters = Vec::new();
    let vault = Arc::new(RenewingVault::new(Duration::from_secs(10 * 60)));
    for (name, latency, count) in [
        ("codex", 2, 59),
        ("claude", 3, 20),
        ("claude-console", 4, 4),
    ] {
        let starts = Arc::new(Mutex::new(HashMap::new()));
        let provider = PacedProvider {
            name,
            latency: Duration::from_secs(latency),
            starts: Arc::clone(&starts),
            vault: (name == "claude").then(|| Arc::clone(&vault)),
        };
        counters.push((name, starts, count, provider.second_handle()));
        providers.push(Box::new(provider));
    }
    let registry = scoped_registry(providers, Arc::default(), vault.clone());
    let cancel = CancellationToken::new();
    let refresher = registry.refresh_loop(cancel.clone());
    let hour = async {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        cancel.cancel();
    };
    tokio::join!(refresher, hour);
    assert_eq!(vault.renewals(), 5);
    for (name, starts, count, second) in counters {
        let counts = starts.lock().unwrap();
        assert_eq!(
            *counts,
            HashMap::from([(handle("alpha"), count), (second, count)]),
            "{name}"
        );
    }
}

#[derive(Clone, Copy)]
enum Reply {
    After(Duration),
    Held,
    Panic,
}

#[derive(Default)]
struct Work {
    turns: AtomicUsize,
    running: AtomicUsize,
    peak: AtomicUsize,
    starts: Mutex<Vec<(String, Instant)>>,
}

impl Work {
    fn count(&self, name: &str) -> usize {
        self.starts
            .lock()
            .unwrap()
            .iter()
            .filter(|(provider, _)| provider == name)
            .count()
    }
}

struct Busy<'a>(&'a Work);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Worker {
    name: String,
    reply: Reply,
    work: Arc<Work>,
    counts_turns: bool,
    present: Arc<AtomicBool>,
}

impl Worker {
    fn new(name: &str, reply: Reply, work: &Arc<Work>) -> Self {
        Self {
            name: name.into(),
            reply,
            work: Arc::clone(work),
            counts_turns: false,
            present: Arc::new(AtomicBool::new(true)),
        }
    }
}

#[async_trait]
impl UsageProvider for Worker {
    fn name(&self) -> &str {
        &self.name
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.counts_turns {
            self.work.turns.fetch_add(1, Ordering::SeqCst);
        }
        Ok(self
            .present
            .load(Ordering::SeqCst)
            .then(CredentialHandle::implicit)
            .into_iter()
            .collect())
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        let running = self.work.running.fetch_add(1, Ordering::SeqCst) + 1;
        let _busy = Busy(&self.work);
        self.work.peak.fetch_max(running, Ordering::SeqCst);
        self.work
            .starts
            .lock()
            .unwrap()
            .push((self.name.clone(), scheduler_now()));
        match self.reply {
            Reply::After(delay) => tokio::time::sleep(delay).await,
            Reply::Held => std::future::pending().await,
            Reply::Panic => panic!("provider task panics"),
        }
        FetchAttempt::success(None, "test", Usage::default())
    }
}

fn start_loop(registry: &Arc<Registry>) -> (CancellationToken, tokio::task::JoinHandle<()>) {
    let cancel = registry.request_shutdown_token();
    let refresher = tokio::spawn({
        let (registry, cancel) = (Arc::clone(registry), cancel.clone());
        async move { registry.refresh_loop(cancel).await }
    });
    (cancel, refresher)
}

#[tokio::test(start_paused = true)]
async fn twenty_quick_providers_finish_before_the_slow_one_without_another_turn() {
    let work = Arc::new(Work::default());
    let mut slow = Worker::new("slow", Reply::After(Duration::from_secs(34)), &work);
    slow.counts_turns = true;
    let mut providers: Vec<Box<dyn UsageProvider>> = vec![Box::new(slow)];
    for i in 0..20 {
        providers.push(Box::new(Worker::new(
            &format!("quick-{i}"),
            Reply::After(Duration::from_secs(1)),
            &work,
        )));
    }
    let registry = Arc::new(Registry::new(providers));
    let (cancel, refresher) = start_loop(&registry);

    tokio::time::sleep(Duration::from_secs(4)).await;
    let entries = registry.get_usage(None).await;
    assert_eq!(entries.len(), 20);
    assert!(entries
        .iter()
        .all(|entry| entry.provider.starts_with("quick-")));
    assert_eq!(work.running.load(Ordering::SeqCst), 1);
    assert_eq!(work.peak.load(Ordering::SeqCst), 8);
    assert_eq!(work.turns.load(Ordering::SeqCst), 1);

    cancel.cancel();
    refresher.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_quick_providers_next_poll_starts_on_time_during_a_slow_poll() {
    let work = Arc::new(Work::default());
    let slow = Worker::new("slow", Reply::After(Duration::from_secs(34)), &work);
    slow.present.store(false, Ordering::SeqCst);
    let present = Arc::clone(&slow.present);
    let quick = Worker::new("quick", Reply::After(Duration::from_secs(1)), &work);
    let registry = Arc::new(Registry::new(vec![Box::new(slow), Box::new(quick)]));
    let (cancel, refresher) = start_loop(&registry);

    tokio::time::sleep(Duration::from_secs(50)).await;
    let due = slot(&registry, "quick", "implicit-local").next_due_at;
    present.store(true, Ordering::SeqCst);
    registry.saved_resets.want_turn();
    tokio::time::sleep(Duration::from_secs(13)).await;
    let starts = work.starts.lock().unwrap().clone();
    assert_eq!(
        starts
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["quick", "slow", "quick"]
    );
    assert!(starts[2].1 >= due && starts[2].1 <= due + Duration::from_millis(5));
    assert!(registry
        .get_usage(None)
        .await
        .iter()
        .all(|entry| entry.provider != "slow"));
    assert!(
        slot(&registry, "quick", "implicit-local")
            .last_success_at
            .unwrap()
            > due
    );

    cancel.cancel();
    refresher.await.unwrap();
}

fn stuck_workers(n: usize, work: &Arc<Work>) -> Vec<Box<dyn UsageProvider>> {
    (0..n)
        .map(|index| {
            let mut worker = Worker::new(&format!("stuck-{index}"), Reply::Held, work);
            worker.counts_turns = index == 0;
            Box::new(worker) as Box<dyn UsageProvider>
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_panicking_request_gives_its_place_back() {
    let work = Arc::new(Work::default());
    let mut providers = stuck_workers(7, &work);
    providers.push(Box::new(Worker::new("panics", Reply::Panic, &work)));
    providers.push(Box::new(Worker::new(
        "next",
        Reply::After(Duration::ZERO),
        &work,
    )));
    let registry = Arc::new(Registry::new(providers));
    let (cancel, refresher) = start_loop(&registry);

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(work.running.load(Ordering::SeqCst), 7);
    assert_eq!(work.count("next"), 1);
    assert_eq!(
        slot(&registry, "panics", "implicit-local").error_class,
        Some("internal_error")
    );

    cancel.cancel();
    refresher.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_request_cut_off_at_its_deadline_gives_its_place_back() {
    let work = Arc::new(Work::default());
    let short = Worker::new("short", Reply::Held, &work);
    let mut enabled = Vec::new();
    let mut stuck: Vec<Box<dyn UsageProvider>> = (0..7)
        .map(|index| {
            let worker = Worker::new(&format!("stuck-{index}"), Reply::Held, &work);
            worker.present.store(false, Ordering::SeqCst);
            enabled.push(Arc::clone(&worker.present));
            Box::new(worker) as Box<dyn UsageProvider>
        })
        .collect();
    let last = Worker::new("next", Reply::After(Duration::ZERO), &work);
    let present = Arc::clone(&last.present);
    present.store(false, Ordering::SeqCst);
    stuck.push(Box::new(last));
    stuck.insert(0, Box::new(short));
    let registry = Arc::new(Registry::new(stuck));
    let first = tokio::spawn({
        let registry = Arc::clone(&registry);
        async move {
            registry
                .refresh_tick_with_deadline(&CancellationToken::new(), Duration::from_secs(2))
                .await;
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    for present in enabled {
        present.store(true, Ordering::SeqCst);
    }
    present.store(true, Ordering::SeqCst);
    let (cancel, refresher) = start_loop(&registry);

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(work.count("next"), 0);
    first.await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(work.count("next"), 1);
    assert_eq!(work.running.load(Ordering::SeqCst), 7);
    assert!(slot(&registry, "short", "implicit-local")
        .last_failure_message
        .unwrap()
        .contains("2000ms deadline"));

    cancel.cancel();
    refresher.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn full_places_keep_the_heartbeat_without_spinning_and_end_cleanly() {
    let work = Arc::new(Work::default());
    let mut providers = stuck_workers(8, &work);
    providers.push(Box::new(Worker::new(
        "due",
        Reply::After(Duration::ZERO),
        &work,
    )));
    let registry = Arc::new(Registry::new(providers));
    let (cancel, refresher) = start_loop(&registry);

    // At least three discovery intervals elapse while no request completes.
    // Failing on the fifth turn also bounds this test if the loop starts spinning.
    let mut elapsed = Duration::ZERO;
    for _ in 0..16 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        elapsed += Duration::from_secs(1);
        let turns = work.turns.load(Ordering::SeqCst);
        assert!(
            turns <= 1 + elapsed.as_secs() as usize / 5,
            "{turns} turns in {elapsed:?}"
        );
    }
    assert_eq!(work.turns.load(Ordering::SeqCst), 4);
    assert_eq!(work.running.load(Ordering::SeqCst), 8);
    assert_eq!(work.count("due"), 0);

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(1), refresher)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(work.running.load(Ordering::SeqCst), 0);
    assert!(registry.get_usage(None).await.is_empty());
}
