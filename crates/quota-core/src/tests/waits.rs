//! When an account is polled earlier than its normal pace, and when it isn't.

use super::*;
use crate::provider::RateLimited;

type Answer = Box<dyn Fn() -> FetchAttempt + Send + Sync>;

/// Counts its fetches and answers as the test says.
struct Answering {
    name: &'static str,
    fetches: Arc<Mutex<HashMap<&'static str, usize>>>,
    answer: Answer,
}

#[async_trait]
impl UsageProvider for Answering {
    fn name(&self) -> &str {
        self.name
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        *self.fetches.lock().unwrap().entry(self.name).or_default() += 1;
        (self.answer)()
    }
}

fn worked() -> FetchAttempt {
    FetchAttempt::success(observed(Some("acct-1")), "api", Usage::default())
}

fn failed(status: u16) -> FetchAttempt {
    let error = FetchError::ProviderStatus(status, String::new());
    FetchAttempt::failure(observed(Some("acct-1")), None, error)
}

/// The next turn sees that the wall clock moved this much further than the
/// steady one since the turn before. The test moves the earlier turn instead of
/// the clock.
fn shift_wall_clock(registry: &Registry, by: chrono::Duration) {
    let mut last = registry.last_turn.lock().unwrap();
    last.as_mut().expect("a turn ran").wall -= by;
}

/// The steady clock stands still while the computer sleeps, so without this a
/// healthy account waited out a deadline that had long passed.
#[tokio::test(start_paused = true)]
async fn after_a_sleep_each_healthy_account_is_polled_once() {
    let fetches = Arc::new(Mutex::new(HashMap::new()));
    let told_to_wait = || {
        failed(429).with_rate_limited(Some(RateLimited {
            retry_after_secs: Some(600),
        }))
    };
    let answers: [(&'static str, Answer); 5] = [
        ("codex", Box::new(worked)),
        ("claude", Box::new(told_to_wait)),
        ("kilo", Box::new(|| failed(503))),
        ("openai-platform", Box::new(worked)),
        ("claude-console", Box::new(worked)),
    ];
    let mut providers: Vec<Box<dyn UsageProvider>> = Vec::new();
    for (name, answer) in answers {
        providers.push(Box::new(Answering {
            name,
            fetches: Arc::clone(&fetches),
            answer,
        }));
    }
    let registry = Registry::new(providers);
    let counts = || {
        let fetches = fetches.lock().unwrap();
        let healthy = fetches["codex"];
        let others = ["claude", "kilo", "openai-platform", "claude-console"];
        (healthy, others.map(|name| fetches[name]))
    };
    tick(&registry).await;
    assert_eq!(counts(), (1, [1; 4]));

    tokio::time::advance(Duration::from_secs(10)).await;
    {
        // A model reply from before the sleep must not hold the poll either.
        let mut store = registry.store.lock().unwrap();
        let key = SlotKey::new("codex", CredentialHandle::implicit());
        let mut slot = store.get(&key).unwrap().clone();
        slot.last_call_observation_at = Some(scheduler_now());
        store.publish_if_current(&key, slot.incarnation, slot.attempt_sequence, slot);
    }
    for seconds in [0, 50, -7200] {
        shift_wall_clock(&registry, chrono::Duration::seconds(seconds));
        tick(&registry).await;
        assert_eq!(counts(), (1, [1; 4]), "{seconds} s are no sleep");
    }

    // The network needs a moment after the computer woke.
    shift_wall_clock(&registry, chrono::Duration::hours(2));
    for (seconds, polls) in [(0, 1), (9, 1), (1, 2), (0, 2), (30, 2)] {
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tick(&registry).await;
        let expected = (polls, [1; 4]);
        assert_eq!(counts(), expected, "only the healthy one, and once");
    }
}

/// A vault whose watch reports no change. Only the question after a sleep, which
/// goes through that watch, counts.
#[derive(Default)]
struct QuietVault(AtomicUsize);

#[async_trait]
impl CredentialSource for QuietVault {
    async fn refresh_scoped(&self) -> Option<Result<ScopedSnapshot, VaultGetError>> {
        None
    }

    async fn refresh_scoped_after_sleep(&self) -> Option<Result<ScopedSnapshot, VaultGetError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Some(Ok(scoped_snapshot(1, vec![])))
    }
}

/// After a sleep the vault is asked once before any account is read. An account
/// that is due within the next ten seconds anyway keeps its time.
#[tokio::test(start_paused = true)]
async fn after_a_sleep_the_vault_comes_first_and_no_account_waits_longer() {
    let vault = Arc::new(QuietVault::default());
    let fetches = Arc::new(Mutex::new(HashMap::new()));
    let provider = Answering {
        name: "codex",
        fetches: Arc::clone(&fetches),
        answer: Box::new(worked),
    };
    let registry = scoped_registry(vec![Box::new(provider)], Arc::default(), vault.clone());
    let seen = || {
        let polls = fetches.lock().unwrap()["codex"];
        (vault.0.load(Ordering::SeqCst), polls)
    };
    tick(&registry).await;
    tokio::time::advance(Duration::from_secs(55)).await;
    tick(&registry).await;
    assert_eq!(seen(), (0, 1));

    shift_wall_clock(&registry, chrono::Duration::hours(2));
    tick(&registry).await;
    assert_eq!(seen(), (1, 1));
    tokio::time::advance(Duration::from_secs(5)).await;
    tick(&registry).await;
    assert_eq!(seen(), (1, 2));
}

const CREDENTIAL: &str = "oauth:claude:synthetic";

/// A Claude account whose saved reset brings the five-hour limit back.
#[derive(Clone)]
struct WithReset {
    polls: Arc<AtomicUsize>,
    used: Arc<AtomicBool>,
    fails: Arc<AtomicBool>,
    /// A poll notes its reading, and then waits for this before it answers.
    gate: Arc<Semaphore>,
}

impl WithReset {
    fn new() -> Self {
        Self {
            polls: Arc::default(),
            used: Arc::default(),
            fails: Arc::default(),
            gate: Arc::new(Semaphore::new(1)),
        }
    }

    fn polls(&self) -> usize {
        self.polls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl UsageProvider for WithReset {
    fn name(&self) -> &str {
        "claude"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![CredentialHandle::scoped(CREDENTIAL, "oauth")])
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        let five_hour = if self.used.load(Ordering::SeqCst) {
            0
        } else {
            90
        };
        self.polls.fetch_add(1, Ordering::SeqCst);
        let _open = self.gate.acquire().await.unwrap();
        if self.fails.load(Ordering::SeqCst) {
            return failed(503);
        }
        let usage = serde_json::json!({
            "primary": {"usedPercent": five_hour, "windowMinutes": 300},
            "secondary": {"usedPercent": 40, "windowMinutes": 10080},
        });
        FetchAttempt::success(
            observed(Some("acct-1")),
            "vault",
            serde_json::from_value(usage).unwrap(),
        )
    }

    async fn use_saved_reset(
        &self,
        _: &CredentialHandle,
        _: &str,
        _: Option<&str>,
        _: &str,
        _: Option<&str>,
    ) -> crate::codex_resets::SavedResetResult {
        self.used.store(true, Ordering::SeqCst);
        crate::codex_resets::SavedResetResult {
            result: Ok((ConsumeOutcome::Reset, Utc::now())),
            consume_attempted: true,
            no_reset_left: false,
        }
    }
}

async fn use_reset(registry: &Registry) {
    registry
        .use_saved_reset("claude", "acct-1", None, "request-0001", Some("session"))
        .await
        .unwrap();
}

/// A model reply that names the week only.
fn weekly_reply(registry: &Registry) {
    let reply = serde_json::json!({
        "provider": "claude",
        "credentialId": CREDENTIAL,
        "account": "acct-1",
        "observedAtMs": Utc::now().timestamp_millis() + 1000,
        "headers": {"anthropic-ratelimit-unified-7d-utilization": "0.41"},
    });
    let writer = crate::call_observations::ObservationWriter::Broca;
    let result = registry.observe_calls(writer, vec![reply]);
    assert_eq!(result.accepted, 1, "{result:?}");
}

async fn five_hour_percent(registry: &Registry) -> f64 {
    let rows = registry.get_usage(None).await;
    let usage = rows[0].usage.as_ref().unwrap();
    usage.primary.as_ref().unwrap().used_percent
}

/// The person used a reset, and before the poll a reply reported the week. The
/// restored five-hour limit then stayed invisible for three minutes and more.
#[tokio::test(start_paused = true)]
async fn a_reply_after_a_used_reset_does_not_put_off_the_poll() {
    let account = WithReset::new();
    let registry = Registry::new(vec![Box::new(account.clone())]);
    tick(&registry).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    use_reset(&registry).await;
    weekly_reply(&registry);
    assert_eq!(
        five_hour_percent(&registry).await,
        90.0,
        "only a poll may say that the limit is back"
    );
    tick(&registry).await;
    assert_eq!(account.polls(), 2);
    assert_eq!(five_hour_percent(&registry).await, 0.0);

    // From here on replies hold the poll as always.
    tokio::time::advance(Duration::from_secs(179)).await;
    weekly_reply(&registry);
    tokio::time::advance(Duration::from_secs(2)).await;
    tick(&registry).await;
    assert_eq!(account.polls(), 2);
}

/// The poll that was on its way during the use shows what was before it.
#[tokio::test(start_paused = true)]
async fn a_poll_that_started_before_the_use_is_followed_by_another_one() {
    let account = WithReset::new();
    let registry = Registry::new(vec![Box::new(account.clone())]);
    tick(&registry).await;
    tokio::time::advance(Duration::from_secs(200)).await;
    let closed = account.gate.acquire().await.unwrap();
    tokio::join!(tick(&registry), async {
        while account.polls() < 2 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        use_reset(&registry).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        drop(closed);
    });
    assert_eq!(five_hour_percent(&registry).await, 90.0);
    for _ in 0..2 {
        tick(&registry).await;
        assert_eq!(account.polls(), 3, "at once, and once");
        assert_eq!(five_hour_percent(&registry).await, 0.0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_sleep_during_a_healthy_poll_keeps_one_wake_poll_due() {
    let account = WithReset::new();
    let registry = Registry::new(vec![Box::new(account.clone())]);
    tick(&registry).await;
    tokio::time::advance(refresh::CLAUDE_INTERVAL).await;
    let closed = account.gate.acquire().await.unwrap();
    tokio::join!(tick(&registry), async {
        while account.polls() < 2 {
            tokio::task::yield_now().await;
        }
        shift_wall_clock(&registry, chrono::Duration::hours(2));
        tick(&registry).await;
        assert_eq!(account.polls(), 2);
        tokio::time::advance(refresh::AFTER_SLEEP).await;
        drop(closed);
    });

    for _ in 0..2 {
        tick(&registry).await;
        assert_eq!(account.polls(), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_poll_after_a_used_reset_keeps_its_backoff() {
    let account = WithReset::new();
    let registry = Registry::new(vec![Box::new(account.clone())]);
    tick(&registry).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    use_reset(&registry).await;
    account.fails.store(true, Ordering::SeqCst);
    for seconds in [0, 30, 29] {
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tick(&registry).await;
        assert_eq!(account.polls(), 2);
    }
    account.fails.store(false, Ordering::SeqCst);
    // Also now a reply doesn't stand in for the poll.
    weekly_reply(&registry);
    tokio::time::advance(Duration::from_secs(1)).await;
    tick(&registry).await;
    assert_eq!(account.polls(), 3);
    assert_eq!(five_hour_percent(&registry).await, 0.0);
}

/// The refresher sleeps for up to five seconds between two turns. A use by hand
/// wakes it.
#[tokio::test(start_paused = true)]
async fn a_use_by_hand_wakes_the_refresher() {
    let account = WithReset::new();
    let registry = Arc::new(Registry::new(vec![Box::new(account.clone())]));
    let cancel = CancellationToken::new();
    let refresher = tokio::spawn({
        let (registry, cancel) = (Arc::clone(&registry), cancel.clone());
        async move { registry.refresh_loop(cancel).await }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(account.polls(), 1);
    use_reset(&registry).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(account.polls(), 2);
    cancel.cancel();
    refresher.await.unwrap();
}

/// A vault with one Claude sign-in. A read answers as the test says, and so does
/// the list.
#[derive(Default)]
struct OneSignIn {
    fails_with: Mutex<Option<VaultGetError>>,
    /// The answer to a listing, when it isn't the ordinary one.
    listing: Mutex<Option<Result<ScopedSnapshot, VaultGetError>>>,
    reads: AtomicUsize,
}

impl OneSignIn {
    const ID: &'static str = "oauth:anthropic";

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl CredentialSource for OneSignIn {
    async fn get_scoped(&self, _: &str, _: u64) -> Result<VaultCredential, VaultGetError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let fails_with = *self.fails_with.lock().unwrap();
        match fails_with {
            Some(error) => Err(error),
            None => Ok(crate::credential_source::testkit::credential(
                b"synthetic",
                1,
            )),
        }
    }

    async fn list_scoped(&self) -> Result<ScopedSnapshot, VaultGetError> {
        let listing = self.listing.lock().unwrap().clone();
        listing.unwrap_or_else(|| {
            Ok(scoped_snapshot(
                1,
                vec![scoped_row(Self::ID, "oauth", 1, "active")],
            ))
        })
    }
}

struct ReadsVault {
    source: Arc<dyn CredentialSource>,
    loader: Arc<VaultHandleLoader>,
}

#[async_trait]
impl UsageProvider for ReadsVault {
    fn name(&self) -> &str {
        "claude"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.loader.anthropic_handles()
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let ttl = crate::credential_source::VAULT_READ_MIN_TTL_MS;
        match crate::credential_source::get_vault_credential(&self.source, handle, ttl).await {
            Ok(_) => worked(),
            Err(error) => FetchAttempt::unverified_vault_failure(error),
        }
    }
}

/// A vault that doesn't answer said nothing about the credential, so it is
/// asked again within seconds. When it answers, its verdict waits as before.
#[tokio::test(start_paused = true)]
async fn a_vault_that_could_not_be_read_is_asked_again_within_seconds() {
    let unread: &[u64] = &[5, 10, 20, 40, 60, 60, 60];
    let cases: [(VaultGetError, &[u64]); 5] = [
        (VaultGetError::Unreachable, unread),
        (VaultGetError::Unavailable, unread),
        (VaultGetError::Transient, &[60, 60]),
        (VaultGetError::Corrupt, &[300, 300]),
        (VaultGetError::NotFound, &[300, 300]),
    ];
    for (error, waits) in cases {
        let vault = Arc::new(OneSignIn::default());
        let source: Arc<dyn CredentialSource> = vault.clone();
        let loader = Arc::new(VaultHandleLoader::default());
        let provider = ReadsVault {
            source: Arc::clone(&source),
            loader: Arc::clone(&loader),
        };
        let registry = scoped_registry(vec![Box::new(provider)], loader, source);
        tick(&registry).await;
        assert_eq!(vault.reads(), 1);

        // The second round shows that a success ends the row of failures.
        for round in 1..=2 {
            *vault.fails_with.lock().unwrap() = Some(error);
            tokio::time::advance(Duration::from_secs(180)).await;
            tick(&registry).await;
            let mut reads = vault.reads();
            for wait in waits {
                tokio::time::advance(Duration::from_secs(wait - 1)).await;
                tick(&registry).await;
                assert_eq!(vault.reads(), reads, "{error:?} {round}: before {wait} s");
                tokio::time::advance(Duration::from_secs(1)).await;
                tick(&registry).await;
                reads += 1;
                assert_eq!(vault.reads(), reads, "{error:?} {round}: after {wait} s");
            }
            *vault.fails_with.lock().unwrap() = None;
            tokio::time::advance(Duration::from_secs(300)).await;
            tick(&registry).await;
            let rows = registry.get_usage(None).await;
            assert!(rows[0].usage.is_some(), "{error:?} {round}");
        }
    }
}

/// A vault that is busy, silent, locked or away says nothing against the sign-in,
/// so its account stays, marked as stale. That goes by the listing: the record has
/// the version that was read, or a newer one of the same account, as after a
/// renewed token. A verdict on the sign-in and another account end it.
#[tokio::test(start_paused = true)]
async fn an_account_stays_as_stale_while_the_vault_withholds_its_sign_in() {
    use VaultGetError::*;
    let same = scoped_row_for_account(OneSignIn::ID, "oauth", "acct-1");
    let renewed = ScopedRowState {
        record_version: 2,
        ..same.clone()
    };
    let replaced = ScopedRowState {
        record_version: 2,
        ..scoped_row_for_account(OneSignIn::ID, "oauth", "acct-2")
    };
    let unnamed = scoped_row(OneSignIn::ID, "oauth", 2, "active");
    let listed = |row: &ScopedRowState| Ok(scoped_snapshot(1, vec![row.clone()]));
    let cases = [
        (Transient, listed(&same), true),
        (Unreachable, listed(&same), true),
        (Locked, listed(&same), true),
        (Unavailable, listed(&same), true),
        (Transient, listed(&renewed), true),
        // The vault can't be listed either: its last good listing counts.
        (Unreachable, Err(Unreachable), true),
        (Locked, Err(Locked), true),
        (Transient, listed(&replaced), false),
        (Transient, listed(&unnamed), false),
        (Corrupt, listed(&same), false),
        (AuthRequired, listed(&same), false),
    ];
    for (error, listing, stays) in cases {
        let case = format!("{error:?} {listing:?}");
        let vault = Arc::new(OneSignIn::default());
        *vault.listing.lock().unwrap() = Some(listed(&same));
        let source: Arc<dyn CredentialSource> = vault.clone();
        let loader = Arc::new(VaultHandleLoader::default());
        let provider = ReadsVault {
            source: Arc::clone(&source),
            loader: Arc::clone(&loader),
        };
        let registry = scoped_registry(vec![Box::new(provider)], loader, source);
        tick(&registry).await;
        assert!(registry.get_usage(None).await[0].stale.is_none(), "{case}");

        *vault.fails_with.lock().unwrap() = Some(error);
        *vault.listing.lock().unwrap() = Some(listing);
        tokio::time::advance(Duration::from_secs(180)).await;
        tick(&registry).await;
        let rows = registry.get_usage(None).await;
        assert_eq!(rows.len(), 1, "{case}");
        let row = &rows[0];
        assert_eq!(row.usage.is_some(), stays, "{case}");
        assert_eq!(row.stale.is_some(), stays, "{case}");
        assert_eq!(row.account.as_deref(), stays.then_some("acct-1"), "{case}");
        let expected = match error {
            Locked => "vault_locked",
            Transient | Unreachable | Unavailable => "vault_silent",
            Corrupt | AuthRequired => "sign_in_ended",
            _ => unreachable!("unlisted fixture"),
        };
        assert_eq!(row.causes.as_ref().unwrap()[0].code, expected, "{case}");
    }
}

#[tokio::test(start_paused = true)]
async fn causes_of_a_locked_vault_are_the_same_on_three_stale_rows() {
    struct ThreeSignIns(ReadsVault);
    #[async_trait]
    impl UsageProvider for ThreeSignIns {
        fn name(&self) -> &str {
            "claude"
        }

        fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
            self.0.handles()
        }

        async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
            let mut attempt = self.0.fetch_handle(handle).await;
            if attempt.usage.is_ok() {
                attempt.observed = Some(AccountObservation::new(
                    Some(handle.stable_id().rsplit(':').next().unwrap().into()),
                    Some(1),
                ));
            }
            attempt
        }
    }

    let rows = ["a", "b", "c"]
        .into_iter()
        .map(|name| scoped_row_for_account(&format!("oauth:anthropic:{name}"), "oauth", name))
        .collect();
    let vault = Arc::new(OneSignIn::default());
    *vault.listing.lock().unwrap() = Some(Ok(scoped_snapshot(1, rows)));
    let source: Arc<dyn CredentialSource> = vault.clone();
    let loader = Arc::new(VaultHandleLoader::default());
    let registry = scoped_registry(
        vec![Box::new(ThreeSignIns(ReadsVault {
            source: source.clone(),
            loader: loader.clone(),
        }))],
        loader,
        source,
    );
    tick(&registry).await;
    let before = registry.get_usage(None).await;
    assert_eq!(before.len(), 3);
    assert!(before
        .iter()
        .all(|row| row.causes.is_none() && row.usage.is_some()));

    *vault.fails_with.lock().unwrap() = Some(VaultGetError::Locked);
    *vault.listing.lock().unwrap() = Some(Err(VaultGetError::Locked));
    tokio::time::advance(Duration::from_secs(180)).await;
    tick(&registry).await;
    let after = registry.get_usage(None).await;
    assert_eq!(after.len(), 3);
    for row in after {
        let old = before
            .iter()
            .find(|old| old.account == row.account)
            .unwrap();
        assert_eq!(row.usage, old.usage);
        assert!(row.stale.is_some());
        let causes = row.causes.unwrap();
        assert_eq!(causes.len(), 1);
        assert_eq!(causes[0].code, "vault_locked");
        assert!(causes[0].values.is_empty());
    }
}

/// The 15 minutes between two balance reads count from the last time that the
/// provider was asked, and a vault without an answer keeps insula from asking.
#[test]
fn an_unread_vault_does_not_start_the_fifteen_minutes_of_a_balance_again() {
    let start = Instant::now();
    let mut asked = ProviderSlot::due_now(start, Incarnation::from_counter(1));
    asked.last_poll_completed_at = Some(start);
    let now = start + refresh::OPENAI_PLATFORM_INTERVAL;
    let attempt = FetchAttempt::unverified_vault_failure(VaultGetError::Unreachable);
    let mut next = next_slot_after_attempt(&asked, "openai-platform", attempt, now, now);
    refresh::retry_unread_vault(&asked, &mut next, now);
    assert_eq!(
        next.poll_due_at("openai-platform", now, false),
        now + Duration::from_secs(5)
    );
}

/// Somebody who signs in locally is seen within a minute, not within five. A
/// sign-in that is there and broken still waits, and so does JetBrains, where
/// the look reads large files.
#[tokio::test(start_paused = true)]
async fn a_missing_local_sign_in_is_looked_for_every_minute() {
    let absent = || FetchError::NoSession("nobody signed in".into());
    let broken = || FetchError::CredentialUnusable("no token in it".into());
    type Case = (&'static str, fn() -> FetchError, u64);
    let cases: [Case; 3] = [
        ("codex", absent, 60),
        ("grok", broken, 300),
        ("jetbrains", absent, 300),
    ];
    for (name, error, wait) in cases {
        let fetches = Arc::new(Mutex::new(HashMap::new()));
        let registry = Registry::new(vec![Box::new(Answering {
            name,
            fetches: Arc::clone(&fetches),
            answer: Box::new(move || FetchAttempt::failure(None, None, error())),
        })]);
        let count = || fetches.lock().unwrap()[name];
        tick(&registry).await;
        for looks in 1..=3 {
            tokio::time::advance(Duration::from_secs(wait - 1)).await;
            tick(&registry).await;
            assert_eq!(count(), looks, "{name}: before {wait} s");
            tokio::time::advance(Duration::from_secs(1)).await;
            tick(&registry).await;
            assert_eq!(count(), looks + 1, "{name}: after {wait} s");
        }
    }
}
