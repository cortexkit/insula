//! The question, insula's own uses and the journal together, over a stand-in
//! provider. No request leaves the process. The clock of the scheduler is
//! paused; the journal's times are moved back instead of waiting.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize};

use serde_json::{json, Value};

use super::*;
use crate::codex_resets::{ConsumeOutcome, RedemptionJournal, SavedResetError, SendError};
use crate::config::{LiveQuotaConfig, QuotaConfig};
use crate::credential_source::{CredentialSource, ScopedRowState, ScopedSnapshot, VaultGetError};
use crate::provider::{AccountObservation, FetchAttempt, FetchError, HandlesError, UsageProvider};
use crate::saved_resets::grounds::minute;
use crate::saved_resets::reading::{Inventory, LimitKind, LimitWindow};
use crate::saved_resets::HeldReset;
use crate::vault_handles::{VaultHandleLoader, VAULT_LOCKED};

const A: &str = "oauth:synthetic:a";
const B: &str = "oauth:synthetic:b";
/// A sign-in of this computer, not of the vault.
const LOCAL: &str = "local";

/// What the stand-in answers to a request, and when its caller hears it.
#[derive(Clone, Copy)]
enum Reply {
    Outcome(ConsumeOutcome),
    Declined,
    /// It's carried out, and the answer is lost.
    Lost,
}

/// Makes the failure of a poll; [`FetchError`] can't be cloned.
type Fails = fn() -> FetchError;

#[derive(Clone)]
struct Account {
    week_used: f64,
    back_in_hours: f64,
    resets: Vec<HeldReset>,
    fails: Option<Fails>,
    /// The vault doesn't hand the sign-in out, so nobody asks the provider.
    withheld: Option<VaultGetError>,
    /// Whose account the sign-in reads; without it, one of its own.
    owner: Option<&'static str>,
}

struct Stand {
    provider: &'static str,
    accounts: Mutex<Vec<(&'static str, Account)>>,
    listing_fails: AtomicBool,
    journal: Arc<ResetCoordinator>,
    reply: Mutex<Reply>,
    /// Every request as sent: its id and the reset it named.
    sent: Mutex<Vec<(String, String)>>,
    /// Held while requests stay unanswered.
    answers: tokio::sync::Mutex<()>,
    /// Held while polls stay unanswered.
    polls: tokio::sync::Mutex<()>,
    poll_count: AtomicUsize,
    record_version: AtomicU64,
    /// Runs once, after the decision and before the journal is reached.
    before_sending: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

struct Shared(Arc<Stand>);

#[async_trait::async_trait]
impl UsageProvider for Shared {
    fn name(&self) -> &str {
        self.0.provider
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.0.listing_fails.load(Ordering::SeqCst) {
            return Err(HandlesError::new("the list can't be read"));
        }
        let accounts = lock(&self.0.accounts);
        let ids = accounts.iter().map(|(id, _)| *id);
        Ok(ids
            .map(|id| match id {
                LOCAL => CredentialHandle::new(id),
                id => CredentialHandle::scoped(id, "oauth"),
            })
            .collect())
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        self.0.poll_count.fetch_add(1, Ordering::SeqCst);
        drop(self.0.polls.lock().await);
        let id = handle.stable_id();
        let account = lock(&self.0.accounts)
            .iter()
            .find(|(known, _)| *known == id)
            .unwrap()
            .1
            .clone();
        if let Some(error) = account.withheld {
            return FetchAttempt::unverified_vault_failure(error);
        }
        let owner = account.owner.unwrap_or(id).to_owned();
        let version = self.0.record_version.load(Ordering::SeqCst);
        let observed = Some(AccountObservation::new(Some(owner), Some(version)));
        if let Some(fails) = account.fails {
            let error = fails();
            let rate_limited = matches!(error, FetchError::ProviderStatus(429, _)).then_some(
                crate::provider::RateLimited {
                    retry_after_secs: Some(600),
                },
            );
            return FetchAttempt::failure(observed, None, error).with_rate_limited(rate_limited);
        }
        let count = account.resets.len() as u32;
        let reading = LimitReading {
            limit_reached: Some(account.week_used >= 100.0),
            windows: vec![LimitWindow {
                kind: LimitKind::Week,
                used_percent: account.week_used,
                exact: true,
                resets_at: Some(
                    Utc::now() + chrono::Duration::seconds((account.back_in_hours * 3600.0) as i64),
                ),
            }],
            inventory: Some(Inventory {
                resets: account.resets,
                count: Some(count),
                ..Inventory::default()
            }),
        };
        FetchAttempt::success(observed, "test", crate::model::Usage::default())
            .with_limit_reading(reading)
    }

    async fn use_saved_reset(
        &self,
        _handle: &CredentialHandle,
        account_id: &str,
        _person_id: Option<&str>,
        request_id: &str,
        _kind: Option<&str>,
    ) -> crate::codex_resets::SavedResetResult {
        let stand = &self.0;
        stand
            .journal
            .manual_redeem(
                stand.provider,
                account_id,
                request_id,
                Utc::now(),
                // As for ChatGPT when the list couldn't be read.
                (stand.provider == "claude").then_some("by-hand"),
                |request_id, reset| async move {
                    let reset = reset.unwrap_or_default();
                    stand
                        .answer(request_id, reset)
                        .await
                        .map_err(|_| SavedResetError::ProviderUnavailable("lost".into()))
                },
            )
            .await
    }

    fn reset_journal(&self) -> Option<Arc<ResetCoordinator>> {
        Some(Arc::clone(&self.0.journal))
    }

    async fn send_saved_reset(&self, order: SavedResetOrder) -> OrderResult {
        let stand = &self.0;
        let change = lock(&stand.before_sending).take();
        if let Some(change) = change {
            change();
        }
        stand
            .journal
            .send_automatic(
                stand.provider,
                &order.key,
                &order.what,
                &order.gate,
                order.send_by,
                |request_id, reset| stand.answer(request_id, reset),
            )
            .await
    }
}

impl Stand {
    async fn answer(&self, request_id: String, reset: String) -> Result<ConsumeOutcome, SendError> {
        lock(&self.sent).push((request_id, reset));
        let reply = *lock(&self.reply);
        drop(self.answers.lock().await);
        match reply {
            Reply::Outcome(outcome) => Ok(outcome),
            Reply::Declined => Err(SendError::Declined { until: None }),
            Reply::Lost => Err(SendError::InDoubt),
        }
    }
}

/// The vault as the module's client sees it.
struct TestVault(Mutex<Result<ScopedSnapshot, VaultGetError>>);

#[async_trait::async_trait]
impl CredentialSource for TestVault {
    async fn list_scoped(&self) -> Result<ScopedSnapshot, VaultGetError> {
        lock(&self.0).clone()
    }
}

struct Fixture {
    provider: &'static str,
    stand: Arc<Stand>,
    /// Absent where a test has no client for a vault. The module always has one.
    vault: Option<Arc<TestVault>>,
    registry: Arc<Registry>,
    config: LiveQuotaConfig,
    uses: mpsc::UnboundedReceiver<AutomaticUse>,
    file: PathBuf,
    _temp: crate::tests::ResetTempDir,
}

/// A reset of the kind that brings back the week, as both providers list one.
fn held(provider: &str, id: &str, ends_in_hours: i64) -> HeldReset {
    let claude = provider == "claude";
    HeldReset {
        id: id.into(),
        kind: claude.then_some("weekly"),
        ends_at: Some(Utc::now() + chrono::Duration::hours(ends_in_hours)),
        usable: true,
        left: 1,
        first_request_id: claude.then(|| format!("auto-weekly-1-1-{id}")),
    }
}

/// At its limit for more than a day, with one reset that ends in ten days. The
/// account with the reset `ra` comes back last, so it's the one to use.
fn at_limit(provider: &str, reset: &str) -> Account {
    Account {
        week_used: 100.0,
        back_in_hours: if reset == "ra" { 31.0 } else { 30.0 },
        resets: vec![held(provider, reset, 240)],
        fails: None,
        withheld: None,
        owner: None,
    }
}

fn with_room() -> Account {
    Account {
        week_used: 40.0,
        back_in_hours: 30.0,
        resets: vec![],
        fails: None,
        withheld: None,
        owner: None,
    }
}

fn withheld(error: VaultGetError) -> Account {
    Account {
        withheld: Some(error),
        ..with_room()
    }
}

/// The vault's list: each sign-in with its version and its account.
fn listing(rows: &[(&str, u64, &str)]) -> ScopedSnapshot {
    let rows = rows.iter().map(|(id, version, account)| ScopedRowState {
        same_key: None,
        incarnation: None,
        credential_id: (*id).into(),
        credential_type: "oauth".into(),
        record_version: *version,
        state: "active".into(),
        account_id: Some((*account).into()),
        person_id: None,
    });
    ScopedSnapshot {
        grants: 1,
        rows: rows.collect(),
    }
}

fn settings(provider: &str, choice: &str) -> QuotaConfig {
    serde_json::from_value(json!({provider: {"saved_resets": choice}})).unwrap()
}

impl Fixture {
    /// Both accounts read once, with the setting `choice`.
    async fn new(
        provider: &'static str,
        choice: &str,
        accounts: &[(&'static str, Account)],
    ) -> Self {
        Self::build(provider, choice, accounts, None).await
    }

    /// The same with a client for a vault that answers `listing`.
    async fn with_vault(
        provider: &'static str,
        choice: &str,
        accounts: &[(&'static str, Account)],
        listing: Result<ScopedSnapshot, VaultGetError>,
    ) -> Self {
        let vault = Arc::new(TestVault(Mutex::new(listing)));
        Self::build(provider, choice, accounts, Some(vault)).await
    }

    async fn build(
        provider: &'static str,
        choice: &str,
        accounts: &[(&'static str, Account)],
        vault: Option<Arc<TestVault>>,
    ) -> Self {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-saved-resets", "desk");
        let file = temp.path().join("redemptions.json");
        let config = LiveQuotaConfig::new(settings(provider, choice));
        let stand = Arc::new(Stand {
            provider,
            accounts: Mutex::new(accounts.to_vec()),
            listing_fails: AtomicBool::default(),
            journal: Arc::new(ResetCoordinator::new(RedemptionJournal::new(file.clone())).unwrap()),
            reply: Mutex::new(Reply::Outcome(ConsumeOutcome::Reset)),
            sent: Mutex::default(),
            answers: tokio::sync::Mutex::default(),
            polls: tokio::sync::Mutex::default(),
            poll_count: AtomicUsize::new(0),
            record_version: AtomicU64::new(1),
            before_sending: Mutex::default(),
        });
        let mut fixture = Self {
            provider,
            registry: Arc::new(Registry::new(vec![])),
            stand,
            vault,
            config,
            uses: mpsc::unbounded_channel().1,
            file,
            _temp: temp,
        };
        fixture.start().await;
        fixture
    }

    /// A new process over the same journal.
    async fn start(&mut self) {
        let shared = Box::new(Shared(Arc::clone(&self.stand)));
        let mut registry =
            Registry::new(vec![shared]).with_live_config_for_test(self.config.clone());
        if let Some(vault) = &self.vault {
            let loader = Arc::new(VaultHandleLoader::default());
            loader.await_first_answer();
            registry.attach_vault_handle_loader(loader);
            registry.attach_credential_source(vault.clone());
        }
        self.registry = Arc::new(registry);
        self.uses = self.registry.automatic_saved_reset_uses();
        self.poll().await;
    }

    /// One turn of the refresher.
    async fn poll(&self) {
        self.registry.refresh_tick(&CancellationToken::new()).await;
    }

    fn loader(&self) -> Arc<VaultHandleLoader> {
        self.registry.vault_handle_loader.clone().unwrap()
    }

    /// A new list of the vault arrives, and nothing is polled for it yet.
    fn list(&self, rows: &[(&str, u64, &str)]) {
        let loader = self.loader();
        loader.install_snapshot(listing(rows), scheduler_now());
        lock(&self.registry.store).vault_listing_generation = loader.listing_generation();
    }

    /// Poll this account and no other.
    async fn poll_only(&self, id: &str) {
        self.registry
            .poll_older_than(
                self.provider,
                Duration::ZERO,
                refresh::FETCH_DEADLINE,
                |slot| slot.account_id() == Some(id),
            )
            .await;
    }

    /// Let the next poll be due, poll, and apply the rule as after each turn.
    async fn next_turn(&self) {
        tokio::time::advance(Duration::from_secs(200)).await;
        self.poll().await;
        self.registry.apply_saved_reset_rule(self.provider).await;
    }

    fn question(&self, refs: &[&str]) -> Question {
        Question::from_params(&json!({"provider": self.provider, "credential_refs": refs})).unwrap()
    }

    async fn ask(&self, refs: &[&str]) -> Answer {
        self.registry.request_saved_reset(self.question(refs)).await
    }

    /// The outcome or the reason of a question about both accounts.
    async fn word(&self) -> &'static str {
        word(&self.ask(&[A, B]).await)
    }

    fn sent(&self) -> Vec<(String, String)> {
        lock(&self.stand.sent).clone()
    }

    fn resets_sent(&self) -> Vec<String> {
        self.sent().into_iter().map(|(_, reset)| reset).collect()
    }

    fn set(&self, id: &str, account: Account) {
        for (known, held) in lock(&self.stand.accounts).iter_mut() {
            if *known == id {
                *held = account.clone();
            }
        }
    }

    fn reply(&self, reply: Reply) {
        *lock(&self.stand.reply) = reply;
    }

    fn choose(&self, choice: &str) {
        self.config
            .apply_managed(Ok(settings(self.provider, choice)));
    }

    fn journal(&self) -> Vec<Value> {
        serde_json::from_slice(&std::fs::read(&self.file).unwrap()).unwrap()
    }

    /// Move every time in the journal `minutes` back.
    fn pass(&self, minutes: i64) {
        let mut records = self.journal();
        for record in &mut records {
            for field in ["created_at", "last_attempt_at", "resolved_at"] {
                if let Some(at) = record.get(field).and_then(Value::as_str) {
                    let at = chrono::DateTime::parse_from_rfc3339(at).unwrap()
                        - chrono::Duration::minutes(minutes);
                    record[field] = json!(at.to_rfc3339());
                }
            }
        }
        std::fs::write(&self.file, serde_json::to_vec(&records).unwrap()).unwrap();
    }

    /// When the held reading says that A's week comes back, as the log has it.
    fn week_of_a_is_back(&self) -> String {
        let seats = self.registry.seats(self.provider, None);
        let seat = seats.iter().find(|s| s.credential_ref() == Some(A));
        minute(
            seat.unwrap().reading().unwrap().windows[0]
                .resets_at
                .unwrap(),
        )
    }

    fn use_lines(&self) -> Vec<String> {
        lock(&self.registry.saved_resets.use_lines).clone()
    }

    fn noticed(&mut self) -> Vec<AutomaticUse> {
        std::iter::from_fn(|| self.uses.try_recv().ok()).collect()
    }
}

fn word(answer: &Answer) -> &'static str {
    match answer {
        Answer::Used { .. } => "used",
        Answer::None(refusal) => refusal.reason.as_str(),
    }
}

fn retry_minutes(answer: &Answer) -> i64 {
    match answer {
        Answer::None(Refusal {
            retry_after: Some(wait),
            ..
        }) => (wait.num_seconds() + 59) / 60,
        other => panic!("no wait in {other:?}"),
    }
}

/// Let started tasks run until `reached`.
async fn until(what: &str, reached: impl Fn() -> bool) {
    for _ in 0..1000 {
        if reached() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("never reached: {what}");
}

// ---- the question ----

#[tokio::test(start_paused = true)]
async fn a_question_uses_one_reset_names_it_and_answers_with_it() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
        let mut fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        let answer = fixture.ask(&[A, B]).await;
        let sent = fixture.sent();
        assert_eq!(sent.len(), 1, "{provider}");
        assert_eq!(sent[0].1, "ra");
        let Answer::Used {
            credential_ref,
            kind,
            request_id,
            remaining,
            ..
        } = answer
        else {
            panic!("{provider}: {answer:?}");
        };
        assert_eq!(credential_ref, A);
        assert_eq!(kind, (provider == "claude").then_some("weekly"));
        assert_eq!(request_id, sent[0].0);
        assert_eq!(remaining, Some(0));
        let record = &fixture.journal()[0];
        assert_eq!(record["status"], "resolved");
        assert_eq!(record["automatic"], "work_would_stop");
        assert_eq!(
            fixture.noticed(),
            [AutomaticUse {
                provider: provider.into(),
                credential_ref: Some(A.into()),
                request_id,
                why: Why::WorkWouldStop,
                remaining: Some(0),
            }]
        );
    }
}

/// The poll after a use replaces the reading that it was decided on, so the
/// log line has to say what that reading was.
#[tokio::test(start_paused = true)]
async fn the_log_says_on_what_a_use_for_waiting_work_was_decided() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        tokio::time::advance(Duration::from_secs(12)).await;
        let back = fixture.week_of_a_is_back();
        assert_eq!(fixture.word().await, "used");
        let kind = if provider == "claude" { "weekly, " } else { "" };
        let ends = minute(accounts[0].1.resets[0].ends_at.unwrap());
        assert_eq!(
            fixture.use_lines(),
            [format!(
                "{provider} ({A}): saved reset because work would stop: used; \
                 {kind}ends {ends}; week 100% until {back}; oldest reading 12 s"
            )]
        );
    }
}

/// For the other reason: the windows that the reset brings back, with room.
#[tokio::test(start_paused = true)]
async fn the_log_says_on_what_a_use_before_the_end_was_decided() {
    for provider in PROVIDERS {
        let mut account = with_room();
        account.resets = vec![held(provider, "soon", 1)];
        let ends = minute(account.resets[0].ends_at.unwrap());
        let fixture = Fixture::new(provider, "before_expiry", &[(A, account)]).await;
        tokio::time::advance(Duration::from_secs(7)).await;
        let back = fixture.week_of_a_is_back();
        fixture.registry.apply_saved_reset_rule(provider).await;
        let kind = if provider == "claude" { "weekly, " } else { "" };
        assert_eq!(
            fixture.use_lines(),
            [format!(
                "{provider} ({A}): saved reset before it expires: used; \
                 {kind}ends {ends}; week 40% until {back}; oldest reading 7 s"
            )]
        );
    }
}

#[test]
fn the_log_names_every_window_that_decided_and_no_id() {
    let at = |text: &str| Some(text.parse().unwrap());
    let window = |kind, resets_at| LimitWindow {
        kind,
        used_percent: 100.0,
        exact: true,
        resets_at,
    };
    let mut reset = held("claude", "secret-id", 1);
    reset.kind = Some("full");
    reset.ends_at = at("2027-01-02T08:00:30Z");
    let windows = [
        window(LimitKind::FiveHours, at("2026-12-23T21:00:00Z")),
        window(LimitKind::Week, at("2026-12-28T18:00:00Z")),
        window(LimitKind::Model("secret-model".into()), None),
    ];
    assert_eq!(
        grounds::describe(&reset, &windows, Duration::from_millis(12_900)),
        "full, ends 2027-01-02T08:00Z; week 100% until 2026-12-28T18:00Z, \
         5 hours 100% until 2026-12-23T21:00Z, a model's week 100% until an unknown time; \
         oldest reading 12 s"
    );
}

/// After a use the account is read again at once: its reading opens it.
#[tokio::test(start_paused = true)]
async fn after_a_use_the_account_is_read_again_at_once() {
    let accounts = [(A, at_limit("claude", "ra")), (B, at_limit("claude", "rb"))];
    let fixture = Fixture::new("claude", "when_work_stops", &accounts).await;
    let before = fixture.stand.poll_count.load(Ordering::SeqCst);
    assert_eq!(fixture.word().await, "used");
    let polls = || fixture.stand.poll_count.load(Ordering::SeqCst) - before;
    until("the used account's poll", || polls() == 1).await;
}

#[tokio::test(start_paused = true)]
async fn a_question_polls_what_is_older_than_a_minute_at_once_and_waits_15_seconds() {
    let accounts = [(A, at_limit("codex", "ra")), (B, at_limit("codex", "rb"))];
    let fixture = Fixture::new("codex", "when_work_stops", &accounts).await;
    let polls = || fixture.stand.poll_count.load(Ordering::SeqCst);
    assert_eq!(polls(), 2);
    tokio::time::advance(Duration::from_secs(61)).await;

    // Both polls start together, and neither answers.
    let held = fixture.stand.polls.lock().await;
    let asked = scheduler_now();
    assert_eq!(fixture.word().await, "reading_unknown");
    assert_eq!(polls(), 4);
    assert_eq!(scheduler_now() - asked, Duration::from_secs(15));
    drop(held);
    // The answer that nobody waited for isn't a failure of the account.
    assert!(lock(&fixture.registry.store)
        .snapshot()
        .iter()
        .all(|(_, slot)| slot.last_failure_class.is_none()));

    assert_eq!(fixture.word().await, "used");
}

#[tokio::test(start_paused = true)]
async fn a_question_joins_a_running_poll_even_when_it_reports_a_rate_limit() {
    for (failure, expected) in [
        (None, "account_has_room"),
        (
            Some((|| FetchError::ProviderStatus(429, String::new())) as Fails),
            "reading_unknown",
        ),
    ] {
        let fixture = Fixture::new("claude", "when_work_stops", &[(A, with_room())]).await;
        let polls = || fixture.stand.poll_count.load(Ordering::SeqCst);
        lock(&fixture.stand.accounts)[0].1.fails = failure;
        tokio::time::advance(refresh::CLAUDE_INTERVAL).await;
        let held = fixture.stand.polls.lock().await;
        let tick = tokio::spawn({
            let registry = Arc::clone(&fixture.registry);
            async move { registry.refresh_tick(&CancellationToken::new()).await }
        });
        until("the normal poll", || polls() == 2).await;
        let question = fixture.question(&[A]);
        let wanted = Wanted {
            question: Some(&question),
            provider: "claude",
        };
        let mut answer = std::pin::pin!(fixture.registry.decide_and_send(&wanted, Moment::now()));
        assert!(futures_util::poll!(&mut answer).is_pending());
        if failure.is_some() {
            lock(&fixture.registry.store).mark_account_due("claude", A, scheduler_now());
        }
        drop(held);
        let (answer, _) = answer.await;
        assert_eq!(word(&answer), expected);
        tick.await.unwrap();
        assert_eq!(
            polls(),
            2,
            "the question and the normal turn share the poll"
        );
        assert!(lock(&fixture.stand.sent).is_empty());

        if failure.is_some() {
            let (_, slot) = lock(&fixture.registry.store).snapshot().pop().unwrap();
            let until = slot
                .rate_limited_until
                .expect("the joined 429 set the wait");
            assert!(until >= scheduler_now() + Duration::from_secs(599));
            tokio::time::advance(FRESH_FOR + Duration::from_secs(1)).await;
            assert_eq!(word(&fixture.ask(&[A]).await), expected);
            fixture.poll().await;
            assert_eq!(polls(), 2, "neither caller cuts the wait short");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_question_times_out_but_its_poll_is_published_without_another_question() {
    let fixture = Fixture::new("claude", "when_work_stops", &[(A, with_room())]).await;
    tokio::time::advance(FRESH_FOR + Duration::from_secs(1)).await;
    let cancel = fixture.registry.request_shutdown_token();
    let refresher = tokio::spawn({
        let (registry, cancel) = (Arc::clone(&fixture.registry), cancel.clone());
        async move { registry.refresh_loop(cancel).await }
    });
    let held = fixture.stand.polls.lock().await;
    let asked = scheduler_now();
    assert_eq!(word(&fixture.ask(&[A]).await), "reading_unknown");
    assert_eq!(scheduler_now() - asked, POLL_PATIENCE);
    assert_eq!(fixture.stand.poll_count.load(Ordering::SeqCst), 2);
    drop(held);

    until("the detached poll to be published", || {
        lock(&fixture.registry.store).snapshot()[0]
            .1
            .last_poll_completed_at
            .is_some_and(|completed| completed >= asked + POLL_PATIENCE)
    })
    .await;
    cancel.cancel();
    refresher.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_poll_that_began_before_the_reset_cannot_satisfy_read_again() {
    let fixture = Fixture::new(
        "claude",
        "when_work_stops",
        &[(A, at_limit("claude", "ra"))],
    )
    .await;
    let held = fixture.stand.polls.lock().await;
    {
        let mut store = lock(&fixture.registry.store);
        let (key, mut slot) = store.snapshot().pop().unwrap();
        slot.next_due_at = scheduler_now();
        assert!(store.publish_if_current(&key, slot.incarnation, slot.attempt_sequence, slot));
    }
    let tick = tokio::spawn({
        let registry = Arc::clone(&fixture.registry);
        async move { registry.refresh_tick(&CancellationToken::new()).await }
    });
    let count = || fixture.stand.poll_count.load(Ordering::SeqCst);
    until("the pre-use poll", || count() == 2).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let before_use = scheduler_now();
    assert_eq!(word(&fixture.ask(&[A]).await), "used");
    until("the account marked due", || {
        lock(&fixture.registry.store).snapshot()[0]
            .1
            .reset_used_at
            .is_some()
    })
    .await;
    assert_eq!(count(), 2, "the reread cannot overlap the older request");
    tokio::time::advance(Duration::from_secs(1)).await;
    drop(held);
    tick.await.unwrap();

    until("the post-use reading", || {
        lock(&fixture.registry.saved_resets.polls)
            .values()
            .any(|poll| poll.at.steady > before_use)
    })
    .await;
    fixture.poll().await;
    assert_eq!(count(), 3, "one post-use request, despite the due mark");
}

struct FullRound {
    starts: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl UsageProvider for FullRound {
    fn name(&self) -> &str {
        "stuck"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok((0..8)
            .map(|id| CredentialHandle::new(format!("account-{id}")))
            .collect())
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        self.starts.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn a_question_starts_a_poll_with_all_eight_normal_places_busy() {
    let mut fixture = Fixture::new("claude", "when_work_stops", &[(A, with_room())]).await;
    let starts = Arc::new(AtomicUsize::new(0));
    let registry = Arc::get_mut(&mut fixture.registry).expect("no other registry owners");
    registry.providers.push(crate::RegisteredProvider {
        name: "stuck".to_owned(),
        cookie_based: false,
        fetcher: Arc::new(FullRound {
            starts: Arc::clone(&starts),
        }),
    });
    tokio::time::advance(FRESH_FOR + Duration::from_secs(1)).await;
    let stop = registry.request_shutdown_token();
    let refresher = tokio::spawn({
        let (registry, cancel) = (Arc::clone(&fixture.registry), stop.clone());
        async move { registry.refresh_loop(cancel).await }
    });
    until("the eight normal polls", || {
        starts.load(Ordering::SeqCst) == 8
    })
    .await;

    let answer = tokio::time::timeout(Duration::from_secs(1), fixture.ask(&[A]))
        .await
        .expect("the saved-reset poll does not wait for a normal place");
    assert_eq!(word(&answer), "account_has_room");
    assert_eq!(fixture.stand.poll_count.load(Ordering::SeqCst), 2);

    stop.cancel();
    refresher.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_caller_stops_waiting_even_if_the_decision_has_not_returned() {
    let (_decision, reply) = watch::channel(None);
    let start = scheduler_now();
    let deadline = start + ANSWER_WITHIN;
    let answer = tokio::time::timeout_at(
        (deadline + Duration::from_secs(1)).into(),
        Registry::await_reset_answer(reply, deadline),
    )
    .await
    .expect("a stuck decision must not hold the caller open");
    assert_eq!(answer, Answer::None(Refusal::new(Reason::InDoubt)));
    assert!(scheduler_now() < deadline + Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn work_stops_waits_for_current_vault_evidence_from_every_account() {
    struct Connected;
    impl CredentialSource for Connected {}

    let mut fixture = Fixture::new(
        "claude",
        "when_work_stops",
        &[(A, at_limit("claude", "ra")), (B, at_limit("claude", "rb"))],
    )
    .await;
    let loader = Arc::new(VaultHandleLoader::default());
    let registry = Arc::get_mut(&mut fixture.registry).unwrap();
    registry.attach_credential_source(Arc::new(Connected));
    registry.attach_vault_handle_loader(loader.clone());
    let install = |second_version| {
        let row = |id: &str, version| ScopedRowState {
            same_key: None,
            incarnation: None,
            credential_id: id.into(),
            credential_type: "oauth".into(),
            record_version: version,
            state: "active".into(),
            account_id: Some(id.into()),
            person_id: None,
        };
        loader.install_snapshot(
            ScopedSnapshot {
                grants: 1,
                rows: vec![row(A, 1), row(B, second_version)],
            },
            scheduler_now(),
        );
        lock(&fixture.registry.store).vault_listing_generation = loader.listing_generation();
    };
    install(1);
    loader.retain_after_failure("locked");
    assert_eq!(word(&fixture.ask(&[A]).await), "reading_unknown");
    assert!(fixture.sent().is_empty());

    lock(&fixture.stand.accounts)[1].1 = with_room();
    fixture.stand.record_version.store(2, Ordering::SeqCst);
    install(2);
    let before = fixture.stand.poll_count.load(Ordering::SeqCst);
    assert_eq!(word(&fixture.ask(&[A]).await), "account_has_room");
    assert_eq!(fixture.stand.poll_count.load(Ordering::SeqCst), before + 1);
    assert!(fixture.sent().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_account_found_with_room_by_the_fresh_poll_prevents_the_use() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        // B isn't among the accounts that the work may use.
        fixture.set(B, with_room());
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(word(&fixture.ask(&[A]).await), "account_has_room");
        assert!(fixture.sent().is_empty());
    }
}

/// While the computer sleeps, the scheduler's clock can stand still. And after
/// the wall clock was set back, nobody can say how old a poll is. The test
/// moves the polls' wall time instead of the clock.
#[tokio::test(start_paused = true)]
async fn after_a_sleep_or_a_clock_set_back_only_new_polls_count() {
    for provider in PROVIDERS {
        for minutes in [120, -60] {
            let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
            let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
            tokio::time::advance(Duration::from_secs(10)).await;
            for poll in lock(&fixture.registry.saved_resets.polls).values_mut() {
                poll.at.wall -= chrono::Duration::minutes(minutes);
            }
            let held = fixture.stand.polls.lock().await;
            assert_eq!(fixture.word().await, "reading_unknown", "{provider}");
            drop(held);
            fixture.set(B, with_room());
            assert_eq!(fixture.word().await, "account_has_room", "{provider}");
            assert!(fixture.sent().is_empty());
        }
    }
}

/// What other programs report from a provider's replies is newer here, and it
/// says that the account has room. It must not count, in either direction.
#[tokio::test(start_paused = true)]
async fn a_reported_reply_reading_is_not_a_reading_of_insulas_own() {
    let accounts = [(A, at_limit("claude", "ra"))];
    let fixture = Fixture::new("claude", "when_work_stops", &accounts).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    let key = SlotKey::new("claude", CredentialHandle::scoped(A, "oauth"));
    {
        let mut store = lock(&fixture.registry.store);
        let mut slot = store.get(&key).unwrap().clone();
        slot.last_success_at = Some(scheduler_now());
        slot.last_call_observation_at = Some(scheduler_now());
        store.publish_if_current(&key, slot.incarnation, slot.attempt_sequence, slot);
    }
    let before = fixture.stand.poll_count.load(Ordering::SeqCst);
    assert_eq!(fixture.word().await, "used");
    assert!(fixture.stand.poll_count.load(Ordering::SeqCst) > before);
}

/// Once without a client for the vault, and once with one, which the running
/// program always has. The vault's list calls every sign-in active throughout.
#[tokio::test(start_paused = true)]
async fn an_account_that_fails_may_have_room_and_a_rejected_sign_in_does_not_count() {
    fn failing(fails: Fails) -> Account {
        Account {
            fails: Some(fails),
            ..with_room()
        }
    }
    for provider in PROVIDERS {
        let cases = [
            (
                failing(|| FetchError::ProviderStatus(503, "down".into())),
                ["reading_unknown"; 2],
            ),
            // A 403 can refuse just this request.
            (
                failing(|| FetchError::ProviderStatus(403, "no".into())),
                ["reading_unknown"; 2],
            ),
            (
                failing(|| FetchError::ProviderStatus(401, "no".into())),
                ["used"; 2],
            ),
            (
                failing(|| FetchError::Unauthorized("HTTP 401: no".into())),
                ["used"; 2],
            ),
            // The vault says so itself. It names no version with a refusal, and a
            // renewal that got lost leaves the record listed as active.
            (withheld(VaultGetError::AuthRequired), ["used"; 2]),
            (withheld(VaultGetError::Transient), ["reading_unknown"; 2]),
            // There is no sign-in at all. A listed one can't be missing, though.
            (
                failing(|| FetchError::NoSession("none".into())),
                ["used", "reading_unknown"],
            ),
        ];
        for (case, (other, expected)) in cases.into_iter().enumerate() {
            let accounts = [(A, at_limit(provider, "ra")), (B, other)];
            let listed = Ok(listing(&[(A, 1, A), (B, 1, B)]));
            let fixtures = [
                Fixture::new(provider, "when_work_stops", &accounts).await,
                Fixture::with_vault(provider, "when_work_stops", &accounts, listed).await,
            ];
            for (fixture, expected) in fixtures.iter().zip(expected) {
                let connected = fixture.vault.is_some();
                assert_eq!(
                    fixture.word().await,
                    expected,
                    "{provider}, case {case}, with a vault: {connected}"
                );
            }
        }
    }
}

/// A second sign-in of an account that was just read says nothing more when the
/// vault can't hand it out for a moment, also after its token was renewed. When
/// somebody else signed in there meanwhile, that account may have room.
#[tokio::test(start_paused = true)]
async fn a_withheld_second_sign_in_of_a_read_account_holds_nothing_back() {
    for (version, account, expected) in [
        (1, A, "used"),
        (2, A, "used"),
        (2, "somebody else", "reading_unknown"),
    ] {
        let second = Account {
            owner: Some(A),
            ..at_limit("claude", "rb")
        };
        let fixture = Fixture::with_vault(
            "claude",
            "when_work_stops",
            &[(A, at_limit("claude", "ra")), (B, second)],
            Ok(listing(&[(A, 1, A), (B, 1, A)])),
        )
        .await;
        fixture.set(B, withheld(VaultGetError::Transient));
        fixture.list(&[(A, 1, A), (B, version, account)]);
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(fixture.word().await, expected, "{version}, {account}");
    }
}

/// The refusal was about the sign-in before.
#[tokio::test(start_paused = true)]
async fn a_sign_in_that_was_renewed_after_its_refusal_is_read_again() {
    for provider in PROVIDERS {
        let fixture = Fixture::with_vault(
            provider,
            "when_work_stops",
            &[
                (A, at_limit(provider, "ra")),
                (B, withheld(VaultGetError::AuthRequired)),
            ],
            Ok(listing(&[(A, 1, A), (B, 1, B)])),
        )
        .await;
        fixture.set(B, with_room());
        fixture.stand.record_version.store(2, Ordering::SeqCst);
        fixture.list(&[(A, 1, A), (B, 2, B)]);
        assert_eq!(fixture.word().await, "account_has_room", "{provider}");
        assert!(fixture.sent().is_empty());
    }
}

/// A provider that couldn't list its accounts may have one with room.
#[tokio::test(start_paused = true)]
async fn an_unfinished_list_of_accounts_prevents_the_use() {
    let accounts = [(A, at_limit("codex", "ra"))];
    let fixture = Fixture::new("codex", "when_work_stops", &accounts).await;
    lock(&fixture.registry.store).reconcile_batch(
        &crate::store::AuthoritativeHandles::new(std::iter::empty()),
        scheduler_now(),
    );
    assert_eq!(fixture.word().await, "reading_unknown");
}

#[tokio::test(start_paused = true)]
async fn the_answers_of_the_provider_become_the_answer() {
    for provider in PROVIDERS {
        for (reply, expected) in [
            (Reply::Outcome(ConsumeOutcome::Reset), "used"),
            // Somebody else used this reset, for example another computer.
            (Reply::Outcome(ConsumeOutcome::AlreadyRedeemed), "declined"),
            (Reply::Outcome(ConsumeOutcome::NothingToReset), "declined"),
            (Reply::Outcome(ConsumeOutcome::NoCredit), "declined"),
            (Reply::Declined, "declined"),
            (Reply::Lost, "in_doubt"),
        ] {
            let accounts = [(A, at_limit(provider, "ra"))];
            let mut fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
            fixture.reply(reply);
            assert_eq!(fixture.word().await, expected, "{provider}");
            assert_eq!(fixture.sent().len(), 1);
            let notices = usize::from(expected == "used");
            assert_eq!(fixture.noticed().len(), notices, "{provider} {expected}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_unusable_journal_uses_nothing() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        std::fs::write(&fixture.file, "{").unwrap();
        assert_eq!(fixture.word().await, "failed", "{provider}");
        assert!(fixture.sent().is_empty());
    }
}

// ---- the bounds ----

#[tokio::test(start_paused = true)]
async fn one_use_in_ten_minutes_per_provider_and_in_thirty_per_account() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        assert_eq!(word(&fixture.ask(&[A]).await), "used");

        let other = fixture.ask(&[B]).await;
        assert_eq!(word(&other), "recently_used", "{provider}");
        assert_eq!(retry_minutes(&other), 10);
        fixture.pass(9);
        assert_eq!(word(&fixture.ask(&[B]).await), "recently_used");
        fixture.pass(1);
        assert_eq!(word(&fixture.ask(&[B]).await), "used", "{provider}");

        // A's own bound: 30 minutes after its use, 10 have passed.
        fixture.pass(19);
        let same = fixture.ask(&[A]).await;
        assert_eq!(word(&same), "recently_used", "{provider}");
        assert_eq!(retry_minutes(&same), 1);
        fixture.pass(1);
        // Claude's request ids are made from the grant, and this one was used.
        fixture.set(A, at_limit(provider, "ra-next"));
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(word(&fixture.ask(&[A]).await), "used", "{provider}");
        assert_eq!(fixture.resets_sent(), ["ra", "rb", "ra-next"]);
    }
}

/// The journal holds every use, so a manual one counts, and a person is not
/// held back by the ten minutes.
#[tokio::test(start_paused = true)]
async fn a_manual_use_counts_and_is_not_held_back_by_the_ten_minutes() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
        let mut fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        let press = |account: &'static str, id: &'static str| {
            let shared = Shared(Arc::clone(&fixture.stand));
            async move {
                let handle = CredentialHandle::scoped(account, "oauth");
                let pressed = shared.use_saved_reset(&handle, account, None, id, Some("weekly"));
                pressed.await.result.is_ok()
            }
        };
        assert!(press(A, "press-0001").await);
        assert_eq!(word(&fixture.ask(&[B]).await), "recently_used");
        assert!(press(B, "press-0002").await, "{provider}: a person decides");
        assert_eq!(fixture.sent().len(), 2);
        assert!(fixture.noticed().is_empty(), "a use by hand has no notice");
    }
}

#[tokio::test(start_paused = true)]
async fn a_question_during_a_manual_use_uses_nothing() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        let held = fixture.stand.answers.lock().await;
        let shared = Shared(Arc::clone(&fixture.stand));
        let pressing = tokio::spawn(async move {
            let handle = CredentialHandle::scoped(A, "oauth");
            shared
                .use_saved_reset(&handle, A, None, "press-0001", Some("weekly"))
                .await
                .result
                .is_ok()
        });
        until("the press was sent", || fixture.sent().len() == 1).await;
        assert_eq!(fixture.word().await, "recently_used", "{provider}");
        assert_eq!(word(&fixture.ask(&[B]).await), "recently_used");
        drop(held);
        assert!(pressing.await.unwrap());
        assert_eq!(fixture.sent().len(), 1);
    }
}

/// The question has decided, and a manual use gets to the journal first.
#[tokio::test(start_paused = true)]
async fn the_journal_decides_between_a_question_and_a_manual_use() {
    let accounts = [(A, at_limit("codex", "ra"))];
    let fixture = Fixture::new("codex", "when_work_stops", &accounts).await;
    let journal = Arc::clone(&fixture.stand.journal);
    let gate: Gate = {
        // Runs with the journal lock held, after the decision: too late for a
        // press, so write its record here as one that came first.
        let file = fixture.file.clone();
        let at = Utc::now().to_rfc3339();
        Arc::new(move || {
            let press = json!([{"account_id": A, "redeem_request_id": "press-0001",
                "created_at": at, "last_attempt_at": at, "attempt_count": 1,
                "status": "pending", "outcome": null, "manual": true}]);
            std::fs::write(&file, press.to_string()).unwrap();
            true
        })
    };
    let what = OrderedUse::New {
        reset: held("codex", "ra", 240),
        why: Why::WorkWouldStop,
    };
    let send_by = scheduler_now() + SEND_WITHIN;
    let result = journal
        .send_automatic("codex", A, &what, &gate, send_by, |id, reset| {
            fixture.stand.answer(id, reset)
        })
        .await;
    assert!(
        matches!(&result, OrderResult::HeldBack(r) if r.reason == Reason::RecentlyUsed),
        "{result:?}"
    );
    assert!(fixture.sent().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_no_to_routing_is_logged_when_its_reason_changes() {
    let accounts = [(A, at_limit("codex", "ra")), (B, at_limit("codex", "rb"))];
    let fixture = Fixture::new("codex", "by_hand", &accounts).await;
    let desk = &fixture.registry.saved_resets;
    let no = |reason| Answer::None(Refusal::new(reason));

    // The question itself was logged, so the same reason has no line any more.
    assert_eq!(fixture.word().await, "switched_off");
    assert_eq!(desk.no_use_line("codex", &no(Reason::SwitchedOff)), None);

    let room = no(Reason::AccountHasRoom);
    assert_eq!(
        desk.no_use_line("codex", &room).unwrap(),
        "codex: routing asked for a saved reset, none was used: account_has_room"
    );
    assert_eq!(desk.no_use_line("codex", &room), None);
    assert!(desk.no_use_line("claude", &room).is_some());

    // After a use the next no is news again.
    let used = Answer::Used {
        provider: "codex".into(),
        credential_ref: A.into(),
        kind: None,
        request_id: "r".into(),
        redeemed_at: Utc::now(),
        remaining: None,
    };
    assert_eq!(desk.no_use_line("codex", &used), None);
    assert!(desk.no_use_line("codex", &room).is_some());
}

// ---- two questions ----

#[tokio::test(start_paused = true)]
async fn an_identical_question_gets_the_running_ones_answer_and_another_one_waits() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        let held = fixture.stand.answers.lock().await;
        let ask = |refs: &[&str]| {
            let (registry, question) = (Arc::clone(&fixture.registry), fixture.question(refs));
            tokio::spawn(async move { registry.request_saved_reset(question).await })
        };
        let first = ask(&[A, B]);
        until("the request was sent", || fixture.sent().len() == 1).await;
        // The order of the list doesn't make another question.
        let same = ask(&[B, A]);
        let other = ask(&[A]).await.unwrap();
        assert_eq!(
            other,
            Refusal::after(Reason::RecentlyUsed, chrono::Duration::seconds(10)).into()
        );
        drop(held);
        let (first, same) = (first.await.unwrap(), same.await.unwrap());
        assert_eq!(word(&first), "used");
        assert_eq!(first, same);
        assert_eq!(fixture.sent().len(), 1, "{provider}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_goes_away_does_not_stop_a_use() {
    let accounts = [(A, at_limit("codex", "ra"))];
    let fixture = Fixture::new("codex", "when_work_stops", &accounts).await;
    let held = fixture.stand.answers.lock().await;
    let (registry, question) = (Arc::clone(&fixture.registry), fixture.question(&[A]));
    let asking = tokio::spawn(async move { registry.request_saved_reset(question).await });
    until("the request was sent", || fixture.sent().len() == 1).await;
    asking.abort();
    drop(held);
    until("the answer is recorded", || {
        fixture.journal()[0]["status"] == "resolved"
    })
    .await;
}

// ---- the setting ----

#[tokio::test(start_paused = true)]
async fn only_when_work_stops_answers_a_question() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra"))];
        for choice in ["by_hand", "before_expiry", "sometimes"] {
            let fixture = Fixture::new(provider, choice, &accounts).await;
            tokio::time::advance(Duration::from_secs(61)).await;
            assert_eq!(fixture.word().await, "switched_off", "{provider} {choice}");
            assert!(fixture.sent().is_empty());
            // The accounts aren't even polled for it.
            assert_eq!(fixture.stand.poll_count.load(Ordering::SeqCst), 1);
        }
        // Without a choice, and with settings that can't be read.
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        fixture.config.apply_managed(Ok(Default::default()));
        assert_eq!(fixture.word().await, "switched_off");
        fixture.choose("when_work_stops");
        fixture.config.apply_managed(Err("test refusal".into()));
        assert_eq!(fixture.word().await, "switched_off");
        assert!(fixture.sent().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn switched_to_by_hand_while_a_question_runs_nothing_is_sent() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        tokio::time::advance(Duration::from_secs(61)).await;
        let held = fixture.stand.polls.lock().await;
        let (registry, question) = (Arc::clone(&fixture.registry), fixture.question(&[A]));
        let asking = tokio::spawn(async move { registry.request_saved_reset(question).await });
        until("the question polls", || {
            fixture.stand.poll_count.load(Ordering::SeqCst) == 2
        })
        .await;
        fixture.choose("by_hand");
        drop(held);
        assert_eq!(word(&asking.await.unwrap()), "switched_off", "{provider}");
        assert!(fixture.sent().is_empty());
        assert!(fixture.journal().is_empty());
    }
}

/// The setting changes after the decision, for a question and for a reset that
/// ends soon.
#[tokio::test(start_paused = true)]
async fn switched_to_by_hand_after_the_decision_nothing_is_sent() {
    for provider in PROVIDERS {
        let mut account = at_limit(provider, "ra");
        account.resets = vec![held(provider, "ra", 1)];
        let fixture = Fixture::new(provider, "when_work_stops", &[(A, account)]).await;
        let switch_off = || {
            let config = fixture.config.clone();
            let change = move || config.apply_managed(Ok(settings(provider, "by_hand")));
            *lock(&fixture.stand.before_sending) = Some(Box::new(change));
        };
        switch_off();
        assert_eq!(fixture.word().await, "switched_off", "{provider}");
        fixture.choose("before_expiry");
        switch_off();
        fixture.registry.apply_saved_reset_rule(provider).await;
        assert!(lock(&fixture.stand.before_sending).is_none());
        assert!(fixture.sent().is_empty(), "{provider}");
    }
}

/// The file breaks after the decision, and nobody has looked at it since.
#[tokio::test(start_paused = true)]
async fn a_settings_file_broken_after_the_decision_stops_the_use() {
    for provider in PROVIDERS {
        let mut account = at_limit(provider, "ra");
        account.resets = vec![held(provider, "ra", 1)];
        let mut fixture = Fixture::new(provider, "when_work_stops", &[(A, account)]).await;
        let (broken, check) = crate::config::breakable_file();
        fixture.config = fixture.config.clone().with_user_file(check);
        fixture.start().await;
        let break_it = || {
            let broken = Arc::clone(&broken);
            let change = move || broken.store(true, Ordering::SeqCst);
            *lock(&fixture.stand.before_sending) = Some(Box::new(change));
        };
        break_it();
        assert_eq!(fixture.word().await, "switched_off", "{provider}");
        broken.store(false, Ordering::SeqCst);
        fixture.config.check_user_file();
        break_it();
        fixture.registry.apply_saved_reset_rule(provider).await;
        assert!(lock(&fixture.stand.before_sending).is_none());
        assert!(fixture.sent().is_empty(), "{provider}");
        assert!(fixture.journal().is_empty(), "{provider}");

        broken.store(false, Ordering::SeqCst);
        fixture.config.check_user_file();
        assert_eq!(fixture.word().await, "used", "{provider}");
    }
}

/// Routing calls for the first time just after insula has decided by itself.
#[tokio::test(start_paused = true)]
async fn when_routing_calls_after_insulas_own_decision_nothing_is_sent() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        let registry = Arc::downgrade(&fixture.registry);
        let call = move || registry.upgrade().unwrap().note_routing_call();
        *lock(&fixture.stand.before_sending) = Some(Box::new(call));
        for _ in 0..6 {
            fixture.next_turn().await;
        }
        assert!(lock(&fixture.stand.before_sending).is_none());
        assert!(fixture.sent().is_empty(), "{provider}");
    }
}

/// The same at the very last moment, when the use is decided and waits for the
/// journal.
#[test]
fn switched_to_by_hand_while_a_use_waits_for_the_journal_nothing_is_sent() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let accounts = [(A, at_limit("codex", "ra"))];
    let fixture = runtime.block_on(Fixture::new("codex", "when_work_stops", &accounts));
    let journal = Arc::clone(&fixture.stand.journal);
    // The decision reads the journal once, so it's held only after that.
    let (registry, question) = (Arc::clone(&fixture.registry), fixture.question(&[A]));
    let config = fixture.config.clone();
    let gate: Gate = {
        let inner = config.clone();
        Arc::new(move || inner.saved_reset_use("codex") == SavedResetUse::WhenWorkStops)
    };
    let holding = journal.hold_journal();
    let reached = journal.reservations_reached();
    let stand = Arc::clone(&fixture.stand);
    let waiting = {
        let journal = Arc::clone(&journal);
        runtime.spawn(async move {
            let what = OrderedUse::New {
                reset: held("codex", "ra", 240),
                why: Why::WorkWouldStop,
            };
            let send_by = scheduler_now() + SEND_WITHIN;
            journal
                .send_automatic("codex", A, &what, &gate, send_by, |id, reset| {
                    stand.answer(id, reset)
                })
                .await
        })
    };
    while journal.reservations_reached() == reached {
        std::thread::yield_now();
    }
    fixture.choose("by_hand");
    drop(holding);
    assert_eq!(
        runtime.block_on(waiting).unwrap(),
        OrderResult::NotPermitted
    );
    assert!(fixture.sent().is_empty());
    assert_eq!(
        word(&runtime.block_on(registry.request_saved_reset(question))),
        "switched_off"
    );
}

#[tokio::test(start_paused = true)]
async fn nothing_is_sent_when_the_time_for_it_has_passed() {
    let accounts = [(A, at_limit("codex", "ra"))];
    let fixture = Fixture::new("codex", "when_work_stops", &accounts).await;
    let what = OrderedUse::New {
        reset: held("codex", "ra", 240),
        why: Why::WorkWouldStop,
    };
    let gate: Gate = Arc::new(|| true);
    let journal = &fixture.stand.journal;
    let answer = |id, reset| fixture.stand.answer(id, reset);
    let late = journal.send_automatic("codex", A, &what, &gate, scheduler_now(), answer);
    assert_eq!(late.await, OrderResult::NotPermitted);
    assert!(fixture.sent().is_empty());
}

#[tokio::test(start_paused = true)]
async fn nothing_is_sent_when_the_computer_slept_after_the_decision() {
    let accounts = [(A, at_limit("codex", "ra"))];
    let fixture = Fixture::new("codex", "when_work_stops", &accounts).await;
    let seats = fixture.registry.seats("codex", None);
    let mut decided = Moment::now();
    decided.wall -= chrono::Duration::hours(1);
    let what = OrderedUse::New {
        reset: held("codex", "ra", 240),
        why: Why::WorkWouldStop,
    };
    let needs = SavedResetUse::WhenWorkStops;
    let late = fixture.registry.send(
        "codex",
        &seats[0],
        what,
        needs,
        SendConditions::default(),
        decided,
    );
    assert_eq!(late.await, OrderResult::NotPermitted);
    assert!(fixture.sent().is_empty());
}

// ---- a request without its answer ----

/// The answer is lost and insula restarts. It sends the same request again,
/// under the same id and for the same reset, and never a second one.
#[tokio::test(start_paused = true)]
async fn a_use_in_doubt_is_repeated_under_its_id_after_a_restart() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
        let mut fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        fixture.reply(Reply::Lost);
        assert_eq!(fixture.word().await, "in_doubt");
        assert_eq!(fixture.journal()[0]["status"], "pending");

        fixture.start().await;
        // Nothing new meanwhile, on no account.
        assert_eq!(fixture.word().await, "in_doubt", "{provider}");
        assert_eq!(word(&fixture.ask(&[B]).await), "in_doubt");
        // Too early for a repeat.
        fixture.next_turn().await;
        assert_eq!(fixture.sent().len(), 1);

        // The first request had arrived: the reset is gone from the list, and
        // the account has room.
        fixture.set(A, with_room());
        fixture.reply(Reply::Outcome(ConsumeOutcome::AlreadyRedeemed));
        fixture.pass(2);
        fixture.next_turn().await;
        let sent = fixture.sent();
        assert_eq!(sent.len(), 2, "{provider}");
        assert_eq!(sent[0], sent[1]);
        assert_eq!(fixture.journal().len(), 1);
        assert_eq!(fixture.journal()[0]["status"], "resolved");
        let notices = fixture.noticed();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].request_id, sent[0].0);
        assert_eq!(notices[0].why, Why::WorkWouldStop);

        // It's finished: no turn sends it again.
        fixture.pass(60);
        fixture.next_turn().await;
        assert_eq!(fixture.sent().len(), 2);
    }
}

/// The first request never arrived: the reset is still there. A repeat would
/// use it, so it goes out only while insula would decide the same again.
#[tokio::test(start_paused = true)]
async fn a_repeat_that_could_use_the_reset_needs_the_same_decision_again() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        fixture.reply(Reply::Lost);
        assert_eq!(word(&fixture.ask(&[A]).await), "in_doubt");
        fixture.reply(Reply::Outcome(ConsumeOutcome::Reset));

        fixture.pass(2);
        fixture.set(B, with_room());
        fixture.next_turn().await;
        assert_eq!(fixture.sent().len(), 1, "{provider}: B has room again");

        fixture.set(B, at_limit(provider, "rb"));
        fixture.next_turn().await;
        let sent = fixture.sent();
        assert_eq!(sent.len(), 2, "{provider}");
        assert_eq!(sent[0], sent[1]);
    }
}

/// The other account's last poll is two minutes old and says that it's at its
/// limit. Only a new one shows what holds now.
#[tokio::test(start_paused = true)]
async fn a_repeat_that_could_use_the_reset_reads_the_other_accounts_first() {
    for provider in PROVIDERS {
        let mut unreadable = with_room();
        unreadable.fails = Some(|| FetchError::ProviderStatus(503, "down".into()));
        for (other, sent) in [
            (with_room(), 1),
            (unreadable, 1),
            (at_limit(provider, "rb"), 2),
        ] {
            let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
            let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
            fixture.reply(Reply::Lost);
            assert_eq!(fixture.word().await, "in_doubt");
            fixture.reply(Reply::Outcome(ConsumeOutcome::Reset));
            fixture.pass(3);
            fixture.set(B, other);
            tokio::time::advance(Duration::from_secs(120)).await;
            fixture.poll_only(A).await;
            fixture.registry.apply_saved_reset_rule(provider).await;
            assert_eq!(fixture.sent().len(), sent, "{provider}");
        }
    }
}

/// The answer about A's reset was lost, and a minute later a person uses one
/// of B's. The repeat could use A's, so it waits like a new use.
#[tokio::test(start_paused = true)]
async fn a_repeat_that_could_use_the_reset_keeps_ten_minutes_from_another_use() {
    for provider in PROVIDERS {
        let mut ending = with_room();
        ending.resets = vec![held(provider, "ra", 1)];
        let accounts = [(A, ending), (B, at_limit(provider, "rb"))];
        let fixture = Fixture::new(provider, "before_expiry", &accounts).await;
        fixture.reply(Reply::Lost);
        fixture.next_turn().await;
        assert_eq!(fixture.resets_sent(), ["ra"], "{provider}");
        fixture.reply(Reply::Outcome(ConsumeOutcome::Reset));
        fixture.pass(2);

        let shared = Shared(Arc::clone(&fixture.stand));
        let handle = CredentialHandle::scoped(B, "oauth");
        let press = shared.use_saved_reset(&handle, B, None, "press-0001", Some("weekly"));
        assert!(press.await.result.is_ok());
        for _ in 0..2 {
            let before = fixture.journal();
            fixture.next_turn().await;
            assert_eq!(fixture.sent().len(), 2, "{provider}: only the press is new");
            assert_eq!(fixture.journal(), before, "{provider}");
            fixture.pass(8);
        }
        fixture.next_turn().await;
        let sent = fixture.sent();
        assert_eq!(sent.len(), 3, "{provider}");
        assert_eq!(sent[2], sent[0], "{provider}: the same request");
    }
}

/// The repeat is decided, and somebody else's request gets to the journal
/// first, for the same account or for another one.
#[tokio::test(start_paused = true)]
async fn a_use_that_reaches_the_journal_first_holds_a_repeat_back() {
    for provider in PROVIDERS {
        for pressed in [A, B] {
            let accounts = [(A, at_limit(provider, "ra"))];
            let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
            fixture.reply(Reply::Lost);
            assert_eq!(fixture.word().await, "in_doubt");
            fixture.reply(Reply::Outcome(ConsumeOutcome::Reset));
            fixture.pass(2);

            let mut records = fixture.journal();
            let at = Utc::now().to_rfc3339();
            records.push(
                json!({"account_id": pressed, "redeem_request_id": "press-0001",
                "created_at": at, "last_attempt_at": at, "attempt_count": 1,
                "status": "pending", "outcome": null, "manual": true, "provider": provider}),
            );
            let (file, written) = (fixture.file.clone(), json!(records).to_string());
            let press = move || std::fs::write(&file, written).unwrap();
            *lock(&fixture.stand.before_sending) = Some(Box::new(press));
            fixture.next_turn().await;
            assert!(lock(&fixture.stand.before_sending).is_none());
            assert_eq!(fixture.sent().len(), 1, "{provider} {pressed}");
            assert_eq!(fixture.journal(), records, "{provider} {pressed}");

            // Once the reset is gone from the list a repeat can't use anything,
            // so nothing holds it back.
            fixture.set(A, with_room());
            fixture.next_turn().await;
            assert_eq!(fixture.sent().len(), 2, "{provider} {pressed}");
        }
    }
}

/// The repeat was decided because work would stop, and the setting stops
/// allowing that before it's sent.
#[tokio::test(start_paused = true)]
async fn switched_to_before_expiry_a_repeat_for_waiting_work_is_not_sent() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        fixture.reply(Reply::Lost);
        assert_eq!(fixture.word().await, "in_doubt");
        fixture.reply(Reply::Outcome(ConsumeOutcome::Reset));
        fixture.pass(2);
        let config = fixture.config.clone();
        let change = move || config.apply_managed(Ok(settings(provider, "before_expiry")));
        *lock(&fixture.stand.before_sending) = Some(Box::new(change));
        fixture.next_turn().await;
        assert!(lock(&fixture.stand.before_sending).is_none());
        assert_eq!(fixture.sent().len(), 1, "{provider}");

        // Once the reset is gone from the list a repeat can't use anything, so
        // this setting is enough for it.
        fixture.set(A, with_room());
        fixture.next_turn().await;
        assert_eq!(fixture.sent().len(), 2, "{provider}");
    }
}

#[tokio::test(start_paused = true)]
async fn by_hand_repeats_nothing_by_itself() {
    let accounts = [(A, at_limit("codex", "ra"))];
    let fixture = Fixture::new("codex", "when_work_stops", &accounts).await;
    fixture.reply(Reply::Lost);
    assert_eq!(fixture.word().await, "in_doubt");
    fixture.choose("by_hand");
    fixture.pass(120);
    fixture.next_turn().await;
    assert_eq!(fixture.sent().len(), 1);
    // A question isn't answered with a new use either, once it's on again.
    fixture.choose("when_work_stops");
    assert_eq!(fixture.word().await, "in_doubt");
    assert_eq!(fixture.sent().len(), 1);
}

/// Each repeat waits twice as long as the one before.
#[tokio::test(start_paused = true)]
async fn repeats_become_rarer() {
    let accounts = [(A, at_limit("codex", "ra"))];
    let fixture = Fixture::new("codex", "when_work_stops", &accounts).await;
    fixture.reply(Reply::Lost);
    assert_eq!(fixture.word().await, "in_doubt");
    for (attempt, minutes) in [(1, 1), (2, 2), (3, 4), (4, 8), (5, 16), (6, 30), (7, 30)] {
        fixture.pass(minutes - 1);
        fixture.next_turn().await;
        assert_eq!(fixture.sent().len(), attempt, "before {minutes} minutes");
        fixture.pass(1);
        fixture.next_turn().await;
        assert_eq!(fixture.sent().len(), attempt + 1, "after {minutes} minutes");
    }
}

/// A ChatGPT press that named no credit must be finished by hand. A new
/// automatic use could otherwise spend a second credit.
#[tokio::test(start_paused = true)]
async fn an_unanswered_nameless_press_holds_automatic_use_until_finished_by_hand() {
    let accounts = [(A, at_limit("codex", "ra"))];
    let fixture = Fixture::new("codex", "when_work_stops", &accounts).await;
    fixture.reply(Reply::Lost);
    let handle = CredentialHandle::scoped(A, "oauth");
    let shared = Shared(Arc::clone(&fixture.stand));
    let press = shared.use_saved_reset(&handle, A, None, "press-0001", None);
    assert!(press.await.result.is_err());
    fixture.reply(Reply::Outcome(ConsumeOutcome::Reset));
    fixture.pass(29);
    assert_eq!(fixture.word().await, "recently_used");
    fixture.pass(1);
    fixture.next_turn().await;
    assert_eq!(fixture.sent().len(), 1, "insula doesn't repeat it");
    assert_eq!(fixture.word().await, "in_doubt");
    let press = shared.use_saved_reset(&handle, A, None, "press-0002", None);
    assert!(press.await.result.is_ok());
    assert_eq!(fixture.resets_sent(), ["", ""]);
    fixture.pass(31);
    fixture.next_turn().await;
    assert_eq!(fixture.word().await, "used");
    assert_eq!(fixture.resets_sent(), ["", "", "ra"]);
}

#[tokio::test(start_paused = true)]
async fn a_legacy_codex_hold_does_not_remove_that_account_from_the_headroom_check() {
    for (held, expected) in [
        (at_limit("codex", "ra"), "used"),
        (with_room(), "account_has_room"),
    ] {
        let accounts = [(A, held), (B, at_limit("codex", "rb"))];
        let fixture = Fixture::new("codex", "when_work_stops", &accounts).await;
        std::fs::write(
            &fixture.file,
            json!([{
                "account_id": A,
                "redeem_request_id": "legacy-auto-0001",
                "created_at": (Utc::now() - chrono::Duration::days(30)).to_rfc3339(),
                "status": "pending"
            }])
            .to_string(),
        )
        .unwrap();
        assert_eq!(fixture.word().await, expected);
        if expected == "used" {
            assert_eq!(fixture.resets_sent(), ["rb"]);
        } else {
            assert!(fixture.sent().is_empty());
        }
    }
}

/// The current version of insula reads what this one writes: it knows every
/// field that decides something, and ignores the new one.
#[tokio::test(start_paused = true)]
async fn an_older_insula_reads_the_records() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        fixture.reply(Reply::Lost);
        assert_eq!(fixture.word().await, "in_doubt");
        let mut record = fixture.journal().remove(0);
        let fields = record.as_object_mut().unwrap();
        assert_eq!(fields.remove("automatic"), Some(json!("work_would_stop")));
        let known = [
            "account_id",
            "attempt_count",
            "claude_grant_id",
            "codex_credit_id",
            "created_at",
            "last_attempt_at",
            "manual",
            "outcome",
            "provider",
            "redeem_request_id",
            "status",
        ];
        assert!(
            fields.keys().all(|field| known.contains(&field.as_str())),
            "{fields:?}"
        );
        let selector = if provider == "codex" {
            "codex_credit_id"
        } else {
            "claude_grant_id"
        };
        assert_eq!(fields[selector], "ra");
        assert_eq!(fields["status"], "pending");
    }
}

// ---- without a question ----

#[tokio::test(start_paused = true)]
async fn without_routing_insula_decides_itself_after_ten_minutes() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, at_limit(provider, "rb"))];
        let mut fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        fixture.next_turn().await;
        fixture.next_turn().await;
        assert!(fixture.sent().is_empty(), "{provider}: only 400 seconds up");
        fixture.next_turn().await;
        assert_eq!(fixture.resets_sent(), ["ra"], "{provider}");
        assert_eq!(fixture.noticed()[0].why, Why::WorkWouldStop);
        // One in ten minutes here, too.
        fixture.next_turn().await;
        assert_eq!(fixture.sent().len(), 1);
    }
}

/// The module has a client for the vault on every computer. Where there's no
/// vault for it to reach, the local sign-ins are all there are to decide on.
/// Whatever else it hears instead ends that, also just before the request.
#[tokio::test(start_paused = true)]
async fn without_a_vault_the_local_sign_in_decides_until_one_may_be_there() {
    for provider in PROVIDERS {
        for vault_appears in [false, true] {
            let fixture = Fixture::with_vault(
                provider,
                "when_work_stops",
                &[(LOCAL, at_limit(provider, "ra"))],
                Err(VaultGetError::Unavailable),
            )
            .await;
            if vault_appears {
                let loader = fixture.loader();
                *lock(&fixture.stand.before_sending) =
                    Some(Box::new(move || loader.retain_after_failure(VAULT_LOCKED)));
            }
            for _ in 0..3 {
                fixture.next_turn().await;
            }
            assert_eq!(fixture.use_lines().len(), 1, "{provider}: it was decided");
            let expected: &[&str] = if vault_appears { &[] } else { &["ra"] };
            assert_eq!(fixture.resets_sent(), expected, "{provider}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn once_routing_has_called_only_its_question_counts() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra"))];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        fixture.registry.note_routing_call();
        for _ in 0..6 {
            fixture.next_turn().await;
        }
        assert!(fixture.sent().is_empty(), "{provider}");
        assert!(fixture.use_lines().is_empty(), "it isn't even tried");
        assert_eq!(fixture.word().await, "used");
    }
}

#[tokio::test(start_paused = true)]
async fn without_routing_an_account_with_room_prevents_the_use() {
    for provider in PROVIDERS {
        let accounts = [(A, at_limit(provider, "ra")), (B, with_room())];
        let fixture = Fixture::new(provider, "when_work_stops", &accounts).await;
        for _ in 0..6 {
            fixture.next_turn().await;
        }
        assert!(fixture.sent().is_empty(), "{provider}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_reset_that_ends_soon_is_used_whether_others_have_room_or_not() {
    for provider in PROVIDERS {
        for choice in ["before_expiry", "when_work_stops"] {
            let mut account = with_room();
            account.resets = vec![held(provider, "later", 240), held(provider, "soon", 1)];
            let accounts = [(A, account), (B, with_room())];
            let mut fixture = Fixture::new(provider, choice, &accounts).await;
            // Routing may be there: this doesn't depend on it.
            fixture.registry.note_routing_call();
            fixture.next_turn().await;
            assert_eq!(fixture.resets_sent(), ["soon"], "{provider} {choice}");
            let notices = fixture.noticed();
            assert_eq!(notices.len(), 1);
            assert_eq!(notices[0].why, Why::BeforeExpiry);
            assert_eq!(notices[0].remaining, Some(1));
            assert_eq!(fixture.journal()[0]["automatic"], "before_expiry");
        }
        let mut account = with_room();
        account.resets = vec![held(provider, "soon", 1)];
        let fixture = Fixture::new(provider, "by_hand", &[(A, account)]).await;
        fixture.next_turn().await;
        assert!(fixture.sent().is_empty(), "{provider} by hand");
    }
}

/// Of two resets that end at the same moment, the one goes first whose account's
/// limit comes back later, in whichever order the accounts are listed.
#[tokio::test(start_paused = true)]
async fn of_resets_that_end_together_the_longest_wait_goes_first() {
    for provider in PROVIDERS {
        let first = held(provider, "short", 1);
        let mut second = held(provider, "long", 1);
        second.ends_at = first.ends_at;
        let ending = |reset, back_in_hours| {
            let mut account = with_room();
            account.back_in_hours = back_in_hours;
            account.resets = vec![reset];
            account
        };
        let (short, long) = (ending(first, 20.0), ending(second, 90.0));
        for accounts in [
            [(A, short.clone()), (B, long.clone())],
            [(A, long.clone()), (B, short.clone())],
        ] {
            let fixture = Fixture::new(provider, "before_expiry", &accounts).await;
            fixture.next_turn().await;
            assert_eq!(fixture.resets_sent(), ["long"], "{provider}");
        }
    }
}

/// Two resets that end soon on two accounts: ten minutes apart.
#[tokio::test(start_paused = true)]
async fn resets_that_end_soon_are_used_one_at_a_time() {
    for provider in PROVIDERS {
        let ending = |id| {
            let mut account = with_room();
            account.resets = vec![held(provider, id, 1)];
            account
        };
        let accounts = [(A, ending("ra")), (B, ending("rb"))];
        let fixture = Fixture::new(provider, "before_expiry", &accounts).await;
        fixture.next_turn().await;
        assert_eq!(fixture.sent().len(), 1);
        fixture.next_turn().await;
        assert_eq!(fixture.sent().len(), 1, "{provider}");
        fixture.pass(11);
        fixture.next_turn().await;
        assert_eq!(fixture.sent().len(), 2, "{provider}");
    }
}

#[tokio::test(start_paused = true)]
async fn old_numbers_use_the_shared_rule() {
    for provider in PROVIDERS {
        let mut account = at_limit(provider, "ra");
        account.resets = vec![held(provider, "soon", 1)];
        let fixture = Fixture::new(provider, "when_work_stops", &[(A, account)]).await;
        let older = json!({provider: {"auto_use_resets": 86_400}});
        fixture
            .config
            .apply_managed(Ok(serde_json::from_value(older).unwrap()));
        fixture.next_turn().await;
        assert_eq!(fixture.resets_sent(), ["soon"], "{provider}");
    }
}

/// The whole loop: a turn of the refresher is enough, nothing else calls the
/// rule.
#[tokio::test(start_paused = true)]
async fn the_refresher_applies_the_rule_after_its_turns() {
    let mut account = with_room();
    account.resets = vec![held("claude", "soon", 1)];
    let fixture = Fixture::new("claude", "before_expiry", &[(A, account)]).await;
    let (registry, cancel) = (Arc::clone(&fixture.registry), CancellationToken::new());
    let stop = cancel.clone();
    let refresher = tokio::spawn(async move { registry.refresh_loop(stop).await });
    tokio::time::sleep(Duration::from_secs(200)).await;
    assert_eq!(fixture.resets_sent(), ["soon"]);
    cancel.cancel();
    refresher.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_removed_sign_ins_poll_is_forgotten_but_not_after_a_failed_listing() {
    let accounts = [(A, with_room()), (B, with_room())];
    let fixture = Fixture::new("claude", "by_hand", &accounts).await;
    let (registry, cancel) = (Arc::clone(&fixture.registry), CancellationToken::new());
    let stop = cancel.clone();
    let refresher = tokio::spawn(async move { registry.refresh_loop(stop).await });
    let polled = || {
        let polls = lock(&fixture.registry.saved_resets.polls);
        let mut ids: Vec<String> = polls
            .keys()
            .map(|key| key.handle.stable_id().to_owned())
            .collect();
        ids.sort();
        ids
    };

    let listing_fails = &fixture.stand.listing_fails;
    listing_fails.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(400)).await;
    assert_eq!(polled(), [A, B]);

    // A turn removes vault sign-ins only by a vault's own listing, and there is no
    // vault here. So hand the store what such a listing says.
    lock(&fixture.stand.accounts).retain(|(id, _)| *id == A);
    listing_fails.store(false, Ordering::SeqCst);
    let listed = [CredentialHandle::scoped(A, "oauth")];
    let listing = crate::store::AuthoritativeHandles::new([("claude", listed.as_slice())]);
    lock(&fixture.registry.store).reconcile_batch(&listing, crate::scheduler_now());
    tokio::time::sleep(Duration::from_secs(400)).await;
    assert_eq!(polled(), [A]);
    cancel.cancel();
    refresher.await.unwrap();
}
