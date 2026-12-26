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

    shift_wall_clock(&registry, chrono::Duration::hours(2));
    for _ in 0..2 {
        tick(&registry).await;
        assert_eq!(counts(), (2, [1; 4]), "only the healthy one, and once");
    }
}
