use super::*;
use tokio::sync::Barrier;

struct AwaitRelease(Arc<Barrier>);

#[async_trait::async_trait]
impl UsageProvider for AwaitRelease {
    fn name(&self) -> &str {
        "barrier"
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        self.0.wait().await;
        FetchAttempt::success(None, "test", crate::model::Usage::default())
    }
}

#[tokio::test(start_paused = true)]
async fn completion_between_the_running_check_and_the_wait_is_not_lost() {
    let barrier = Arc::new(Barrier::new(2));
    let registry = Registry::new(vec![Box::new(AwaitRelease(Arc::clone(&barrier)))]);
    registry.refresh_turn(true).await;
    let flights = registry.admit_due(&CancellationToken::new(), refresh::FETCH_DEADLINE);
    let waiter = registry
        .next_completion_if(|state| flights[0].is_running(state))
        .unwrap();

    barrier.wait().await;
    // The loop's separate wake proves that the task queued its result before
    // the waiter ever polls its notification future.
    registry.request_finished().await;
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("completion wakes the waiter");
    registry.wait_for_flights(&flights).await;
    assert_eq!(registry.get_usage(None).await.len(), 1);
}
