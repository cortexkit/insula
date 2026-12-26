//! No provider's reply can publish a share outside 0 to 100.

use super::*;

/// A provider whose one reading is already normalized.
struct Reading(&'static str, Usage);

#[async_trait]
impl UsageProvider for Reading {
    fn name(&self) -> &str {
        self.0
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        FetchAttempt::success(observed(Some("account-a")), "test", self.1.clone())
    }
}

/// Overage reaches the adapters' readings as more than 100 and is published as a
/// full window. A number below zero is no reading, so that window isn't shown.
#[tokio::test]
async fn overage_is_published_as_a_full_window_and_a_negative_share_not_at_all() {
    let langdock = crate::langdock::normalize(
        br#"[{"result":{"data":{"json":{"planUsage":{
            "sessionUsageLimitsEnabled":false,"weeklyUsagePercent":125}}}}}]"#,
    )
    .unwrap();
    let copilot = crate::copilot::normalize_usage(
        br#"{"quota_reset_date":"2099-01-01","quota_snapshots":{"premium_interactions":{
            "entitlement":100,"remaining":-5,"percent_remaining":-5,"quota_id":"premium"}}}"#,
    )
    .unwrap();
    let codex = crate::codex::normalize_usage_snapshot(
        br#"{"rate_limit":{"primary_window":{"used_percent":110},
            "secondary_window":{"used_percent":-1}}}"#,
    )
    .unwrap()
    .usage;
    let claude = crate::anthropic::normalize_usage(
        br#"{"five_hour":{"utilization":7},
            "seven_day":{"utilization":0,"utilization_precise":-0.5},
            "limits":[{"kind":"weekly_scoped","group":"weekly","percent":-1,
                "scope":{"model":{"display_name":"Fable"}}}]}"#,
    )
    .unwrap();
    let registry = Registry::new(vec![
        Box::new(Reading("langdock", langdock)),
        Box::new(Reading("copilot", copilot)),
        Box::new(Reading("codex", codex)),
        Box::new(Reading("claude", claude)),
    ]);
    tick(&registry).await;

    let published: Vec<Vec<f64>> = registry
        .get_usage(None)
        .await
        .iter()
        .map(|entry| {
            crate::model::windows(entry.usage.as_ref().unwrap())
                .map(|window| window.used_percent)
                .collect()
        })
        .collect();
    assert_eq!(
        published,
        [vec![100.0], vec![100.0], vec![100.0], vec![7.0, 0.0]]
    );
}
