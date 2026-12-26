//! One account that is read through two sign-ins.

use super::*;

/// The renewal and the end of the subscription, as one sign-in knows them.
type Dates = (Option<&'static str>, Option<&'static str>);

/// Two sign-ins with their accounts and dates. The second one's reading is newer.
struct TwoSignIns([(&'static str, Dates); 2]);

#[async_trait]
impl UsageProvider for TwoSignIns {
    fn name(&self) -> &str {
        "claude"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![handle("first"), handle("second")])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let id = handle.stable_id();
        let index = usize::from(id == "second");
        let (account, (renews, ends)) = self.0[index];
        let info = AccountInfo {
            email: Some(format!("{id}@example.com")),
            subscription_renews_at: renews.map(str::to_string),
            subscription_ends_at: ends.map(str::to_string),
            ..AccountInfo::default()
        };
        let read_at = Utc::now() - chrono::Duration::seconds(30 - 10 * index as i64);
        FetchAttempt::success(observed(Some(account)), "vault", Usage::default())
            .with_account_info(Some(info))
            .with_value_observed_at(read_at)
    }
}

/// The published row follows the newest reading. Billing dates that another
/// sign-in of the account verified stay with it, and dates are never mixed.
#[tokio::test]
async fn billing_dates_stay_when_another_sign_in_of_the_account_is_shown() {
    const RENEWS: Option<&str> = Some("2026-11-01");
    const ENDS: Option<&str> = Some("2026-12-01");
    const NONE: Dates = (None, None);
    for (accounts, first, second, expected) in [
        (["a", "a"], (RENEWS, ENDS), NONE, (RENEWS, ENDS)),
        (["a", "a"], (None, ENDS), NONE, (None, ENDS)),
        // It has a date of its own, so nothing is added to it.
        (["a", "a"], (RENEWS, None), (None, ENDS), (None, ENDS)),
        // Another account's dates are never lent.
        (["b", "a"], (RENEWS, None), NONE, NONE),
    ] {
        let registry = Registry::new(vec![Box::new(TwoSignIns([
            (accounts[0], first),
            (accounts[1], second),
        ]))]);
        tick(&registry).await;
        let entries = registry.get_usage(None).await;
        let shown: Vec<_> = entries
            .iter()
            .filter(|entry| entry.account.as_deref() == Some("a"))
            .collect();
        assert_eq!(shown.len(), 1, "{entries:?}");
        let info = shown[0].account_info.as_ref().unwrap();
        assert_eq!(info.email.as_deref(), Some("second@example.com"));
        let dates = (
            info.subscription_renews_at.as_deref(),
            info.subscription_ends_at.as_deref(),
        );
        assert_eq!(dates, expected, "{first:?} {second:?}");
    }
}
