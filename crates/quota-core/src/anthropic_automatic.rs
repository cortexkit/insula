use super::*;
use crate::codex_resets::{ConsumeOutcome, SavedResetError, SendError};
use crate::saved_resets::{OrderResult, SavedResetOrder};

impl AnthropicProvider {
    pub(super) async fn send_order(&self, order: SavedResetOrder) -> OrderResult {
        let Ok(coordinator) = self.reset_coordinator() else {
            return OrderResult::Failed;
        };
        let prepared = tokio::time::timeout_at(
            order.send_by.into(),
            self.read_spend_sign_in(&order.handle, &order.account_id),
        )
        .await;
        let Ok(Ok(prepared)) = prepared else {
            return OrderResult::Failed;
        };
        let (handle, prepared) = (&order.handle, &prepared);
        coordinator
            .send_automatic(
                PROVIDER_NAME,
                &order.key,
                &order.what,
                &order.gate,
                order.send_by,
                move |request_id, grant_id| self.post_order(handle, prepared, request_id, grant_id),
            )
            .await
    }

    /// Claude's text stays out of every result: it can quote the account.
    async fn post_order(
        &self,
        handle: &CredentialHandle,
        prepared: &PreparedSpend,
        request_id: String,
        grant_id: String,
    ) -> Result<ConsumeOutcome, SendError> {
        let answer = self
            .post_redeem(
                &prepared.bearer,
                &prepared.organization,
                &grant_id,
                &request_id,
            )
            .await;
        let body = match answer {
            Ok(body) => body,
            Err(error) => {
                self.report_auth_failure(handle, prepared.record_version, &error);
                return Err(SendError::from_failure(&error));
            }
        };
        crate::claude_resets::map_reply(&body).map_err(|error| match error {
            SavedResetError::ProviderCooldown(until) => SendError::Declined { until },
            SavedResetError::ProviderDeclined { .. } => SendError::Declined { until: None },
            // An answer that can't be read may be a yes.
            _ => SendError::InDoubt,
        })
    }
}

#[cfg(test)]
#[path = "anthropic_automatic_tests.rs"]
mod tests;
