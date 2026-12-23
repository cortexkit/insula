use super::*;
use crate::codex_resets::{normalize_consume_response, SendError, CONSUME_TIMEOUT};
use crate::saved_resets::reading::Inventory;
use crate::saved_resets::{HeldReset, LimitReading, OrderResult, SavedResetOrder};

/// What one poll says about the account. `credits` is absent when they
/// couldn't be read; it carries the time on OpenAI's clock.
pub(super) fn limit_reading(
    snapshot: &CodexUsageSnapshot,
    credits: Option<&(CreditsSnapshot, DateTime<Utc>)>,
    local_now: DateTime<Utc>,
) -> LimitReading {
    let skew = credits.map_or(chrono::Duration::zero(), |(_, now)| *now - local_now);
    let inventory = credits.map(|(credits, _)| Inventory {
        resets: credits
            .available
            .iter()
            .map(|credit| HeldReset {
                id: credit.id.clone(),
                kind: None,
                ends_at: Some(credit.expires_at),
                usable: true,
                left: 1,
                first_request_id: None,
            })
            .collect(),
        unread_ids: Vec::new(),
        // A credit that was listed without an id or an end isn't in the list.
        unnamed: credits.reported_available_count > credits.available.len() as u64
            || credits.available_expiries.len() > credits.available.len(),
        count: u32::try_from(credits.reported_available_count).ok(),
    });
    LimitReading::chatgpt(&snapshot.usage, snapshot.limit_reached, inventory, skew)
}

impl CodexProvider {
    pub(super) async fn send_order(&self, order: SavedResetOrder) -> OrderResult {
        let Ok(coordinator) = self.open_coordinator() else {
            return OrderResult::Failed;
        };
        let resolved = tokio::time::timeout_at(
            order.send_by.into(),
            self.resolve_reset_request(
                &order.handle,
                &order.account_id,
                order.person_id.as_deref(),
            ),
        )
        .await;
        let Ok(Ok(request)) = resolved else {
            return OrderResult::Failed;
        };
        let request = &request;
        coordinator
            .send_automatic(
                PROVIDER_NAME,
                &order.key,
                &order.what,
                &order.gate,
                order.send_by,
                move |request_id, credit_id| self.post_order(request, request_id, credit_id),
            )
            .await
    }

    /// OpenAI's text stays out of every result: it can quote the account.
    async fn post_order(
        &self,
        request: &ResetRequest,
        request_id: String,
        credit_id: String,
    ) -> Result<crate::codex_resets::ConsumeOutcome, SendError> {
        let answer = tokio::time::timeout(
            CONSUME_TIMEOUT,
            self.reset_transport
                .consume_manual(request, &request_id, Some(&credit_id)),
        )
        .await;
        let error = match answer {
            // An answer that can't be read may be a yes.
            Ok(Ok(body)) => {
                return normalize_consume_response(&body).map_err(|_| SendError::InDoubt)
            }
            Ok(Err(error)) => error,
            Err(_) => return Err(SendError::InDoubt),
        };
        request.report_auth_failure(&error);
        Err(SendError::from_failure(&error))
    }
}

#[cfg(test)]
#[path = "codex_automatic_tests.rs"]
mod tests;
