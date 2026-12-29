use super::{read_error_to_outcome, ClientFailure, VaultClient, VaultReadError};
use quota_core::credential_source::{CopilotUsage, CopilotUsageError, VaultGetError};
use serde_json::{json, Value};

#[cfg(test)]
mod tests;

pub(super) fn unknown_method(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body).is_ok_and(|value| {
        value.get("code").and_then(Value::as_str) == Some("unknown_method")
            && value.get("class").is_none()
            && value.pointer("/error/class").is_none()
    })
}

impl VaultClient {
    pub async fn copilot_usage(
        &self,
        credential_id: &str,
    ) -> Result<CopilotUsage, CopilotUsageError> {
        let body = serde_json::to_vec(&json!({
            "method": "credential.copilot_usage",
            "params": {"credential_id": credential_id},
        }))
        .map_err(|_| fail_closed())?;
        let reply = self
            .state
            .call_routed(body, true, true)
            .await
            .map_err(|error| {
                if error == ClientFailure::CopilotUsageUnsupported {
                    CopilotUsageError::Unsupported
                } else {
                    CopilotUsageError::Vault(error.credential_read_error())
                }
            })?;
        let usage = reply
            .response
            .map_err(|error| CopilotUsageError::Vault(error.credential_read_error()))
            .and_then(|frame| decode_response(&frame.body));
        if matches!(
            usage,
            Err(CopilotUsageError::Vault(VaultGetError::NotFound))
        ) && self.may_hide(reply.recognised_at_reply, credential_id)
        {
            Err(CopilotUsageError::Vault(VaultGetError::Unreachable))
        } else {
            usage
        }
    }
}

fn fail_closed() -> CopilotUsageError {
    CopilotUsageError::Vault(VaultGetError::FailClosed)
}

fn decode_response(body: &[u8]) -> Result<CopilotUsage, CopilotUsageError> {
    let mut reply: Value = serde_json::from_slice(body).map_err(|_| fail_closed())?;
    let result = reply.get_mut("result").ok_or_else(fail_closed)?;
    if let Some(error) = result.get_mut("error") {
        let retry_after_ms = error.get("retry_after_ms").and_then(Value::as_u64);
        let error: VaultReadError =
            serde_json::from_value(error.take()).map_err(|_| fail_closed())?;
        if ["status", "observed_at_ms", "usage"]
            .iter()
            .any(|key| result.get(key).is_some())
        {
            return Err(fail_closed());
        }
        if error.class == "transient" && error.code.as_deref() == Some("rate_limited") {
            let retry_after_ms = retry_after_ms.ok_or_else(fail_closed)?;
            return Err(CopilotUsageError::RateLimited { retry_after_ms });
        }
        return Err(CopilotUsageError::Vault(read_error_to_outcome(
            &error.class,
            error.code.as_deref(),
        )));
    }
    let status = result
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|status| u16::try_from(status).ok())
        .ok_or_else(fail_closed)?;
    let observed_at_ms = result
        .get("observed_at_ms")
        .and_then(Value::as_i64)
        .ok_or_else(fail_closed)?;
    let usage = if status == 200 {
        result.get_mut("usage").map(Value::take)
    } else {
        None
    };
    Ok(CopilotUsage {
        status,
        observed_at_ms,
        usage,
    })
}
