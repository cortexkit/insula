//! Zai usage fetcher — Coding Plan key from the vault or the environment.
//!
//! VERIFICATION: fixture-verified (CodexBar-sourced), NOT live-verified — no
//! Z_AI_API_KEY available. Endpoint, headers, optional success message, team scope,
//! and response shape ported from CodexBar
//! (Sources/CodexBarCore/Providers/Zai/ZaiUsageStats.swift:7-19,21-45,56-124,138-315,318-460,
//! Sources/CodexBarCore/Providers/Zai/ZaiSettingsReader.swift:6-10,12-31,
//! Sources/CodexBarCore/Providers/Zai/ZaiAPIRegion.swift:3-35, and fixture
//! Tests/CodexBarTests/ZaiProviderTests.swift:406-454,457-527). Rides the live-proven http.rs.
//!
//! These upstream paths were verified at CodexBar v0.37.2 and NO LONGER EXIST
//! upstream: the QuickJS plugin-engine migration replaced this provider's
//! Swift fetcher with plugin JS. The citation is kept with its tag rather
//! than deleted -- it is the provenance for a fixture-verified port, and a
//! tagged path is still openable while a bare one sends a reader hunting.
//! Flagged by scripts/parity-citations.py.
//!
//! Two entry rules follow the plugin that replaced it,
//! `Sources/CodexBarCore/Resources/Plugins/zai.js` (`parseLimit` and the
//! `tokenLimits` filter, v0.70.0; fixtures in
//! `Tests/CodexBarTests/ZaiProviderTests.swift` and
//! `Tests/CodexBarTests/ProviderPluginDetailsParityTests.swift`):
//! - `CREDIT_LIMIT` is read as a token limit, with the same unit table. Skipping
//!   it left a credit plan's MCP `TIME_LIMIT` as the headline.
//! - An entry of an unknown type is skipped before `unit`, `number` and
//!   `percentage` are required (v0.69.0, `e9b2823d6`), so one new kind of entry
//!   cannot fail the whole response. The three known types still require them.

use async_trait::async_trait;
use serde::Deserialize;
use std::{future::Future, sync::Arc, time::Duration};

use crate::credential_source::{self, CredentialSource, VaultGetError};
use crate::provider::{CredentialHandle, FetchAttempt, HandlesError};
use crate::vault_handles::{handle_id_names_family, VaultHandleLoader};
use crate::vercel::{default_env, EnvLookup};
use crate::{
    env,
    http::{Header, JsonRequest},
    model::{ExtraWindow, Pool, PoolBasis, PoolFunding, ProviderUsage, RateWindow, Usage},
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "zai";
const API_KEY_ENV: &[&str] = &["Z_AI_API_KEY"];
const BIGMODEL_ORGANIZATION_ENV: &str = "Z_AI_BIGMODEL_ORGANIZATION";
const BIGMODEL_PROJECT_ENV: &str = "Z_AI_BIGMODEL_PROJECT";
const QUOTA_URL_ENV: &str = "Z_AI_QUOTA_URL";
const API_HOST_ENV: &str = "Z_AI_API_HOST";
const DEFAULT_BASE: &str = "https://api.z.ai";
const CHINA_QUOTA_BASE: &str = "https://open.bigmodel.cn";
const QUOTA_PATH: &str = "/api/monitor/usage/quota/limit";
const CHINA_PLAN_FAMILY: &str = "apikey:zhipu-coding-plan";
const BALANCE_URL: &str = "https://www.bigmodel.cn/api/biz/account/query-customer-account-report";

#[derive(Debug, Deserialize)]
struct ZaiQuotaLimitResponse {
    code: i64,
    msg: Option<String>,
    data: Option<ZaiQuotaLimitData>,
    success: bool,
}

#[derive(Debug, Deserialize)]
struct ZaiQuotaLimitData {
    limits: Vec<ZaiLimitRaw>,
}

/// One entry of `data.limits`.
///
/// Only `type` is required at this layer. `unit`, `number` and `percentage` are
/// required of the three types this module reads, and checked there: an entry
/// of a type it does not know (upstream has sent `FUTURE_POINTS_POOL` with only
/// `pointsRemaining`) is skipped before its fields are looked at, so one new
/// kind of entry cannot fail the whole response. Upstream orders the checks the
/// same way (`parseLimit` in `zai.js`, since v0.69.0 `e9b2823d6`).
#[derive(Debug, Deserialize)]
struct ZaiLimitRaw {
    #[serde(rename = "type")]
    limit_type: String,
    unit: Option<i64>,
    number: Option<i64>,
    usage: Option<i64>,
    #[serde(rename = "currentValue")]
    current_value: Option<i64>,
    remaining: Option<i64>,
    percentage: Option<i64>,
    #[serde(rename = "nextResetTime")]
    next_reset_time: Option<i64>,
}

/// The entry types this module reads. `CREDIT_LIMIT` is a token limit in all
/// but name: upstream sorts it into the same list, with the same unit table.
const TOKENS_LIMIT: &str = "TOKENS_LIMIT";
const CREDIT_LIMIT: &str = "CREDIT_LIMIT";
const TIME_LIMIT: &str = "TIME_LIMIT";

#[derive(Clone)]
struct ValidLimit {
    is_model_quota: bool,
    used_percent: f64,
    window_minutes: Option<i64>,
    resets_at: Option<String>,
}

impl ValidLimit {
    fn into_window(self) -> RateWindow {
        RateWindow {
            window_kind: None,
            used_percent: self.used_percent,
            raw_used_percent: None,
            resets_at: self.resets_at,
            window_minutes: self.window_minutes,
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: self
                .is_model_quota
                .then(|| cortexkit_provider_usage::model_scope::ALL.to_string()),
        }
    }
}

/// The limits that no slot holds, as named extras.
///
/// An id is made of the limit's kind and length, so it stays the same whatever
/// the order of the reply. Of two limits with one id the fuller one counts.
fn extra_windows(mut limits: Vec<ValidLimit>) -> Option<Vec<ExtraWindow>> {
    limits.sort_by(|a, b| b.used_percent.total_cmp(&a.used_percent));
    let mut extras: Vec<ExtraWindow> = Vec::new();
    for limit in limits {
        let (kind, title) = if limit.is_model_quota {
            ("tokens", "Token limit")
        } else {
            ("tools", "Tool limit")
        };
        let (id, title) = match limit.window_minutes {
            Some(minutes) => (
                format!("{kind}-{minutes}m"),
                format!("{title} ({} hours)", minutes as f64 / 60.0),
            ),
            None => (kind.to_string(), title.to_string()),
        };
        if extras.iter().any(|extra| extra.id.as_ref() == Some(&id)) {
            continue;
        }
        extras.push(ExtraWindow {
            id: Some(id),
            title: Some(title),
            window: Some(limit.into_window()),
        });
    }
    extras.sort_by_key(|extra| extra.id.clone());
    (!extras.is_empty()).then_some(extras)
}

struct ZaiTeamContext {
    organization: String,
    project: String,
}

struct ZaiRequestSpec {
    url: String,
    headers: Vec<Header>,
    timeout: Option<Duration>,
}

impl ZaiRequestSpec {
    fn into_json_request(self) -> JsonRequest {
        let request = self
            .headers
            .into_iter()
            .fold(JsonRequest::get(self.url), |request, header| {
                request.header(header)
            });
        match self.timeout {
            Some(timeout) => request.timeout(timeout),
            None => request,
        }
    }

    #[cfg(test)]
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
    }
}

fn get_used_percent(
    limit: Option<i64>,
    remaining: Option<i64>,
    current_value: Option<i64>,
    percentage: i64,
) -> f64 {
    if let Some(limit_val) = limit {
        if limit_val > 0 {
            let mut used_raw = None;
            if let Some(rem) = remaining {
                let used_from_remaining = limit_val - rem;
                if let Some(curr) = current_value {
                    used_raw = Some(used_from_remaining.max(curr));
                } else {
                    used_raw = Some(used_from_remaining);
                }
            } else if let Some(curr) = current_value {
                used_raw = Some(curr);
            }
            if let Some(used) = used_raw {
                let used_clamped = used.clamp(0, limit_val);
                let percent = (used_clamped as f64 / limit_val as f64) * 100.0;
                return percent.clamp(0.0, 100.0);
            }
        }
    }
    // Clamped on the same terms as the computed branch above. This upstream
    // omits or misreports its quota fields, and the percentage it supplies
    // directly can fall outside 0..=100 -- which reaches consumers as a
    // capacity reading and would price an account as more or less exhausted
    // than any real window can be.
    (percentage as f64).clamp(0.0, 100.0)
}

fn get_window_minutes(unit: i64, number: i64) -> Option<i64> {
    if number <= 0 {
        return None;
    }
    match unit {
        5 => Some(number),
        3 => Some(number * 60),
        1 => Some(number * 24 * 60),
        6 => Some(number * 7 * 24 * 60),
        _ => None,
    }
}

/// The window length of a `TIME_LIMIT` entry, where the upstream states one.
///
/// These entries carry the same `unit`/`number` pair as token limits, so a
/// stated duration is read the same way. Two cases are refused:
///
/// A `number` of one minute is a marker rather than a duration. Payloads
/// carrying it pair it with a reset weeks out, which no one-minute window could
/// have -- so reading it literally would publish a cadence contradicted by the
/// reset beside it, and would disable the reset check that uses the length as
/// its ceiling.
///
/// An unstated duration yields nothing. The upstream reference substitutes a
/// thirty-day constant here; that is a guess about the account's plan, and a
/// fabricated cadence is worse than an absent one -- absent is a state
/// consumers already handle, whereas a wrong one is acted on.
fn time_limit_window_minutes(unit: i64, number: i64) -> Option<i64> {
    const UNIT_MINUTES: i64 = 5;
    if unit == UNIT_MINUTES && number == 1 {
        return None;
    }
    get_window_minutes(unit, number)
}

/// Normalize the quota limit response body to [`Usage`]. Pure — unit-testable.
pub fn normalize_usage(body: &[u8]) -> Result<Usage, FetchError> {
    let response: ZaiQuotaLimitResponse = serde_json::from_slice(body)
        .map_err(|e| FetchError::Decode(format!("zai quota limit not decodable: {e}")))?;

    if !response.success || response.code != 200 {
        let message = response
            .msg
            .as_deref()
            .map(str::trim)
            .filter(|message| !message.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("zai quota API returned code {}", response.code));
        return Err(FetchError::Upstream(format!(
            "zai API error: code={}, msg={message}",
            response.code
        )));
    }

    let data = response
        .data
        .ok_or_else(|| FetchError::Decode("zai response missing data".to_string()))?;

    let mut token_limits = Vec::new();
    let mut time_limit = None;
    let mut further: Vec<ValidLimit> = Vec::new();

    for limit in data.limits {
        let is_token_limit = limit.limit_type == TOKENS_LIMIT || limit.limit_type == CREDIT_LIMIT;
        let is_time_limit = limit.limit_type == TIME_LIMIT;
        // Unknown types are skipped BEFORE their fields are required.
        if !is_token_limit && !is_time_limit {
            continue;
        }
        let (Some(unit), Some(number), Some(percentage)) =
            (limit.unit, limit.number, limit.percentage)
        else {
            return Err(FetchError::Decode(format!(
                "zai {} entry missing unit, number or percentage",
                limit.limit_type
            )));
        };
        let resets_at = limit
            .next_reset_time
            .and_then(|ms| env::epoch_to_iso8601(ms / 1000));
        let used_percent = get_used_percent(
            limit.usage,
            limit.remaining,
            limit.current_value,
            percentage,
        );
        let window_minutes = if is_token_limit {
            get_window_minutes(unit, number)
        } else {
            time_limit_window_minutes(unit, number)
        };
        let valid = ValidLimit {
            is_model_quota: is_token_limit,
            used_percent,
            window_minutes,
            resets_at,
        };
        if is_token_limit {
            token_limits.push(valid);
        } else {
            further.extend(time_limit.replace(valid));
        }
    }

    let mut token_limit = None;
    let mut session_token_limit = None;

    if token_limits.len() >= 2 {
        token_limits.sort_by_key(|limit| limit.window_minutes.unwrap_or(i64::MAX));
        session_token_limit = Some(token_limits.remove(0));
        token_limit = token_limits.pop();
    } else if !token_limits.is_empty() {
        token_limit = Some(token_limits.remove(0));
    }
    further.extend(token_limits);

    let primary = token_limit
        .clone()
        .or(time_limit.clone())
        .map(ValidLimit::into_window);

    let secondary = if token_limit.is_some() && time_limit.is_some() {
        time_limit.map(ValidLimit::into_window)
    } else {
        None
    };

    let tertiary = session_token_limit.map(ValidLimit::into_window);

    Ok(Usage {
        unmetered_pools: None,
        primary,
        secondary,
        tertiary,
        extra_rate_windows: extra_windows(further),
    })
}

fn resolve_quota_url() -> String {
    if let Some(quota_url) = env::first_env(&[QUOTA_URL_ENV]) {
        return quota_url;
    }
    if let Some(api_host) = env::first_env(&[API_HOST_ENV]) {
        let trimmed = api_host.trim().trim_end_matches('/');
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            if let Ok(url) = reqwest::Url::parse(trimmed) {
                if url.path() == "" || url.path() == "/" {
                    return format!("{trimmed}{QUOTA_PATH}");
                }
                return trimmed.to_string();
            }
            return trimmed.to_string();
        } else {
            return format!("https://{trimmed}{QUOTA_PATH}");
        }
    }
    format!("{DEFAULT_BASE}{QUOTA_PATH}")
}

fn team_context_from_env() -> Option<ZaiTeamContext> {
    team_context_from(|key| std::env::var_os(key))
}

fn team_context_from(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<ZaiTeamContext> {
    Some(ZaiTeamContext {
        organization: env::first_env_from(&[BIGMODEL_ORGANIZATION_ENV], &lookup)?,
        project: env::first_env_from(&[BIGMODEL_PROJECT_ENV], lookup)?,
    })
}

fn team_scope_url(raw_url: &str) -> Result<String, FetchError> {
    let mut url = reqwest::Url::parse(raw_url)
        .map_err(|error| FetchError::Upstream(format!("invalid zai quota URL: {error}")))?;
    let existing_query: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(name, _)| name != "type")
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    url.set_query(None);
    url.query_pairs_mut()
        .extend_pairs(existing_query)
        .append_pair("type", "2");
    Ok(url.to_string())
}

fn build_quota_request(
    api_key: &str,
    url: String,
    team_context: Option<ZaiTeamContext>,
) -> Result<ZaiRequestSpec, FetchError> {
    let mut headers = vec![Header::new("Authorization", format!("Bearer {api_key}"))];
    let url = if let Some(team_context) = team_context {
        headers.push(Header::new(
            "Bigmodel-Organization",
            team_context.organization,
        ));
        headers.push(Header::new("Bigmodel-Project", team_context.project));
        team_scope_url(&url)?
    } else {
        url
    };

    Ok(ZaiRequestSpec {
        url,
        headers,
        timeout: None,
    })
}

fn is_china_personal_request(request: &ZaiRequestSpec) -> bool {
    let Ok(url) = reqwest::Url::parse(&request.url) else {
        return false;
    };
    // Host overrides also permit proxies. Only a direct CN quota request authorizes
    // sending the same key to the fixed CN balance endpoint.
    url.scheme() == "https"
        && url.host_str() == Some("open.bigmodel.cn")
        && !url
            .query_pairs()
            .any(|(name, value)| name == "type" && value != "1")
        && !request.headers.iter().any(|header| {
            header.name.eq_ignore_ascii_case("Bigmodel-Organization")
                || header.name.eq_ignore_ascii_case("Bigmodel-Project")
        })
}

fn is_no_coding_plan(body: &[u8]) -> bool {
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    root["success"] == false
        && root["code"].as_f64() == Some(500.0)
        && root["msg"] == "当前用户不存在coding plan"
}

#[derive(Deserialize)]
struct ZaiBalanceResponse {
    success: bool,
    data: Option<ZaiBalanceData>,
}

#[derive(Deserialize)]
struct ZaiBalanceData {
    // Keep decimal lexemes intact: a plain JSON number rounds through binary floats.
    #[serde(rename = "availableBalance")]
    available_balance: Option<Box<serde_json::value::RawValue>>,
    balance: Option<Box<serde_json::value::RawValue>>,
}

fn normalize_balance(body: &[u8]) -> Option<Pool> {
    let response: ZaiBalanceResponse = serde_json::from_slice(body).ok()?;
    if !response.success {
        return None;
    }
    let data = response.data?;
    let amount = |raw: &serde_json::value::RawValue| {
        let text = raw.get();
        let decimal = if text.starts_with('"') {
            serde_json::from_str::<String>(text).ok()?
        } else {
            text.to_owned()
        };
        crate::money::parse_amount(&decimal, "CNY")
    };
    let remaining = data
        .available_balance
        .as_deref()
        .and_then(amount)
        .or_else(|| data.balance.as_deref().and_then(amount))?;
    Some(Pool {
        id: "account_balance".to_owned(),
        label: "Account balance".to_owned(),
        // The report aggregates purchased and granted credit, without a live split.
        funding: PoolFunding::Unknown,
        remaining: Some(remaining),
        total: None,
        basis: PoolBasis::Reported,
        spendable: None,
        resets_at: None,
        expires_at: None,
        unlimited: None,
    })
}

async fn fetch_usage_with<F, Fut>(
    api_key: &str,
    request: ZaiRequestSpec,
    mut send: F,
) -> Result<ProviderUsage, FetchError>
where
    F: FnMut(ZaiRequestSpec) -> Fut,
    Fut: Future<Output = Result<(u16, Vec<u8>), FetchError>>,
{
    let china_personal = is_china_personal_request(&request);
    let (status, body) = send(request).await?;
    let quota_error = match normalize_usage(&body) {
        Ok(usage) => return Ok(ProviderUsage::healthy(PROVIDER_NAME, None, "api", usage)),
        Err(error) => error,
    };
    if status == 200 && china_personal && is_no_coding_plan(&body) {
        let request = ZaiRequestSpec {
            url: BALANCE_URL.to_owned(),
            headers: vec![Header::bearer(api_key)],
            // Match the optional upstream lookup's bound, below the fetch deadline.
            timeout: Some(Duration::from_secs(5)),
        };
        if let Ok((200, balance)) = send(request).await {
            if let Some(pool) = normalize_balance(&balance) {
                let mut usage =
                    ProviderUsage::healthy(PROVIDER_NAME, None, "api", Usage::default());
                usage.spend = Some(vec![pool]);
                return Ok(usage);
            }
        }
    }
    // An unreadable balance must not replace or reclassify the quota failure.
    Err(quota_error)
}

/// The Zai usage provider.
pub struct ZaiProvider {
    http: reqwest::Client,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    global_base: String,
    china_base: String,
    /// Only for [`Self::own_key_is_meant`]; tests put their own in.
    env: EnvLookup,
}

impl ZaiProvider {
    pub fn new() -> Self {
        Self::new_with_handle_loader(None, Arc::new(VaultHandleLoader::default()))
    }

    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            http: crate::http::provider_client(),
            credential_source,
            handle_loader,
            env: default_env(),
            global_base: DEFAULT_BASE.to_string(),
            china_base: CHINA_QUOTA_BASE.to_string(),
        }
    }

    /// Whether the variables hold a key together with a team or an address of the
    /// person's own. A stored key can't be read with either of them, so it would
    /// show somebody's personal plan, or an error, in place of what they chose.
    fn own_key_is_meant(&self) -> bool {
        let set = |names: &[&str]| names.iter().any(|name| (self.env)(name).is_some());
        set(API_KEY_ENV)
            && set(&[
                BIGMODEL_ORGANIZATION_ENV,
                BIGMODEL_PROJECT_ENV,
                QUOTA_URL_ENV,
                API_HOST_ENV,
            ])
    }

    async fn fetch_vault(&self, handle: &CredentialHandle) -> FetchAttempt {
        let Some(source) = self.credential_source.as_ref() else {
            return FetchAttempt::unverified_vault_failure(VaultGetError::Permanent);
        };
        let mut credential = match credential_source::get_vault_credential(
            source,
            handle,
            credential_source::VAULT_READ_MIN_TTL_MS,
        )
        .await
        {
            Ok(credential) => credential,
            Err(error) => return FetchAttempt::unverified_vault_failure(error),
        };
        let api_key = match credential_source::take_utf8_payload(&mut credential.payload) {
            Ok(key) => key,
            Err(error) => return FetchAttempt::failure(None, Some("vault".to_string()), error),
        };
        // The catalogue keys name a region, not a local team or proxy. The
        // personal balance endpoint at another host is only for local keys.
        let base = if handle
            .vault_credential_id()
            .is_some_and(|id| handle_id_names_family(id, CHINA_PLAN_FAMILY))
        {
            &self.china_base
        } else {
            &self.global_base
        };
        let result = JsonRequest::get(format!("{base}{QUOTA_PATH}"))
            .bearer(&api_key)
            .send_provider_status_first(&self.http, PROVIDER_NAME)
            .await
            .and_then(|response| normalize_usage_for_key(&response.body, &api_key));
        match result {
            Ok(usage) => FetchAttempt::success(None, "vault", usage),
            Err(error) => {
                credential_source::report_vault_auth_failure(
                    Some(source),
                    handle,
                    credential.record_version,
                    &error,
                );
                FetchAttempt::failure(None, Some("vault".to_string()), error)
            }
        }
    }
}

fn normalize_usage_for_key(body: &[u8], api_key: &str) -> Result<Usage, FetchError> {
    // An API refusal can arrive as HTTP success, with arbitrary text in `msg`.
    // Protect the sent key there just as for non-2xx responses.
    normalize_usage(body).map_err(|error| match error {
        FetchError::Upstream(message) => FetchError::Upstream(
            crate::http::scrubbed_refusal_excerpt(message.as_bytes(), [api_key]),
        ),
        other => other,
    })
}

impl Default for ZaiProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl UsageProvider for ZaiProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() && !self.own_key_is_meant() {
            let handles = self.handle_loader.zai_handles()?;
            if !handles.is_empty() {
                return Ok(handles);
            }
        }
        Ok(vec![CredentialHandle::implicit()])
    }

    fn own_key_replaces(&self, _family: &str) -> bool {
        self.own_key_is_meant()
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.is_vault() {
            return self.fetch_vault(handle).await;
        }
        let result: Result<ProviderUsage, FetchError> = async {
            let api_key = env::first_env(API_KEY_ENV)
                .ok_or_else(|| FetchError::NoSession(format!("none of {API_KEY_ENV:?} is set")))?;
            let request =
                build_quota_request(&api_key, resolve_quota_url(), team_context_from_env())?;

            fetch_usage_with(&api_key, request, |request| async move {
                let response = request.into_json_request().send_full(&self.http).await?;
                Ok((response.status, response.body))
            })
            .await
        }
        .await;
        FetchAttempt::from_provider_usage(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quota_refusal_inside_http_success_keeps_the_reason_without_the_key() {
        let body = br#"{"success":false,"code":500,"msg":"plan unavailable for fixture-key"}"#;
        let error = normalize_usage_for_key(body, "fixture-key").unwrap_err();
        assert!(
            matches!(error, FetchError::Upstream(message) if message == "zai API error: code=500, msg=plan unavailable for [redacted]")
        );
    }

    /// A team or an own address only goes with the key in the variable, so a stored
    /// key must not take its place then. The key alone gives way, as elsewhere.
    #[test]
    fn the_key_in_the_variable_goes_first_with_a_team_or_an_own_address() {
        use crate::credential_source::testkit::{credential, fixed_read};

        const KEY: &str = "Z_AI_API_KEY";
        let stored = "apikey:zai:fixture";
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[(stored, "apikey")]);
        let (source, _) = fixed_read(Ok(credential(b"stored-plan-key", 4)));
        let mut provider = ZaiProvider::new_with_handle_loader(Some(source), loader);
        let own = CredentialHandle::implicit();
        let vault = CredentialHandle::scoped(stored, "apikey");
        let cases: [(&'static [&'static str], &CredentialHandle); 6] = [
            (&[KEY, "Z_AI_BIGMODEL_ORGANIZATION"], &own),
            (&[KEY, "Z_AI_BIGMODEL_PROJECT"], &own),
            (&[KEY, "Z_AI_QUOTA_URL"], &own),
            (&[KEY, "Z_AI_API_HOST"], &own),
            (&[KEY], &vault),
            (&["Z_AI_BIGMODEL_ORGANIZATION", "Z_AI_QUOTA_URL"], &vault),
        ];
        for (set, read) in cases {
            provider.env = Arc::new(move |name| set.contains(&name).then(|| "fixture".into()));
            let handles = provider.handles().unwrap();
            assert_eq!(handles, std::slice::from_ref(read), "{set:?}");
            // Two stored keys that can't be told apart don't matter to it either.
            assert_eq!(provider.own_key_replaces("apikey:zai"), read == &own);
        }
    }

    #[tokio::test]
    async fn stored_zai_plan_keys_use_their_own_region_and_the_global_key_wins() {
        use crate::credential_source::testkit::{credential, fixed_read};

        let global = "apikey:zai:fixture";
        let china = "apikey:zhipu-coding-plan:fixture";
        for id in [global, china] {
            let body = br#"{"success":true,"code":200,"data":{"limits":[{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":25}]}}"#;
            let (base, request) = crate::loopback::serve_once(200, body.to_vec()).await;
            let loader = Arc::new(VaultHandleLoader::default());
            loader.install_rows_for_test(&[(id, "apikey")]);
            let (source, _) = fixed_read(Ok(credential(b"stored-plan-key", 4)));
            let mut provider =
                ZaiProvider::new_with_handle_loader(Some(source), Arc::clone(&loader));
            if id == global {
                provider.global_base = base;
                provider.china_base = "http://127.0.0.1:9".to_string();
            } else {
                provider.china_base = base;
                provider.global_base = "http://127.0.0.1:9".to_string();
            }
            let handles = provider.handles().unwrap();
            assert_eq!(handles, [CredentialHandle::scoped(id, "apikey")]);
            let attempt = provider.fetch_handle(&handles[0]).await;
            assert!(attempt.usage.is_ok());
            assert_eq!(attempt.source.as_deref(), Some("vault"));
            let request = request.await.unwrap().to_ascii_lowercase();
            assert!(request.starts_with("get /api/monitor/usage/quota/limit "));
            assert!(request.contains("authorization: bearer stored-plan-key"));
            assert!(
                !request.contains("bigmodel-organization") && !request.contains("bigmodel-project")
            );

            loader.install_rows_for_test(&[(china, "apikey"), (global, "apikey")]);
            assert_eq!(
                provider.handles().unwrap(),
                [CredentialHandle::scoped(global, "apikey")]
            );
        }
    }

    // Fixture bodies from CodexBar v0.83.0, TestsPlugin/ZaiPluginBalanceTests.swift
    // (null fallback, prepaid-only success, and unavailable balance).
    const NO_CODING_PLAN: &str =
        r#"{"code":500,"msg":"当前用户不存在coding plan","success":false}"#;
    const PREPAID_BALANCE: &str =
        r#"{"code":200,"success":true,"data":{"availableBalance":8.663060440}}"#;
    const CN_QUOTA_URL: &str = "https://open.bigmodel.cn/api/monitor/usage/quota/limit";

    async fn fetch_fixture(
        url: &str,
        team: Option<ZaiTeamContext>,
        quota: (u16, &str),
        balance: Result<(u16, &str), FetchError>,
    ) -> (Result<ProviderUsage, FetchError>, Vec<ZaiRequestSpec>) {
        let response = |(status, body): (u16, &str)| {
            if (200..300).contains(&status) {
                Ok((status, body.as_bytes().to_vec()))
            } else {
                Err(crate::http::status_error(status, body.as_bytes()))
            }
        };
        let mut responses =
            std::collections::VecDeque::from([response(quota), balance.and_then(response)]);
        let mut requests = Vec::new();
        let request = build_quota_request("fixture-key", url.to_owned(), team).unwrap();
        let result = fetch_usage_with("fixture-key", request, |request| {
            requests.push(request);
            std::future::ready(responses.pop_front().expect("unexpected request"))
        })
        .await;
        (result, requests)
    }

    #[tokio::test]
    async fn cn_prepaid_only_reports_exact_balance_without_windows() {
        let (result, requests) = fetch_fixture(
            CN_QUOTA_URL,
            None,
            (200, NO_CODING_PLAN),
            Ok((200, PREPAID_BALANCE)),
        )
        .await;
        let usage = result.unwrap();
        assert_eq!(
            serde_json::to_value(usage.usage).unwrap(),
            serde_json::json!({})
        );
        let pools = usage.spend.unwrap();
        assert_eq!(pools.len(), 1);
        let pool = &pools[0];
        let amount = pool.remaining.as_ref().unwrap();
        assert_eq!(amount.unit, "CNY");
        assert_eq!(amount.minor, 8_663_060_440);
        assert_eq!(amount.exponent, 9);
        assert_eq!(pool.basis, PoolBasis::Reported);
        assert_eq!(pool.funding, PoolFunding::Unknown);
        assert!(pool.resets_at.is_none());
        assert!(pool.spendable.is_none());
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].url, CN_QUOTA_URL);
        assert_eq!(requests[1].url, BALANCE_URL);
        assert_eq!(
            requests[1].header("Authorization"),
            Some("Bearer fixture-key")
        );
        assert_eq!(requests[1].headers.len(), 1);
        assert_eq!(requests[1].timeout, Some(Duration::from_secs(5)));
    }

    #[tokio::test]
    async fn cn_null_available_balance_falls_back_to_balance() {
        let balance = r#"{
          "code": 200,
          "success": true,
          "data": {
            "balance": 42.5,
            "availableBalance": null,
            "rechargeAmount": null,
            "giveAmount": 5.0,
            "totalSpendAmount": null
          }
        }"#;
        let (result, requests) = fetch_fixture(
            CN_QUOTA_URL,
            None,
            (200, NO_CODING_PLAN),
            Ok((200, balance)),
        )
        .await;
        let pools = result.unwrap().spend.unwrap();
        assert_eq!(
            pools.len(),
            1,
            "provenance totals are not separate balances"
        );
        let amount = pools[0].remaining.as_ref().unwrap();
        assert_eq!(amount.minor, 425);
        assert_eq!(amount.exponent, 1);
        assert_eq!(amount.unit, "CNY");
        assert_eq!(requests.len(), 2);
    }

    #[test]
    fn a_balance_prefers_available_and_never_turns_absence_into_zero() {
        for (data, minor, exponent) in [
            (r#"{"availableBalance":40.0,"balance":42.5}"#, 400, 1),
            (r#"{"balance":42.5}"#, 425, 1),
            (r#"{"availableBalance":"NaN","balance":42.5}"#, 425, 1),
            (r#"{"availableBalance":0,"balance":42.5}"#, 0, 0),
            (r#"{"availableBalance":"0.000000001"}"#, 1, 9),
            (
                r#"{"availableBalance":9007199254740993}"#,
                9_007_199_254_740_993,
                0,
            ),
        ] {
            let body = format!(r#"{{"success":true,"data":{data}}}"#);
            let amount = normalize_balance(body.as_bytes())
                .unwrap()
                .remaining
                .unwrap();
            assert_eq!((amount.minor, amount.exponent), (minor, exponent), "{data}");
        }
    }

    #[tokio::test]
    async fn a_healthy_china_quota_does_not_request_balance() {
        let quota = r#"{
          "code": 200,
          "success": true,
          "data": {
            "limits": [
              { "type": "TOKENS_LIMIT", "unit": 5, "number": 300, "percentage": 42,
                "usage": 1000, "remaining": 580, "nextResetTime": 1756000000 }
            ]
          }
        }"#;
        let (result, requests) =
            fetch_fixture(CN_QUOTA_URL, None, (200, quota), Ok((200, PREPAID_BALANCE))).await;
        let usage = result.unwrap();
        assert_eq!(usage.usage.unwrap().primary.unwrap().used_percent, 42.0);
        assert!(usage.spend.is_none());
        assert_eq!(requests.len(), 1);
    }

    #[tokio::test]
    async fn cn_unreadable_balance_keeps_the_original_quota_failure() {
        for balance in [
            Ok((200, "{}")),
            Ok((200, "not json")),
            Ok((200, r#"{"success":false,"data":{"availableBalance":10}}"#)),
            Ok((
                200,
                r#"{"success":true,"data":{"availableBalance":null,"balance":null}}"#,
            )),
            Ok((200, r#"{"success":true,"data":{}}"#)),
            Ok((
                200,
                r#"{"success":true,"data":{"availableBalance":"NaN","balance":"Infinity"}}"#,
            )),
            Ok((500, PREPAID_BALANCE)),
            Err(FetchError::Upstream(
                "balance transport unavailable".to_owned(),
            )),
        ] {
            let (result, requests) =
                fetch_fixture(CN_QUOTA_URL, None, (200, NO_CODING_PLAN), balance).await;
            let error = result.unwrap_err();
            assert!(matches!(error, FetchError::Upstream(_)));
            assert_eq!(
                error.to_string(),
                normalize_usage(NO_CODING_PLAN.as_bytes())
                    .unwrap_err()
                    .to_string()
            );
            assert_eq!(requests.len(), 2);
        }
    }

    #[tokio::test]
    async fn a_different_quota_error_never_requests_balance() {
        for quota in [
            r#"{"code":500,"msg":"another error","success":false}"#,
            r#"{"code":501,"msg":"当前用户不存在coding plan","success":false}"#,
            r#"{"code":"500","msg":"当前用户不存在coding plan","success":false}"#,
            r#"{"code":500,"msg":"当前用户不存在coding plan ","success":false}"#,
            r#"{"code":500,"msg":"当前用户不存在coding plan","success":true}"#,
        ] {
            let (result, requests) =
                fetch_fixture(CN_QUOTA_URL, None, (200, quota), Ok((200, PREPAID_BALANCE))).await;
            assert!(result.is_err(), "{quota}");
            assert_eq!(requests.len(), 1, "{quota}");
        }
    }

    #[tokio::test]
    async fn global_team_and_untrusted_endpoints_never_request_balance() {
        for url in [
            "https://api.z.ai/api/monitor/usage/quota/limit",
            "https://quota-proxy.test/api/monitor/usage/quota/limit",
            "https://open.bigmodel.cn.example/api/monitor/usage/quota/limit",
            "http://open.bigmodel.cn/api/monitor/usage/quota/limit",
            "https://open.bigmodel.cn/api/monitor/usage/quota/limit?type=2",
        ] {
            let (result, requests) =
                fetch_fixture(url, None, (200, NO_CODING_PLAN), Ok((200, PREPAID_BALANCE))).await;
            assert!(result.is_err(), "{url}");
            assert_eq!(requests.len(), 1, "{url}");
        }
        let team = ZaiTeamContext {
            organization: "fixture-organization".to_owned(),
            project: "fixture-project".to_owned(),
        };
        let (result, requests) = fetch_fixture(
            CN_QUOTA_URL,
            Some(team),
            (200, NO_CODING_PLAN),
            Ok((200, PREPAID_BALANCE)),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(requests.len(), 1);
    }

    #[tokio::test]
    async fn an_http_500_never_requests_balance() {
        let (result, requests) = fetch_fixture(
            CN_QUOTA_URL,
            None,
            (500, NO_CODING_PLAN),
            Ok((200, PREPAID_BALANCE)),
        )
        .await;
        assert_eq!(requests.len(), 1);
        assert_eq!(
            result.unwrap_err().to_string(),
            crate::http::status_error(500, NO_CODING_PLAN.as_bytes()).to_string()
        );
    }

    #[test]
    fn normalizes_quota_limit_payload() {
        let body = br#"{
            "code": 200,
            "msg": "success",
            "success": true,
            "data": {
                "planName": "Pro",
                "limits": [
                    {
                        "type": "TOKENS_LIMIT",
                        "unit": 3,
                        "number": 5,
                        "usage": 100000,
                        "currentValue": 20000,
                        "remaining": 80000,
                        "percentage": 20,
                        "nextResetTime": 1782135879000
                    },
                    {
                        "type": "TIME_LIMIT",
                        "unit": 1,
                        "number": 30,
                        "usage": 100,
                        "currentValue": 10,
                        "remaining": 90,
                        "percentage": 10,
                        "nextResetTime": 1782135879000
                    }
                ]
            }
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 20.0);
        assert_eq!(primary.window_minutes, Some(300)); // 5 hours = 300 minutes
        assert_eq!(primary.resets_at.as_deref(), Some("2026-06-22T13:44:39Z"));

        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 10.0);
        // Derived from the entry's own `unit: 1` (days) and `number: 30`, not
        // assumed. It coincides with the thirty-day constant the upstream
        // reference substitutes when nothing is stated, which is why the
        // marker case below is asserted separately.
        assert_eq!(secondary.window_minutes, Some(43_200));
        assert_eq!(secondary.resets_at.as_deref(), Some("2026-06-22T13:44:39Z"));

        assert!(usage.tertiary.is_none());
    }

    #[test]
    fn normalizes_bigmodel_cn_payload_without_msg() {
        let body = br#"{
          "code": 200,
          "data": {
            "limits": [
              {
                "type": "TIME_LIMIT",
                "unit": 5,
                "number": 1,
                "usage": 1000,
                "currentValue": 147,
                "remaining": 853,
                "percentage": 14,
                "nextResetTime": 1784706344993,
                "usageDetails": [
                  { "modelCode": "search-prime", "usage": 84 },
                  { "modelCode": "web-reader", "usage": 41 },
                  { "modelCode": "zread", "usage": 8 }
                ]
              },
              {
                "type": "TOKENS_LIMIT",
                "unit": 3,
                "number": 5,
                "percentage": 8,
                "nextResetTime": 1783049703178
              },
              {
                "type": "TOKENS_LIMIT",
                "unit": 6,
                "number": 1,
                "percentage": 7,
                "nextResetTime": 1783496744998
              }
            ],
            "level": "pro"
          },
          "success": true
        }"#;

        let usage = normalize_usage(body).unwrap();

        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 7.0);
        assert_eq!(primary.window_minutes, Some(10_080));
        assert_eq!(primary.resets_at.as_deref(), Some("2026-07-08T07:45:44Z"));

        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 14.7);
        // This entry's `unit: 5` (minutes) with `number: 1` is a marker, not a
        // one-minute window -- its own reset is weeks out. See
        // `a_time_limit_publishes_a_stated_window_and_refuses_a_marker`.
        assert_eq!(secondary.window_minutes, None);
        assert_eq!(secondary.resets_at.as_deref(), Some("2026-07-22T07:45:44Z"));

        let tertiary = usage.tertiary.unwrap();
        assert_eq!(tertiary.used_percent, 8.0);
        assert_eq!(tertiary.window_minutes, Some(300));
        assert_eq!(tertiary.resets_at.as_deref(), Some("2026-07-03T03:35:03Z"));
        assert!(usage.extra_rate_windows.is_none());
    }

    /// The three slots keep the longest and the shortest model limit and one tool
    /// limit. Any further one is a named extra, whatever the reply's order.
    #[test]
    fn a_limit_beyond_the_slots_is_a_named_extra() {
        let session = r#"{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":8}"#;
        let day = r#"{"type":"TOKENS_LIMIT","unit":1,"number":1,"percentage":100}"#;
        let same_day = r#"{"type":"CREDIT_LIMIT","unit":3,"number":24,"percentage":60}"#;
        let week = r#"{"type":"TOKENS_LIMIT","unit":6,"number":1,"percentage":7}"#;
        let tools = r#"{"type":"TIME_LIMIT","unit":1,"number":30,"percentage":14}"#;
        let more_tools = r#"{"type":"TIME_LIMIT","unit":1,"number":1,"percentage":90}"#;
        for limits in [
            [session, day, same_day, week, more_tools, tools],
            [week, more_tools, same_day, day, tools, session],
        ] {
            let body = format!(
                r#"{{"code":200,"success":true,"data":{{"limits":[{}]}}}}"#,
                limits.join(",")
            );
            let usage = normalize_usage(body.as_bytes()).unwrap();
            assert_eq!(usage.primary.unwrap().used_percent, 7.0);
            assert_eq!(usage.secondary.unwrap().used_percent, 14.0);
            assert_eq!(usage.tertiary.unwrap().used_percent, 8.0);
            let extras: Vec<_> = usage
                .extra_rate_windows
                .unwrap()
                .into_iter()
                .map(|extra| {
                    let window = extra.window.unwrap();
                    (
                        extra.id.unwrap(),
                        extra.title.unwrap(),
                        window.used_percent,
                        window.model_scope,
                    )
                })
                .collect();
            assert_eq!(
                extras,
                [
                    (
                        "tokens-1440m".to_string(),
                        "Token limit (24 hours)".to_string(),
                        100.0,
                        Some("all".to_string())
                    ),
                    (
                        "tools-1440m".to_string(),
                        "Tool limit (24 hours)".to_string(),
                        90.0,
                        None
                    ),
                ]
            );
        }
    }

    /// A credit-limit plan headlines its credit quota, not its MCP limit (the
    /// `TIME_LIMIT` entry, which meters MCP tool calls such as web search).
    ///
    /// Upstream has read `CREDIT_LIMIT` as a token limit since before v0.60.0
    /// (`zai.js`, the `tokenLimits` filter). Skipping it left the `TIME_LIMIT`
    /// alone, and a lone time limit is promoted to `primary` -- so a credit plan
    /// published its MCP tool quota as the account's headline and dropped the
    /// credit quota entirely.
    #[test]
    fn a_credit_limit_plan_headlines_its_credit_quota_not_the_mcp_limit() {
        let body = br#"{"code":200,"success":true,"data":{"limits":[
            {"type":"CREDIT_LIMIT","unit":3,"number":5,"percentage":25,
             "nextResetTime":1785816000000},
            {"type":"TIME_LIMIT","unit":5,"number":1,"usage":1000,"currentValue":220,
             "remaining":780,"percentage":22}
        ]}}"#;
        let usage = normalize_usage(body).unwrap();

        let primary = usage.primary.expect("the credit quota is the headline");
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.window_minutes, Some(300));

        let secondary = usage.secondary.expect("the MCP limit is still published");
        assert_eq!(secondary.used_percent, 22.0);
        assert_eq!(secondary.window_minutes, None, "the one-minute marker");
        assert!(usage.tertiary.is_none());
    }

    /// A `CREDIT_LIMIT` takes its window from the same unit table as a token
    /// limit, and sorts with the token limits.
    ///
    /// Upstream fixtures: `zaiCreditQuota` (ProviderPluginDetailsParityTests.swift,
    /// two credit limits at 5 hours and 1 week), `plugin preserves rolling 30-day
    /// limits without MCP semantics` (a 30-day credit limit is not mistaken for
    /// the MCP tool quota) and `explicit zero usage remains a real quota
    /// window` (ZaiProviderTests.swift), each run with `CREDIT_LIMIT`. Slot layout
    /// is this module's own (longest token limit primary, shortest tertiary), not
    /// upstream's; only the window lengths and percents are compared.
    #[test]
    fn a_credit_limit_reads_like_a_token_limit() {
        let golden = br#"{"code":200,"msg":"success","success":true,"data":{"level":"lite","limits":[
          {"type":"CREDIT_LIMIT","unit":3,"number":5,"usage":2000,"currentValue":100,"remaining":1900,
           "percentage":5,"nextResetTime":1786073946574},
          {"type":"CREDIT_LIMIT","unit":6,"number":1,"usage":10000,"currentValue":1000,"remaining":9000,
           "percentage":10,"nextResetTime":1786660486998}
        ]}}"#;
        let usage = normalize_usage(golden).unwrap();
        let primary = usage.primary.expect("the weekly credit limit");
        assert_eq!(primary.used_percent, 10.0);
        assert_eq!(primary.window_minutes, Some(10_080));
        let tertiary = usage.tertiary.expect("the five-hour credit limit");
        assert_eq!(tertiary.used_percent, 5.0);
        assert_eq!(tertiary.window_minutes, Some(300));
        assert!(usage.secondary.is_none(), "no MCP limit in this payload");
        // No counts are derived: the provider's `usage`/`remaining` feed the
        // percent only, as for a token limit.
        assert_eq!(primary.used_count, None);
        assert_eq!(primary.total_count, None);

        let single = |unit: i64, number: i64, percentage: i64| {
            let body = format!(
                r#"{{"code":200,"success":true,"data":{{"limits":[
                  {{"type":"CREDIT_LIMIT","unit":{unit},"number":{number},"percentage":{percentage}}}
                ]}}}}"#
            );
            normalize_usage(body.as_bytes()).unwrap().primary.unwrap()
        };
        let rolling = single(1, 30, 50);
        assert_eq!(rolling.window_minutes, Some(43_200), "30 days");
        assert_eq!(rolling.used_percent, 50.0);
        let untouched = single(3, 5, 0);
        assert_eq!(untouched.window_minutes, Some(300));
        assert_eq!(untouched.used_percent, 0.0, "zero usage is a real reading");
    }

    /// An entry of a type this module does not read is skipped before its
    /// fields are required.
    ///
    /// Upstream fixtures (ZaiProviderTests.swift, from v0.69.0 `e9b2823d6`): a
    /// `FUTURE_POINTS_POOL` entry carrying only `pointsRemaining`, beside a known
    /// limit. Requiring `unit`, `number` and `percentage` of every entry at
    /// decode time failed the whole response on it, and cost the known limit too.
    #[test]
    fn an_unknown_entry_without_quota_fields_is_skipped() {
        let with_mcp = br#"{"code":200,"success":true,"data":{"limits":[
          {"type":"FUTURE_POINTS_POOL","pointsRemaining":800},
          {"type":"TIME_LIMIT","unit":5,"number":1,"percentage":25}
        ]}}"#;
        let usage = normalize_usage(with_mcp).expect("the unknown entry is skipped");
        assert_eq!(usage.primary.unwrap().used_percent, 25.0);

        let with_tokens = br#"{"code":200,"success":true,"data":{"limits":[
          {"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":25},
          {"type":"FUTURE_POINTS_POOL","pointsRemaining":800}
        ]}}"#;
        let primary = normalize_usage(with_tokens).unwrap().primary.unwrap();
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.window_minutes, Some(300));

        // Alone, it publishes nothing rather than inventing an unused quota.
        let alone = br#"{"code":200,"success":true,"data":{"limits":[
          {"type":"FUTURE_POINTS_POOL","pointsRemaining":800}
        ]}}"#;
        let usage = normalize_usage(alone).unwrap();
        assert!(usage.primary.is_none() && usage.secondary.is_none() && usage.tertiary.is_none());
    }

    /// A known entry, or an entry with no usable type, still fails the response
    /// when it lacks what it needs.
    ///
    /// The control for the test above: making the fields optional must not turn
    /// a malformed known limit into a silent skip or a zero reading. Upstream
    /// throws on the same shapes (`unsupported quota shapes explain where to check
    /// usage`, ZaiProviderTests.swift: no `type`, `type: null`, `type: 42`).
    #[test]
    fn a_known_entry_missing_its_fields_still_fails() {
        for entry in [
            r#"{"type":"TOKENS_LIMIT","unit":3,"number":5}"#,
            r#"{"type":"CREDIT_LIMIT","number":5,"percentage":25}"#,
            r#"{"type":"TIME_LIMIT","unit":5,"percentage":25}"#,
            r#"{"unit":3,"number":5,"percentage":25}"#,
            r#"{"type":null,"unit":3,"number":5,"percentage":25}"#,
            r#"{"type":42,"unit":3,"number":5,"percentage":25}"#,
        ] {
            let body = format!(r#"{{"code":200,"success":true,"data":{{"limits":[{entry}]}}}}"#);
            match normalize_usage(body.as_bytes()) {
                Err(FetchError::Decode(_)) => {}
                other => panic!("{entry} must fail to decode, got {other:?}"),
            }
        }
    }

    #[test]
    fn team_env_builds_scoped_request_with_bigmodel_headers() {
        let base_url = format!("{DEFAULT_BASE}/api/monitor/usage/quota/limit");
        let personal_context = team_context_from(|key| match key {
            BIGMODEL_ORGANIZATION_ENV => Some(std::ffi::OsString::from("org-test")),
            _ => None,
        });

        let personal =
            build_quota_request("zai-test-token", base_url.clone(), personal_context).unwrap();
        assert_eq!(personal.url, base_url);
        assert!(personal.header("Bigmodel-Organization").is_none());
        assert!(personal.header("Bigmodel-Project").is_none());

        let team_context = team_context_from(|key| match key {
            BIGMODEL_ORGANIZATION_ENV => Some(std::ffi::OsString::from("org-test")),
            BIGMODEL_PROJECT_ENV => Some(std::ffi::OsString::from("proj-test")),
            _ => None,
        });
        let team = build_quota_request("zai-test-token", base_url, team_context).unwrap();

        assert_eq!(
            team.url,
            "https://api.z.ai/api/monitor/usage/quota/limit?type=2"
        );
        assert_eq!(team.header("Authorization"), Some("Bearer zai-test-token"));
        assert_eq!(team.header("Bigmodel-Organization"), Some("org-test"));
        assert_eq!(team.header("Bigmodel-Project"), Some("proj-test"));
    }

    #[test]
    fn normalizes_multiple_tokens_limits() {
        let body = br#"{
            "code": 200,
            "msg": "success",
            "success": true,
            "data": {
                "limits": [
                    {
                        "type": "TOKENS_LIMIT",
                        "unit": 3,
                        "number": 24,
                        "usage": 100000,
                        "currentValue": 20000,
                        "remaining": 80000,
                        "percentage": 20,
                        "nextResetTime": 1782135879000
                    },
                    {
                        "type": "TOKENS_LIMIT",
                        "unit": 3,
                        "number": 5,
                        "usage": 50000,
                        "currentValue": 15000,
                        "remaining": 35000,
                        "percentage": 30,
                        "nextResetTime": 1782135879000
                    }
                ]
            }
        }"#;
        let usage = normalize_usage(body).unwrap();
        // Shortest window (5h) -> sessionTokenLimit (tertiary)
        // Longest window (24h) -> tokenLimit (primary)
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 20.0);
        assert_eq!(primary.window_minutes, Some(1440)); // 24 hours = 1440 minutes

        let tertiary = usage.tertiary.unwrap();
        assert_eq!(tertiary.used_percent, 30.0);
        assert_eq!(tertiary.window_minutes, Some(300)); // 5 hours = 300 minutes

        assert!(usage.secondary.is_none());
    }

    #[test]
    fn missing_reset_keeps_the_window() {
        let body = br#"{
            "code": 200,
            "msg": "success",
            "success": true,
            "data": {
                "limits": [
                    {
                        "type": "TOKENS_LIMIT",
                        "unit": 3,
                        "number": 5,
                        "usage": 100000,
                        "currentValue": 20000,
                        "remaining": 80000,
                        "percentage": 20,
                        "nextResetTime": null
                    }
                ]
            }
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 20.0);
        assert_eq!(primary.resets_at, None);
    }

    #[test]
    fn exhausted_time_limit_without_reset_is_reported() {
        let body = br#"{
            "code": 200,
            "msg": "success",
            "success": true,
            "data": {
                "limits": [
                    {
                        "type": "TIME_LIMIT",
                        "unit": 5,
                        "number": 1,
                        "usage": 100,
                        "currentValue": 100,
                        "remaining": 0,
                        "percentage": 100,
                        "nextResetTime": null
                    }
                ]
            }
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 100.0);
        assert_eq!(primary.resets_at, None);
    }

    /// The directly-supplied percentage is clamped like the computed one.
    ///
    /// This upstream omits or misreports its quota fields, so the percentage it
    /// hands over can fall outside 0..=100. It reaches consumers as a capacity
    /// reading, where an out-of-range value prices an account as more or less
    /// exhausted than any real window can be.
    ///
    /// Both directions are asserted: the branch clamps at each end, and a test
    /// covering only the high side would pass against a `min`.
    #[test]
    fn an_out_of_range_fallback_percentage_is_clamped_at_both_ends() {
        let payload = |percentage: &str| {
            format!(
                r#"{{"code":200,"msg":"success","success":true,"data":{{"limits":[{{
                    "type":"TOKENS_LIMIT","unit":3,"number":5,
                    "usage":null,"currentValue":null,"remaining":null,
                    "percentage":{percentage},"nextResetTime":1782135879000}}]}}}}"#
            )
            .into_bytes()
        };

        let over = normalize_usage(&payload("150")).unwrap().primary.unwrap();
        assert_eq!(over.used_percent, 100.0, "over-quota must clamp to full");

        let under = normalize_usage(&payload("-20")).unwrap().primary.unwrap();
        assert_eq!(under.used_percent, 0.0, "negative must clamp to empty");

        // Not vacuous: an in-range value still passes through untouched, so
        // this cannot pass by flattening every percentage to a constant.
        let ordinary = normalize_usage(&payload("45")).unwrap().primary.unwrap();
        assert_eq!(ordinary.used_percent, 45.0);
    }

    /// A `TIME_LIMIT` publishes the window the upstream states, and nothing
    /// where it states none.
    ///
    /// These entries carry the same `unit`/`number` pair as token limits, so a
    /// stated duration was being discarded: consumers saw no cadence for a
    /// window that has one, and the reset check that uses the length as its
    /// ceiling had nothing to check against.
    ///
    /// The marker case is the reason this is not a one-line change. `unit: 5`
    /// (minutes) with `number: 1` reads literally as a one-minute window, and
    /// the payloads carrying it pair it with a reset weeks away -- so
    /// publishing it would state a cadence its own reset contradicts.
    #[test]
    fn a_time_limit_publishes_a_stated_window_and_refuses_a_marker() {
        // (unit, number, expected window minutes)
        for (unit, number, expected) in [
            (1, 30, Some(43_200)), // 30 days, stated plainly
            (3, 5, Some(300)),     // 5 hours
            (6, 1, Some(10_080)),  // 1 week
            (5, 30, Some(30)),     // 30 minutes is a duration, not a marker
            (5, 1, None),          // the marker
            (9, 1, None),          // a unit this parser does not know
            (1, 0, None),          // no duration stated
        ] {
            let body = format!(
                r#"{{
                  "code": 200,
                  "success": true,
                  "data": {{
                    "limits": [
                      {{
                        "type": "TIME_LIMIT",
                        "unit": {unit},
                        "number": {number},
                        "percentage": 14,
                        "nextResetTime": 1784706344993
                      }}
                    ]
                  }}
                }}"#
            )
            .into_bytes();

            let usage = normalize_usage(&body).expect("the payload parses");
            let window = usage
                .primary
                .expect("the percent is load-bearing and must still be published");

            assert_eq!(
                window.window_minutes, expected,
                "unit {unit} number {number}"
            );
            // Not vacuous: refusing the length must not cost the window.
            assert_eq!(window.used_percent, 14.0);
            assert!(window.resets_at.is_some());
        }
    }
}
