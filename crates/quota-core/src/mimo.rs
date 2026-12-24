//! MiMo usage — regional Token Plan API keys or a web session cookie, from the vault.
//!
//! VERIFICATION:
//! This port is fixture-verified against CodexBar source.
//! Ported from CodexBar:
//! - `Sources/CodexBarCore/Providers/MiMo/MiMoUsageFetcher.swift` (v0.88.0: console
//!   requests lines 57, 158-194; plan period and usage lines 267-301)
//! - `Sources/CodexBarCore/Providers/MiMo/MiMoCookieImporter.swift` (v0.88.0: console
//!   cookie names lines 8-19, 45-48)
//! - `Sources/CodexBarCore/Providers/MiMo/MiMoUsageSnapshot.swift`
//!
//! The console moved from `platform.xiaomimimo.com` to `mimo.mi.com` with new
//! session cookies, so a session captured on the old host cannot work any more.
//! `console_tests` uses CodexBar v0.88.0 fixtures for that lane.
//! `token_plan_tests` uses CodexBar v0.85.0 fixtures to verify regional routing,
//! credit counts, UTC period boundaries, and how refusals are classified.
//! Neither lane was verified with a live MiMo account.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{NaiveDateTime, TimeZone, Utc};
use serde::Deserialize;

use crate::{
    cookie_jar::CookieJar,
    credential_source::{
        get_vault_credential, report_vault_auth_failure, take_utf8_payload, CredentialSource,
        VaultGetError, VAULT_READ_MIN_TTL_MS,
    },
    http::{Header, JsonRequest},
    model::{ProviderUsage, RateWindow, Usage},
    provider::{
        AccountObservation, CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider,
    },
    vault_handles::{
        handle_id_names_family, VaultHandleLoader, MIMO_CONSOLE_COOKIE, MIMO_RETIRED_CONSOLE_COOKIE,
    },
};

pub const PROVIDER_NAME: &str = "mimo";

const DETAIL_URL: &str = "https://mimo.mi.com/api/v1/tokenPlan/detail";
const USAGE_URL: &str = "https://mimo.mi.com/api/v1/tokenPlan/usage";
const CONSOLE_ORIGIN: &str = "https://mimo.mi.com";
const REFERER_URL: &str = "https://mimo.mi.com/platform/console/balance";
/// The console cookies that make a session, and the two optional ones sent with
/// them. Nothing else in a deposit is sent, so an `api-platform_*` cookie of the
/// old console never reaches the new host.
const REQUIRED_COOKIES: [&str; 2] = ["mimo-mi-st_serviceToken", "userId"];
const OPTIONAL_COOKIES: [&str; 2] = ["mimo-mi-st_ph", "mimo-mi-st_slh"];
const CHINA_TOKEN_PLAN_URL: &str = "https://token-plan-cn.xiaomimimo.com/v1/platform/token_plan";
const SINGAPORE_TOKEN_PLAN_URL: &str =
    "https://token-plan-sgp.xiaomimimo.com/v1/platform/token_plan";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// The detail request only adds the reset time, so it may hold up a finished
/// usage reading for no longer than this.
const DETAIL_TIMEOUT: Duration = Duration::from_secs(3);
const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
const TOKEN_PLAN_CONFLICT: &str = "mimo-token-plan-conflict";
pub(crate) const CONSOLE_MOVED: &str = "mimo-console-moved";
const MAX_SAFE_CREDIT_COUNT: u64 = (1 << 53) - 1;

#[derive(Clone, Copy)]
enum Region {
    China,
    Singapore,
}

impl Region {
    fn family(self) -> &'static str {
        match self {
            Self::China => "apikey:xiaomi-token-plan-cn",
            Self::Singapore => "apikey:xiaomi-token-plan-sgp",
        }
    }

    fn for_handle(handle: &CredentialHandle) -> Option<Self> {
        let id = handle.vault_credential_id()?;
        [Self::China, Self::Singapore]
            .into_iter()
            .find(|region| handle_id_names_family(id, region.family()))
    }

    fn url(self) -> &'static str {
        match self {
            Self::China => CHINA_TOKEN_PLAN_URL,
            Self::Singapore => SINGAPORE_TOKEN_PLAN_URL,
        }
    }
}

pub(crate) fn api_provider_for_handle(handle: &CredentialHandle) -> Option<&'static str> {
    Region::for_handle(handle)?.family().strip_prefix("apikey:")
}

#[derive(Deserialize)]
struct TokenPlan {
    object: String,
    quota: TokenPlanQuota,
    period: TokenPlanPeriod,
}

#[derive(Deserialize)]
struct TokenPlanQuota {
    total_credits: u64,
    used_credits: u64,
    remaining_credits: u64,
}

#[derive(Deserialize)]
struct TokenPlanPeriod {
    start_at: Option<String>,
    end_at: Option<String>,
}

fn token_plan_date(text: &str) -> Result<NaiveDateTime, FetchError> {
    const FORMAT: &str = "%Y-%m-%d %H:%M:%S";
    // The zoneless fields are UTC in both regions. Round-trip to reject
    // lenient forms, including leap seconds the upstream parser rejects.
    NaiveDateTime::parse_from_str(text, FORMAT)
        .ok()
        .filter(|date| {
            text.len() == 19
                && date.and_utc().timestamp_subsec_nanos() == 0
                && date.format(FORMAT).to_string() == text
        })
        .ok_or_else(|| FetchError::Decode("mimo: invalid Token Plan period boundary".to_string()))
}

fn normalize_token_plan(body: &[u8]) -> Result<Usage, FetchError> {
    let plan: TokenPlan = crate::unread_keys::decode_reporting_unread(PROVIDER_NAME, body)
        .map_err(|_| FetchError::Decode("mimo: invalid Token Plan response".to_string()))?;
    if plan.object != "token_plan" {
        return Err(FetchError::Decode(
            "mimo: unexpected Token Plan object".to_string(),
        ));
    }
    let TokenPlanQuota {
        total_credits: total,
        used_credits: used,
        remaining_credits: remaining,
    } = plan.quota;
    // Both upstream and the wire represent counts exactly in this range.
    if total > MAX_SAFE_CREDIT_COUNT
        || used > MAX_SAFE_CREDIT_COUNT
        || remaining != total.saturating_sub(used)
    {
        return Err(FetchError::Decode(
            "mimo: invalid Token Plan credit counts".to_string(),
        ));
    }
    let start = plan
        .period
        .start_at
        .as_deref()
        .map(token_plan_date)
        .transpose()?;
    let end = plan
        .period
        .end_at
        .as_deref()
        .map(token_plan_date)
        .transpose()?;
    let window_minutes = if let Some((start, end)) = start.zip(end) {
        let seconds = (end - start).num_seconds();
        if seconds <= 0 {
            return Err(FetchError::Decode(
                "mimo: Token Plan period end must follow its start".to_string(),
            ));
        }
        (seconds % 60 == 0).then_some(seconds / 60)
    } else {
        None
    };
    if total == 0 {
        return Err(FetchError::NoQuotaReported(
            "mimo: Token Plan states no credit allowance".to_string(),
        ));
    }

    Ok(Usage {
        primary: Some(RateWindow {
            window_kind: None,
            used_percent: (used.min(total) as f64 / total as f64) * 100.0,
            raw_used_percent: None,
            resets_at: end.map(|date| date.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
            window_minutes,
            used_count: Some(used as f64),
            total_count: Some(total as f64),
            regeneration: None,
            breakdown: None,
            model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
        }),
        ..Usage::default()
    })
}

fn token_plan_status(status: u16) -> Result<(), FetchError> {
    match status {
        200 => Ok(()),
        401 => Err(FetchError::ProviderStatus(
            401,
            "mimo: Token Plan key rejected".to_string(),
        )),
        // Permission to read quota can be refused without invalidating the key.
        403 => Err(FetchError::Upstream(
            "mimo: Token Plan quota query forbidden (HTTP 403)".to_string(),
        )),
        _ => Err(FetchError::ProviderStatus(
            status,
            "mimo: Token Plan quota query failed".to_string(),
        )),
    }
}

#[derive(Deserialize)]
struct MimoEnvelope<T> {
    code: i32,
    data: Option<T>,
}

#[derive(Deserialize)]
struct MimoDetail {
    #[serde(rename = "currentPeriodEnd")]
    current_period_end: Option<String>,
}

#[derive(Deserialize)]
struct MimoUsage {
    #[serde(rename = "monthUsage")]
    month_usage: Option<MimoMonthUsage>,
}

#[derive(Deserialize)]
struct MimoMonthUsage {
    items: Option<Vec<MimoUsageItem>>,
}

#[derive(Deserialize)]
struct MimoUsageItem {
    percent: Option<f64>,
    used: Option<f64>,
    limit: Option<f64>,
}

fn parse_reset_time(s: &str) -> Option<String> {
    let naive = NaiveDateTime::parse_from_str(s.trim(), "%Y-%m-%d %H:%M:%S").ok()?;
    let dt = Utc.from_utc_datetime(&naive);
    Some(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// The cookies to send to the console, taken from a deposited header.
fn console_cookies(jar: &CookieJar) -> Result<String, FetchError> {
    let mut values: BTreeMap<&str, &str> = BTreeMap::new();
    for cookie in &jar.cookies {
        let name = cookie.name.as_str();
        let known = REQUIRED_COOKIES.contains(&name) || OPTIONAL_COOKIES.contains(&name);
        if !known || cookie.value.is_empty() {
            continue;
        }
        // Two values can belong to two accounts. Choosing one could pair one
        // account's id with the other's session.
        if values
            .insert(name, &cookie.value)
            .is_some_and(|previous| previous != cookie.value)
        {
            return Err(FetchError::CredentialUnusable(format!(
                "mimo: the deposited cookie has two different {name} values; capture one signed-in session again"
            )));
        }
    }
    if REQUIRED_COOKIES
        .iter()
        .any(|name| !values.contains_key(name))
    {
        return Err(FetchError::NoSession(
            "missing required mimo session cookies (mimo-mi-st_serviceToken and userId)"
                .to_string(),
        ));
    }
    Ok(values
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; "))
}

fn console_request(url: &str, cookies: &str) -> JsonRequest {
    JsonRequest::get(url)
        .timeout(REQUEST_TIMEOUT)
        .header(Header::new("Accept", "application/json, text/plain, */*"))
        .header(Header::new("Cookie", cookies))
        .header(Header::new("Accept-Language", "en-US,en;q=0.9"))
        .header(Header::new("x-timeZone", "UTC+01:00"))
        .header(Header::new("Origin", CONSOLE_ORIGIN))
        .header(Header::new("Referer", REFERER_URL))
        .header(Header::new("User-Agent", BROWSER_USER_AGENT))
}

/// Whether a successful answer is a web page instead of the JSON that was asked for.
///
/// MiMo can answer an ended session with its sign-in page and HTTP 200 (CodexBar v0.88.3
/// `Sources/CodexBarCore/Providers/MiMo/MiMoUsageFetcher.swift`). No JSON starts with `<`.
fn is_sign_in_page(content_type: Option<&str>, body: &str) -> bool {
    content_type
        .and_then(|kind| kind.split(';').next())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/html"))
        || body
            .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
            .starts_with('<')
}

/// Run both console requests at once. A failed usage request ends the reading
/// immediately; a detail request that fails or outlasts its bound is dropped.
async fn usage_beside_detail(
    usage: impl Future<Output = Result<String, FetchError>>,
    detail: impl Future<Output = Option<String>>,
) -> Result<(String, Option<String>), FetchError> {
    tokio::try_join!(usage, async {
        Ok(tokio::time::timeout(DETAIL_TIMEOUT, detail)
            .await
            .ok()
            .flatten())
    })
}

/// The end of the billing period, or nothing when the detail reply is a refusal,
/// can't be read or doesn't state one.
fn period_end(detail_json: &str) -> Option<String> {
    let envelope: MimoEnvelope<MimoDetail> =
        crate::unread_keys::decode_reporting_unread(PROVIDER_NAME, detail_json.as_bytes()).ok()?;
    if envelope.code != 0 {
        return None;
    }
    parse_reset_time(&envelope.data?.current_period_end?)
}

/// Normalize the usage JSON response, and the detail one when it arrived, to
/// [`Usage`]. Pure — unit-testable.
pub fn normalize(detail_json: Option<&str>, usage_json: &str) -> Result<Usage, FetchError> {
    let usage_envelope: MimoEnvelope<MimoUsage> =
        crate::unread_keys::decode_reporting_unread(PROVIDER_NAME, usage_json.as_bytes())
            .map_err(|e| FetchError::Decode(format!("failed to parse usage JSON: {e}")))?;

    if usage_envelope.code == 401 || usage_envelope.code == 403 {
        return Err(FetchError::Unauthorized(format!(
            "mimo API returned code {}",
            usage_envelope.code
        )));
    }
    if usage_envelope.code != 0 {
        return Err(FetchError::Decode(format!(
            "mimo API returned non-zero code {}",
            usage_envelope.code
        )));
    }

    let usage_data = usage_envelope
        .data
        .ok_or_else(|| FetchError::Decode("mimo usage response missing data field".to_string()))?;

    let mut used_percent = None;
    if let Some(month_usage) = usage_data.month_usage {
        if let Some(items) = month_usage.items {
            if let Some(item) = items.first() {
                if let Some(p) = item.percent {
                    used_percent = Some((p * 100.0).clamp(0.0, 100.0));
                } else if let (Some(used), Some(limit)) = (item.used, item.limit) {
                    if limit > 0.0 {
                        used_percent = Some(((used / limit) * 100.0).clamp(0.0, 100.0));
                    }
                }
            }
        }
    }

    let resets_at = detail_json.and_then(period_end);

    // The percent is load-bearing and the reset is optional: a window is emitted
    // from the percent alone, carrying the reset when the upstream reports one.
    // Requiring both would discard a fully-exhausted allowance whenever the
    // period end is missing, and a consumer reads an absent window as unused
    // capacity rather than as a wall.
    let primary = used_percent.map(|pct| RateWindow {
        window_kind: Some(cortexkit_provider_usage::window_kind::MONTHLY.to_string()),
        used_percent: pct,
        raw_used_percent: None,
        resets_at,
        window_minutes: Some(43200),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    });

    if primary.is_none() {
        return Err(FetchError::Decode(
            "mimo: no valid usage window (missing percent)".to_string(),
        ));
    }

    Ok(Usage {
        unmetered_pools: None,
        primary,
        secondary: None,
        tertiary: None,
        extra_rate_windows: None,
    })
}

/// The MiMo usage provider.
pub struct MimoProvider {
    vault: crate::cookie_vault::CookieVault,
    http: reqwest::Client,
    token_plan_http: Option<reqwest::Client>,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    #[cfg(test)]
    test_urls: Vec<(&'static str, String)>,
}

impl MimoProvider {
    // Builds its own client to turn redirects off, so a session cookie never
    // follows one. It does not set the shared pool idle bound from
    // `http::provider_client()`; see clippy.toml for why that bound matters.
    #[allow(clippy::disallowed_methods)]
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| crate::http::provider_client());
        Self {
            http,
            vault: crate::cookie_vault::CookieVault::new(
                credential_source.clone(),
                Arc::clone(&handle_loader),
                MIMO_CONSOLE_COOKIE,
            ),
            token_plan_http: crate::http::provider_client_without_redirects().ok(),
            credential_source,
            handle_loader,
            #[cfg(test)]
            test_urls: Vec::new(),
        }
    }

    /// The URL to call for a production endpoint. A test build has no route to a
    /// real host: an endpoint without a local server is an error.
    #[cfg(test)]
    fn endpoint<'a>(&'a self, url: &'static str) -> Result<&'a str, FetchError> {
        self.test_urls
            .iter()
            .find(|(endpoint, _)| *endpoint == url)
            .map(|(_, target)| target.as_str())
            .ok_or_else(|| FetchError::Internal(format!("missing test route for {url}")))
    }

    #[cfg(not(test))]
    fn endpoint(&self, url: &'static str) -> Result<&str, FetchError> {
        Ok(url)
    }

    async fn read_usage(&self, cookies: &str) -> Result<String, FetchError> {
        let response = console_request(self.endpoint(USAGE_URL)?, cookies)
            .send_raw(&self.http)
            .await?;
        let status = response.status;
        // An expired session can be redirected to the sign-in page.
        if (300..400).contains(&status) || status == 401 || status == 403 {
            return Err(FetchError::Unauthorized(format!("HTTP {status}")));
        }
        if !(200..300).contains(&status) {
            let excerpt: String = String::from_utf8_lossy(&response.body)
                .chars()
                .take(200)
                .collect();
            return Err(FetchError::Upstream(format!("HTTP {status}: {excerpt}")));
        }
        let body = String::from_utf8_lossy(response.body_for_parsing()?).into_owned();
        if is_sign_in_page(response.header("content-type"), &body) {
            return Err(FetchError::Unauthorized(
                "mimo answered with its sign-in page; the session has ended".to_string(),
            ));
        }
        Ok(body)
    }

    async fn read_detail(&self, cookies: &str) -> Option<String> {
        let response = console_request(self.endpoint(DETAIL_URL).ok()?, cookies)
            .send_raw(&self.http)
            .await
            .ok()?;
        (200..300)
            .contains(&response.status)
            .then(|| String::from_utf8_lossy(&response.body).into_owned())
    }

    async fn read_token_plan(&self, region: Region, key: &str) -> Result<Usage, FetchError> {
        let http = self.token_plan_http.as_ref().ok_or_else(|| {
            FetchError::Internal(
                "mimo: could not create a redirect-disabled Token Plan client".to_string(),
            )
        })?;
        let url = self.endpoint(region.url())?;
        let response = JsonRequest::get(url)
            .timeout(REQUEST_TIMEOUT)
            .header(Header::new("Accept", "application/json"))
            .header(Header::bearer(key))
            .send_raw(http)
            .await?;
        token_plan_status(response.status)?;
        normalize_token_plan(response.body_for_parsing()?)
    }

    async fn fetch_token_plan(&self, handle: &CredentialHandle, region: Region) -> FetchAttempt {
        let Some(source) = self.credential_source.as_ref() else {
            return FetchAttempt::unverified_vault_failure(VaultGetError::Permanent);
        };
        let mut served = match get_vault_credential(source, handle, VAULT_READ_MIN_TTL_MS).await {
            Ok(served) => served,
            Err(error) => return FetchAttempt::unverified_vault_failure(error),
        };
        let result = match take_utf8_payload(&mut served.payload) {
            Ok(key) if !key.trim().is_empty() => self.read_token_plan(region, key.trim()).await,
            Ok(_) => Err(FetchError::CredentialUnusable(
                "mimo: empty Token Plan key deposit".to_string(),
            )),
            Err(error) => Err(error),
        };
        match result {
            Ok(usage) => FetchAttempt::success(
                Some(AccountObservation::new(None, Some(served.record_version))),
                "vault",
                usage,
            ),
            Err(error) => {
                report_vault_auth_failure(Some(source), handle, served.record_version, &error);
                FetchAttempt::failure(None, Some("vault".to_string()), error)
            }
        }
    }
}

#[async_trait]
impl UsageProvider for MimoProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn is_cookie_based(&self) -> bool {
        true
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_none() {
            return Ok(Vec::new());
        }
        let deposits = self.handle_loader.mimo_handles()?;
        let mut keys = deposits
            .iter()
            .filter(|handle| Region::for_handle(handle).is_some());
        let Some(key) = keys.next() else {
            // The loader maps old-console deposits only when no new one exists.
            // Any number of them says the same thing, so they share one row.
            let retired = deposits.iter().any(|handle| {
                handle
                    .vault_credential_id()
                    .is_some_and(|id| handle_id_names_family(id, MIMO_RETIRED_CONSOLE_COOKIE))
            });
            if retired {
                return Ok(vec![CredentialHandle::Named(CONSOLE_MOVED.to_string())]);
            }
            return self.vault.handles();
        };
        // Neither endpoint identifies its owner; all deposits compete for one
        // row. More than one key is a configuration error, not a tie-break.
        if keys.next().is_some() {
            return Ok(vec![CredentialHandle::Named(
                TOKEN_PLAN_CONFLICT.to_string(),
            )]);
        }
        Ok(vec![key.clone()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if matches!(handle, CredentialHandle::Named(name) if name == TOKEN_PLAN_CONFLICT) {
            return FetchAttempt::failure(None, Some("vault".to_string()), FetchError::CredentialUnusable(
                "mimo: conflicting Token Plan keys (xiaomi-token-plan-cn or xiaomi-token-plan-sgp); keep only one deposit".to_string(),
            ));
        }
        if matches!(handle, CredentialHandle::Named(name) if name == CONSOLE_MOVED) {
            return FetchAttempt::failure(None, Some("vault".to_string()), FetchError::CredentialUnusable(
                "mimo: the MiMo console moved to mimo.mi.com and the deposited xiaomimimo.com session no longer works; sign in at mimo.mi.com and deposit that session as cookie:mimo.mi.com".to_string(),
            ));
        }
        if let Some(region) = Region::for_handle(handle) {
            return self.fetch_token_plan(handle, region).await;
        }
        let result: Result<ProviderUsage, FetchError> = async {
            let (jar, source) = self.vault.jar_for(handle).await?;
            let cookies = console_cookies(&jar)?;
            let (usage_json, detail_json) =
                usage_beside_detail(self.read_usage(&cookies), self.read_detail(&cookies)).await?;
            let usage = normalize(detail_json.as_deref(), &usage_json)?;
            Ok(ProviderUsage::healthy(PROVIDER_NAME, None, source, usage))
        }
        .await;
        FetchAttempt::from_provider_usage(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DETAIL_HEALTHY: &str = r#"{
        "code": 0,
        "data": {
            "currentPeriodEnd": "2026-07-24 12:00:00"
        }
    }"#;

    const USAGE_HEALTHY: &str = r#"{
        "code": 0,
        "data": {
            "monthUsage": {
                "items": [
                    {
                        "percent": 0.45,
                        "used": 45.0,
                        "limit": 100.0
                    }
                ]
            }
        }
    }"#;

    const ENVELOPE_401: &str = r#"{
        "code": 401,
        "data": null
    }"#;

    const DETAIL_MISSING_RESET: &str = r#"{
        "code": 0,
        "data": {
            "currentPeriodEnd": null
        }
    }"#;

    const USAGE_COUNTS_ONLY: &str = r#"{
        "code": 0,
        "data": {
            "monthUsage": {
                "items": [
                    {
                        "percent": null,
                        "used": 30.0,
                        "limit": 120.0
                    }
                ]
            }
        }
    }"#;

    #[test]
    fn test_healthy_parse() {
        let usage = normalize(Some(DETAIL_HEALTHY), USAGE_HEALTHY).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 45.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-07-24T12:00:00Z"));
        assert_eq!(primary.window_kind.as_deref(), Some("monthly"));
        assert_eq!(primary.window_minutes, Some(43200));
    }

    #[test]
    fn test_unauthorized_envelope() {
        let res = normalize(Some(DETAIL_HEALTHY), ENVELOPE_401);
        assert!(matches!(res, Err(FetchError::Unauthorized(_))));
    }

    /// The detail reply only adds the reset, so refusing or breaking it must not
    /// hide usage the console did report.
    #[test]
    fn an_unusable_detail_reply_only_leaves_the_reset_absent() {
        for detail in [
            None,
            Some(ENVELOPE_401),
            Some(r#"{"code": 500, "data": {"currentPeriodEnd": "2026-07-24 12:00:00"}}"#),
            Some(r#"{"code": 0}"#),
            Some(r#"{"code": 0, "data": {"currentPeriodEnd": "soon"}}"#),
            Some("not-json"),
        ] {
            let primary = normalize(detail, USAGE_HEALTHY).unwrap().primary.unwrap();
            assert_eq!(primary.used_percent, 45.0, "{detail:?}");
            assert_eq!(primary.resets_at, None, "{detail:?}");
        }
    }

    #[test]
    fn missing_reset_keeps_the_window_with_its_percent() {
        // A missing period end must not discard a window built from real usage:
        // an absent window reads downstream as unused capacity, which is the
        // dangerous direction when the allowance is actually spent.
        let primary = normalize(Some(DETAIL_MISSING_RESET), USAGE_HEALTHY)
            .expect("usage data should emit a window")
            .primary
            .expect("a real percent is a real window even with no reset reported");
        assert_eq!(primary.resets_at, None);
        assert_eq!(primary.window_kind.as_deref(), Some("monthly"));
        assert_eq!(primary.window_minutes, Some(43200));
    }

    #[test]
    fn test_counts_only_parse() {
        let usage = normalize(Some(DETAIL_HEALTHY), USAGE_COUNTS_ONLY).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-07-24T12:00:00Z"));
        assert_eq!(primary.window_kind.as_deref(), Some("monthly"));
        assert_eq!(primary.window_minutes, Some(43200));
    }
}

#[cfg(test)]
mod console_tests;
#[cfg(test)]
mod token_plan_tests;
