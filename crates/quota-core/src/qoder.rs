//! Qoder credit usage — session-cookie request to the member quota API.
//!
//! The cookies of a `cookie:qoder.com` vault deposit are sent with Qoder's
//! browser headers. The base quota and optional shared quota are
//! merged into one primary percentage window. A zero-cap member reading can
//! also carry one pool of the organization's credits: the Teams or enterprise
//! package, or the share an enterprise dashboard assigns to this member.
//!
//! VERIFICATION: fixture-verified (CodexBar-sourced), NOT live-verified — no
//! logged-in Qoder session. Endpoint and request headers, base/shared
//! quota merging, reset parsing, and snake/camel-case response aliases are from
//! CodexBar `Sources/CodexBarCore/Providers/Qoder/QoderUsageFetcher.swift:10-17,47-129,140-207,210-315`.
//! The primary window mapping is from `QoderUsageSnapshot.swift:30-49`; cookie
//! header construction and exact domains are from `QoderCookieImporter.swift:23-25,37-44,83-101`.
//!
//! Those three Swift files exist up to CodexBar v0.65.0 and NO LONGER EXIST under
//! `Sources/` from v0.66.0: upstream made its bundled plugin,
//! `Sources/CodexBarCore/Resources/Plugins/qoder.js`, the fetch path. The fetcher
//! and snapshot survive only as test references (`Tests/CodexBarTests/
//! QoderReferenceParser.swift`, `CookieReferenceQoderUsageSnapshot.swift`), and the
//! cookie importer was deleted. Read the citations above at v0.65.0 or earlier; the
//! plugin is where to look for later changes. (Recorded for
//! `scripts/parity-citations.py`, which reports a cited file that is gone at the
//! current anchor until its module says what replaced it.)
//!
//! The organization requests, and ignoring reset times at or below zero, are from
//! CodexBar v0.88.0 `Sources/CodexBarCore/Resources/Plugins/qoder.js`, checked with
//! samples from `TestsPlugin/QoderTeamsOrgBalanceTests.swift` at the same tag.

use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{value::RawValue, Value};
use url::Url;

use crate::provider::{CredentialHandle, FetchAttempt};
use crate::{
    cookie_jar::CookieJar,
    env,
    http::{Header, JsonRequest},
    model::{Amount, Pool, PoolBasis, PoolFunding, ProviderUsage, RateWindow, Usage},
    money::parse_amount,
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "qoder";
/// Base key for storing Qoder credentials in the provider vault. An account-specific
/// suffix identifies each account, and these credentials are read only from the provider vault.
const COOKIE_FAMILY: &str = "cookie:qoder.com";

const USAGE_URL: &str = "https://qoder.com/api/v2/me/usages/big_model_credits";
const ORGANIZATION_USAGE_URL: &str = "https://qoder.com/sash/api/v2/me/usage";
const SHARED_USAGE_URL: &str =
    "https://qoder.com/api/v1/me/organization-shared-usages/big_model_credits";
const USER_PLAN_URL: &str = "https://qoder.com/api/v1/me/userplan";
const ORIGIN: &str = "https://qoder.com";
const REFERER: &str = "https://qoder.com/account/usage";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const ORGANIZATION_TIMEOUT: Duration = Duration::from_secs(3);
const ORGANIZATION_START_LIMIT: Duration = Duration::from_secs(16);
const USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

#[derive(Debug, Deserialize)]
struct QoderUsageResponse {
    #[serde(rename = "totalQuota", alias = "total_quota")]
    total_quota: Option<QoderQuotaContainer>,
    #[serde(rename = "sharedQuota", alias = "shared_quota")]
    shared_quota: Option<QoderQuotaContainer>,
    #[serde(rename = "nextResetAt", alias = "next_reset_at")]
    next_reset_at: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct QoderQuotaContainer {
    #[serde(rename = "quotaSummary", alias = "quota_summary")]
    quota_summary: Option<QoderQuotaSummary>,
}

#[derive(Debug, Deserialize)]
struct QoderQuotaSummary {
    #[serde(rename = "usedValue", alias = "used_value")]
    used_value: f64,
    #[serde(rename = "limitValue", alias = "limit_value")]
    limit_value: f64,
    #[serde(rename = "remainingValue", alias = "remaining_value")]
    remaining_value: Option<f64>,
    #[serde(rename = "usagePercentage", alias = "usage_percentage")]
    usage_percentage: Option<f64>,
}

fn remaining_credits(summary: &QoderQuotaSummary) -> Result<f64, FetchError> {
    if summary.used_value < 0.0
        || summary.limit_value < 0.0
        || summary.remaining_value.is_some_and(|value| value < 0.0)
    {
        return Err(FetchError::Decode(
            "qoder: quota values must be nonnegative".to_string(),
        ));
    }

    Ok(summary
        .remaining_value
        .unwrap_or_else(|| (summary.limit_value - summary.used_value).max(0.0)))
}

fn usage_percentage(
    used: f64,
    total: f64,
    remaining: f64,
    provided: Option<f64>,
) -> Result<f64, FetchError> {
    if used < 0.0 || total < 0.0 || remaining < 0.0 {
        return Err(FetchError::Decode(
            "qoder: quota values must be nonnegative".to_string(),
        ));
    }
    if total == 0.0 {
        if used != 0.0 || remaining != 0.0 {
            return Err(FetchError::Decode(
                "qoder: zero total quota must have zero usage and remaining".to_string(),
            ));
        }
        return Ok(provided.unwrap_or(100.0));
    }

    Ok(provided.unwrap_or((used / total) * 100.0))
}

fn merged_usage_percentage(
    base: &QoderQuotaSummary,
    shared: Option<&QoderQuotaSummary>,
) -> Result<f64, FetchError> {
    let base_remaining = remaining_credits(base)?;
    let Some(shared) = shared else {
        return usage_percentage(
            base.used_value,
            base.limit_value,
            base_remaining,
            base.usage_percentage,
        );
    };

    let shared_remaining = remaining_credits(shared)?;
    usage_percentage(
        base.used_value + shared.used_value,
        base.limit_value + shared.limit_value,
        base_remaining + shared_remaining,
        None,
    )
}

/// A date Qoder sends as RFC 3339 text or as epoch seconds or milliseconds.
///
/// Zero and earlier are how an unset date is encoded, as a number or as the
/// text `1970-01-01T00:00:00Z`, so they mean "not stated" rather than a time.
fn parse_date(value: &Value) -> Option<String> {
    let seconds = if let Some(text) = value.as_str() {
        chrono::DateTime::parse_from_rfc3339(text.trim())
            .ok()?
            .timestamp()
    } else {
        let number = value.as_f64()?;
        let seconds = if number > 10_000_000_000.0 {
            number / 1000.0
        } else {
            number
        };
        seconds as i64
    };
    (seconds > 0)
        .then(|| env::epoch_to_iso8601(seconds))
        .flatten()
}

/// Normalize Qoder's member quota response into one primary usage window.
pub fn normalize_usage(body: &[u8]) -> Result<Usage, FetchError> {
    normalize_member(body).map(|(usage, _)| usage)
}

fn normalize_member(body: &[u8]) -> Result<(Usage, bool), FetchError> {
    let response: QoderUsageResponse =
        crate::unread_keys::decode_reporting_unread(PROVIDER_NAME, body).map_err(|error| {
            FetchError::Decode(format!("qoder usage response not decodable: {error}"))
        })?;
    let base = response
        .total_quota
        .as_ref()
        .and_then(|quota| quota.quota_summary.as_ref())
        .ok_or_else(|| FetchError::Decode("qoder: missing totalQuota.quotaSummary".to_string()))?;
    let shared = response
        .shared_quota
        .as_ref()
        .and_then(|quota| quota.quota_summary.as_ref());
    let used_percent = merged_usage_percentage(base, shared)?.clamp(0.0, 100.0);
    let resets_at = response.next_reset_at.as_ref().and_then(parse_date);
    let zero_cap = base.limit_value == 0.0 && shared.is_none_or(|quota| quota.limit_value == 0.0);

    let usage = Usage {
        unmetered_pools: None,
        primary: Some(RateWindow {
            window_kind: None,
            used_percent,
            raw_used_percent: None,
            resets_at,
            window_minutes: None,
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
        }),
        secondary: None,
        tertiary: None,
        extra_rate_windows: None,
    };
    Ok((usage, zero_cap))
}

/// Which kind of dashboard the account has, read before the rest of the body
/// because an `enterprise` one carries no `qoderUsage`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Presentation {
    display_mode: String,
}

fn is_enterprise_dashboard(body: &[u8]) -> bool {
    serde_json::from_slice::<Presentation>(body)
        .is_ok_and(|response| response.display_mode == "enterprise")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrganizationResponse {
    display_mode: String,
    qoder_usage: OrganizationUsage,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrganizationUsage {
    user_type: String,
    usage_type: Option<String>,
    is_quota_exceeded: Option<bool>,
    org_resource_package: OrganizationPackage,
}

#[derive(Deserialize)]
struct OrganizationPackage {
    used: Box<RawValue>,
    cap: Box<RawValue>,
    remaining: Option<Box<RawValue>>,
    available: Option<bool>,
}

fn credit_amount(raw: &RawValue) -> Option<Amount> {
    parse_amount(raw.get(), "credits").filter(|amount| amount.minor >= 0)
}

fn credit_difference(cap: &Amount, used: &Amount) -> Option<Amount> {
    // Align the decimal places before subtracting so a float round-trip cannot
    // increase the reported balance. The parser bounds each exponent to nine.
    let exponent = cap.exponent.max(used.exponent);
    let align = |amount: &Amount| {
        i128::from(amount.minor) * 10_i128.pow(u32::from(exponent - amount.exponent))
    };
    let minor = (align(cap) - align(used)).max(0);
    Some(Amount {
        minor: i64::try_from(minor).ok()?,
        exponent,
        unit: cap.unit.clone(),
    })
}

fn normalize_organization(body: &[u8]) -> Option<Pool> {
    // CodexBar v0.88.0, Sources/CodexBarCore/Resources/Plugins/qoder.js:
    // the organization usage response (`/sash/api/v2/me/usage`) identifies a Teams or
    // enterprise member and describes the separate package;
    // its top-level usage dates are not dates for that package.
    let response: OrganizationResponse =
        crate::unread_keys::decode_reporting_unread(PROVIDER_NAME, body).ok()?;
    let usage = response.qoder_usage;
    let package = usage.org_resource_package;
    if response.display_mode != "qoder"
        || !matches!(usage.user_type.as_str(), "teams" | "enterprise")
        || usage
            .usage_type
            .as_deref()
            .is_some_and(|kind| kind != "credits")
        || package.available == Some(false)
    {
        return None;
    }
    let cap = credit_amount(&package.cap).filter(|amount| amount.minor > 0)?;
    let used = credit_amount(&package.used)?;
    let exceeded = usage.is_quota_exceeded == Some(true);
    let (remaining, basis, spendable) = match package.remaining {
        // A positive remainder overrides stale used or exceeded indicators.
        Some(raw) => {
            let amount = credit_amount(&raw)?;
            let spendable = (exceeded && amount.minor == 0).then_some(false);
            (Some(amount), PoolBasis::Reported, spendable)
        }
        None if exceeded => (None, PoolBasis::Unstated, Some(false)),
        None => (
            Some(credit_difference(&cap, &used)?),
            PoolBasis::Derived,
            None,
        ),
    };

    Some(organization_pool(cap, remaining, basis, spendable))
}

fn organization_pool(
    total: Amount,
    remaining: Option<Amount>,
    basis: PoolBasis,
    spendable: Option<bool>,
) -> Pool {
    Pool {
        id: "organization_credits".to_string(),
        label: "Organization credits".to_string(),
        funding: PoolFunding::Unknown,
        remaining,
        total: Some(total),
        basis,
        spendable,
        resets_at: None,
        expires_at: None,
        unlimited: None,
    }
}

/// The enterprise credit response. It also carries `organization_pool`, which
/// is left undeclared on purpose: that figure covers the whole organization, so
/// publishing it would show one member everybody's balance as their own.
#[derive(Deserialize)]
struct SharedUsageResponse {
    shared_quota: SharedQuota,
}

#[derive(Deserialize)]
struct SharedQuota {
    quota_summary: SharedQuotaSummary,
}

/// The same fields as [`QoderQuotaSummary`], kept as written so the published
/// amounts never pass through a float.
#[derive(Deserialize)]
struct SharedQuotaSummary {
    #[serde(rename = "usedValue", alias = "used_value")]
    used: Box<RawValue>,
    #[serde(rename = "limitValue", alias = "limit_value")]
    limit: Box<RawValue>,
    #[serde(rename = "remainingValue", alias = "remaining_value")]
    remaining: Option<Box<RawValue>>,
}

fn normalize_shared_usage(body: &[u8]) -> Option<Pool> {
    let response: SharedUsageResponse =
        crate::unread_keys::decode_reporting_unread(PROVIDER_NAME, body).ok()?;
    let summary = response.shared_quota.quota_summary;
    let limit = credit_amount(&summary.limit).filter(|amount| amount.minor > 0)?;
    let used = credit_amount(&summary.used)?;
    let (remaining, basis) = match summary.remaining {
        Some(raw) => (credit_amount(&raw)?, PoolBasis::Reported),
        None => (credit_difference(&limit, &used)?, PoolBasis::Derived),
    };
    // More left than the share ever held means the figures do not describe one
    // balance, so none of them can be trusted.
    if credit_difference(&remaining, &limit)?.minor > 0 {
        return None;
    }
    Some(organization_pool(limit, Some(remaining), basis, None))
}

#[derive(Deserialize)]
struct UserPlanResponse {
    next_refresh_date: Option<Value>,
    end_date: Option<Value>,
}

/// Date the pool from the member's plan: its next refresh or, when that is not
/// stated, the day the plan ends. An end is an expiry, because nothing says the
/// credits come back after it.
fn date_pool(pool: &mut Pool, plan: &[u8]) {
    let Ok(plan) =
        crate::unread_keys::decode_reporting_unread::<UserPlanResponse>(PROVIDER_NAME, plan)
    else {
        return;
    };
    pool.resets_at = plan.next_refresh_date.as_ref().and_then(parse_date);
    if pool.resets_at.is_none() {
        pool.expires_at = plan.end_date.as_ref().and_then(parse_date);
    }
}

/// Remove an empty allowance's "100% used" window beside credits the member can
/// still draw on.
///
/// A member with no personal allowance has nothing to use up, so that figure
/// would tell a consumer to avoid an account that has credits. An allowance that
/// reads below 100% is left as Qoder stated it, and so is any window beside a
/// pool that is empty or whose balance is unknown.
fn drop_full_window_beside_usable_pool(usage: &mut Usage, pool: &Pool) {
    let usable = pool
        .remaining
        .as_ref()
        .is_some_and(|amount| amount.minor > 0);
    if usable && shows_full(usage) {
        usage.primary = None;
    }
}

fn shows_full(usage: &Usage) -> bool {
    usage
        .primary
        .as_ref()
        .is_some_and(|window| window.used_percent >= 100.0)
}

/// The whole deposited header, or `None` when it holds no cookie.
///
/// No per-host filter: a deposit is a request header captured for qoder.com and
/// carries no host per cookie, so every cookie in it is one the site set for
/// this request. Filtering by host would drop all of them.
fn request_cookie_header(jar: &CookieJar) -> Option<String> {
    (!jar.cookies.is_empty()).then(|| jar.header())
}

fn usage_request(url: &str, cookie: &str, timeout: Duration) -> JsonRequest {
    JsonRequest::get(url)
        .timeout(timeout)
        .header(Header::new("Cookie", cookie))
        .header(Header::new("Accept", "application/json, text/plain, */*"))
        .header(Header::new("Accept-Language", "en-US,en;q=0.9"))
        .header(Header::new("User-Agent", USER_AGENT))
        .header(Header::new("Origin", ORIGIN))
        .header(Header::new("Referer", REFERER))
        .header(Header::new("X-Requested-With", "XMLHttpRequest"))
        .header(Header::new("Bx-V", "2.5.35"))
}

/// Whether `target` is the sign-in page of the site `request` was sent to.
///
/// The `www` host counts as the same site. Another scheme, port or host does not:
/// it says nothing about this session.
fn is_sign_in_page(target: &Url, request: &Url) -> bool {
    fn site(url: &Url) -> Option<&str> {
        url.host_str()
            .map(|host| host.strip_prefix("www.").unwrap_or(host))
    }
    target.scheme() == request.scheme()
        && target.port_or_known_default() == request.port_or_known_default()
        && site(target) == site(request)
        && target
            .path_segments()
            .and_then(|mut segments| segments.next())
            .is_some_and(|first| {
                ["login", "signin"]
                    .iter()
                    .any(|page| first.eq_ignore_ascii_case(page))
            })
}

/// Whether Qoder answered with its sign-in page instead of the quota, which is
/// how it can report an ended session (CodexBar v0.88.2, `8f043e785`).
///
/// The page is recognised as the target of a redirect and as the address that
/// answered with HTTP 200.
fn sent_to_sign_in(request: &str, status: u16, final_url: &str, location: Option<&str>) -> bool {
    let (Ok(request), Ok(answered)) = (Url::parse(request), Url::parse(final_url)) else {
        return false;
    };
    let target = match status {
        200 => Some(answered),
        301 | 302 | 303 | 307 | 308 => location.and_then(|target| answered.join(target).ok()),
        _ => None,
    };
    target.is_some_and(|target| is_sign_in_page(&target, &request))
}

/// The Qoder session-cookie usage provider.
pub struct QoderProvider {
    vault: crate::cookie_vault::CookieVault,
    /// Never follows a redirect, so the deposited cookie is sent only to the
    /// configured endpoints, at most once each per poll. `None` when no such
    /// client could be built; a client that follows redirects must not replace it.
    http: Option<reqwest::Client>,
    usage_url: String,
    organization_usage_url: String,
    shared_usage_url: String,
    user_plan_url: String,
    /// Time since a poll started; tests replace it to spend the budget for the
    /// optional requests without waiting.
    elapsed_since: Box<dyn Fn(Instant) -> Duration + Send + Sync>,
}

impl QoderProvider {
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<std::sync::Arc<dyn crate::credential_source::CredentialSource>>,
        handle_loader: std::sync::Arc<crate::vault_handles::VaultHandleLoader>,
    ) -> Self {
        Self {
            http: crate::http::provider_client_without_redirects().ok(),
            usage_url: USAGE_URL.to_string(),
            organization_usage_url: ORGANIZATION_USAGE_URL.to_string(),
            shared_usage_url: SHARED_USAGE_URL.to_string(),
            user_plan_url: USER_PLAN_URL.to_string(),
            elapsed_since: Box::new(|started| started.elapsed()),
            vault: crate::cookie_vault::CookieVault::new(
                credential_source,
                handle_loader,
                COOKIE_FAMILY,
            ),
        }
    }

    /// The body of one optional request.
    ///
    /// The time already spent is checked before every request rather than once,
    /// because each may use its full timeout and the member reading must still be
    /// delivered.
    async fn optional_body(
        &self,
        url: &str,
        cookie: &str,
        started: Instant,
    ) -> Result<Vec<u8>, FetchError> {
        if (self.elapsed_since)(started) > ORGANIZATION_START_LIMIT {
            return Err(FetchError::Upstream("no time was left to ask".to_string()));
        }
        let http = self.http.as_ref().ok_or_else(|| {
            FetchError::Upstream("the HTTP client could not be built".to_string())
        })?;
        usage_request(url, cookie, ORGANIZATION_TIMEOUT)
            .send_provider_status_first(http, PROVIDER_NAME)
            .await
            .map(|response| response.body)
    }

    /// The body of the member quota request.
    async fn member_body(&self, cookie: &str) -> Result<Vec<u8>, FetchError> {
        let http = self.http.as_ref().ok_or_else(|| {
            FetchError::Upstream("qoder: the HTTP client could not be built".to_string())
        })?;
        let response = usage_request(&self.usage_url, cookie, REQUEST_TIMEOUT)
            .send_raw(http)
            .await?;
        if sent_to_sign_in(
            &self.usage_url,
            response.status,
            &response.final_url,
            response.header("location"),
        ) {
            return Err(FetchError::Unauthorized(
                "qoder session expired: redirected to the sign-in page".to_string(),
            ));
        }
        if !(200..300).contains(&response.status) {
            return Err(crate::http::status_error(response.status, &response.body));
        }
        response.body_for_parsing()?;
        Ok(response.body)
    }

    /// The credits of the member's organization, or `None` where Qoder answered
    /// without usable ones. An error means that a request failed; see [`may_pass`].
    async fn organization_credits(
        &self,
        cookie: &str,
        started: Instant,
    ) -> Result<Option<Pool>, FetchError> {
        let body = self
            .optional_body(&self.organization_usage_url, cookie, started)
            .await?;
        if !is_enterprise_dashboard(&body) {
            return Ok(normalize_organization(&body));
        }
        let shared = self
            .optional_body(&self.shared_usage_url, cookie, started)
            .await?;
        let Some(mut pool) = normalize_shared_usage(&shared) else {
            return Ok(None);
        };
        // The balance stands without its date.
        if let Ok(plan) = self
            .optional_body(&self.user_plan_url, cookie, started)
            .await
        {
            date_pool(&mut pool, &plan);
        }
        Ok(Some(pool))
    }
}

/// Whether a failed request for the organization's credits may work the next time.
/// Any other status is Qoder's answer: this member has no such credits.
fn may_pass(error: &FetchError) -> bool {
    match error {
        FetchError::ProviderStatus(status, _) => *status == 429 || *status >= 500,
        _ => true,
    }
}

/// Cookies any visit sets, which prove nothing about being signed in.
///
/// Measured on this host: a browser that has merely loaded a Qoder page holds
/// exactly one cookie, Alibaba's `tfstk`. Sending it produces a 401, which this
/// module reported as a rejected credential -- so an account nobody ever signed
/// into appeared in `cookieLoginsStale`, telling an operator a working login had
/// expired.
///
/// Grows only with MEASURED evidence, never with plausible-looking names. The
/// two directions are not symmetric: leaving a tracking cookie off this list
/// keeps today's wrong-but-visible report, while wrongly listing a real session
/// cookie makes a signed-in account report as never configured, which is the
/// class that authorises a consumer to forget it.
///
/// THE MEASUREMENT THAT ADMITTED THE REST (2026-08-22). Qoder runs on Alibaba
/// infrastructure, so the tempting move is to add every name that LOOKS like an
/// Alibaba tracker -- which is documentation, not evidence. The check that is
/// actually available: does the same cookie NAME appear on unrelated Alibaba
/// domains in this browser? A name shared with `alibabacloud.com`,
/// `aliexpress.com`, `mmstat.com`, `qwen.ai` and `qwencloud.com` is shared
/// infrastructure and cannot be a Qoder session. Counted on this host:
///
///   cna     7 other domains        isg     4 other domains
///   tfstk   6 other domains        xlly_s  2 other domains
///
/// Two names in the same jar were NOT admitted on that evidence, and one of them
/// has since been admitted on DIFFERENT evidence, which is the more useful half
/// of this note. `_c_WBKFRo` and `_nb_ioWEgULi` appear on qoder.com and nowhere
/// else, so the cross-domain test cannot separate a per-site tracker from a
/// session cookie and both stayed off.
///
/// THE SECOND ADMISSION ROUTE (2026-09-04), and it is not a measurement I could
/// have taken. The operator stated they have never logged in to Qoder, while this
/// browser holds `_c_WBKFRo` for qoder.com. A cookie that exists on a host with no
/// login is set WITHOUT one, so its presence is not evidence of a session -- and
/// that is a fact about the cookie, established by an observation the code cannot
/// make about itself. `_nb_ioWEgULi` stays off: it is absent from this browser
/// entirely, so the same statement says nothing about it.
///
/// This is what made Qoder publish `credential_rejected` on a host that never
/// configured it: three shared trackers plus one unattributable cookie meant the
/// guard declined, the jar was sent, and the upstream answered 401 -- which reads
/// as "your login expired", pointing an operator at a login they never had.
///
/// RESIDUAL RISK, stated rather than argued away: a site may set a cookie name
/// before login and fill it with a session value after. If Qoder does that with
/// this name, a signed-in jar consisting ONLY of these four would now report as
/// unconfigured. That requires a login to set no other cookie at all, which no
/// session mechanism does -- and the guard needs EVERY cookie to be listed, so a
/// single additional cookie puts the jar back in play.
const TRACKING_ONLY_COOKIES: &[&str] = &["_c_WBKFRo", "cna", "isg", "tfstk", "xlly_s"];

/// Whether every cookie present is one that proves nothing.
///
/// Requires ALL of them to be known-tracking. A single unrecognised cookie could
/// be the session, so the jar is sent as before and the upstream decides -- the
/// judgement stays with the only party that can actually make it.
fn jar_is_tracking_only(jar: &CookieJar) -> bool {
    !jar.cookies.is_empty()
        && jar
            .cookies
            .iter()
            .all(|cookie| TRACKING_ONLY_COOKIES.contains(&cookie.name.as_str()))
}

#[async_trait]
impl UsageProvider for QoderProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn is_cookie_based(&self) -> bool {
        true
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
        self.vault.handles()
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let result: Result<ProviderUsage, FetchError> = async {
            let started = Instant::now();
            let (jar, source) = self.vault.jar_for(handle).await?;
            // Qoder's importer does not designate one session-cookie name, so send
            // every deposited cookie.
            let cookie = request_cookie_header(&jar).ok_or_else(|| {
                FetchError::NoSession(format!(
                    "no qoder cookies {}",
                    crate::cookie_vault::DEPOSIT_PHRASE
                ))
            })?;
            if jar_is_tracking_only(&jar) {
                return Err(FetchError::NoSession(
                    "only tracking cookies for Qoder: nobody is signed in".to_string(),
                ));
            }

            let body = self.member_body(&cookie).await?;
            let (mut usage, zero_cap) = normalize_member(&body)?;
            // Only a member with no personal credits is asked about: a readable
            // allowance is the member's own quota, and no organization figure
            // replaces it.
            let mut pool = None;
            if zero_cap {
                pool = match self.organization_credits(&cookie, started).await {
                    Ok(pool) => pool,
                    // The empty allowance would show as used up, although the
                    // organization may have credits. As a failure of the service it
                    // leaves the last reading in place, marked as stale.
                    Err(error) if shows_full(&usage) && may_pass(&error) => {
                        return Err(FetchError::Upstream(format!(
                            "qoder: the organization's credits couldn't be read: {error}"
                        )));
                    }
                    Err(_) => None,
                };
            }
            if let Some(pool) = &pool {
                drop_full_window_beside_usable_pool(&mut usage, pool);
            }
            let mut entry = ProviderUsage::healthy(PROVIDER_NAME, None, source, usage);
            entry.spend = pool.map(|pool| vec![pool]);
            Ok(entry)
        }
        .await;
        FetchAttempt::from_provider_usage(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_handles::VaultHandleLoader;
    use crate::vercel::testkit::{credential, MockSource};
    use std::sync::{Arc, Mutex};
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    // CodexBar v0.87.0, TestsPlugin/QoderTeamsOrgBalanceTests.swift: memberJSON,
    // nonzeroMemberJSON, and organizationJSON, with unrelated fields omitted.
    const EMPTY_MEMBER: &str = r#"{
        "total_quota": {"quota_summary": {
            "used_value": 0, "limit_value": 0, "remaining_value": 0, "usage_percentage": 0
        }},
        "nextResetAt": 1767225600000
    }"#;
    const NONEMPTY_MEMBER: &str = r#"{
        "total_quota": {"quota_summary": {
            "used_value": 25, "limit_value": 100, "remaining_value": 75, "usage_percentage": 25
        }},
        "nextResetAt": 1800000000000
    }"#;
    const ORGANIZATION: &str = r#"{
        "displayMode": "qoder",
        "qoderUsage": {
            "userType": "teams", "usageType": "credits", "isQuotaExceeded": false,
            "expiresAt": 1800000000000, "refreshAt": 1800000000000,
            "orgResourcePackage": {"used": 1200, "remaining": 3800, "cap": 5000, "available": true}
        }
    }"#;
    // CodexBar v0.88.0, TestsPlugin/QoderTeamsOrgBalanceTests.swift:
    // enterpriseOrganizationJSON, enterprise and shared.
    const ENTERPRISE_PACKAGE: &str = r#"{
        "displayMode": "qoder",
        "qoderUsage": {
            "userType": "enterprise", "expiresAt": 1798732800000,
            "userQuota": null, "addOnQuota": null,
            "orgResourcePackage": {
                "total": 6000, "used": 2500, "remaining": 3500, "percentage": 42,
                "unit": "credits", "available": true, "cap": 6000
            }
        }
    }"#;
    const ENTERPRISE: &str = r#"{
        "displayMode": "enterprise",
        "enterpriseUsage": {"detailUrl": "https://qoder.com/account/usage"}
    }"#;
    const SHARED: &str = r#"{
        "shared_quota": {"quota_summary": {
            "used_value": 1200, "limit_value": 5000, "remaining_value": 3800, "unit": "credits"
        }},
        "organization_pool": {
            "used_value": 20000, "limit_value": 80000, "remaining_value": 60000
        }
    }"#;
    const PLAN: &str = r#"{"next_refresh_date":1850000000000,"end_date":1860000000000}"#;
    const COOKIE: &str = "session=fixture; preferences=fixture";
    const MEMBER_REQUEST: &str = "GET /api/v2/me/usages/big_model_credits HTTP/1.1";
    const ORGANIZATION_REQUEST: &str = "GET /sash/api/v2/me/usage HTTP/1.1";
    const SHARED_REQUEST: &str =
        "GET /api/v1/me/organization-shared-usages/big_model_credits HTTP/1.1";
    const PLAN_REQUEST: &str = "GET /api/v1/me/userplan HTTP/1.1";
    const ENTERPRISE_REQUESTS: [&str; 4] = [
        MEMBER_REQUEST,
        ORGANIZATION_REQUEST,
        SHARED_REQUEST,
        PLAN_REQUEST,
    ];
    /// A status that makes the mock server accept a request and never answer it.
    const HANG: u16 = 0;

    async fn mock_poll(member: (u16, &str), org: (u16, &str)) -> (FetchAttempt, Vec<String>) {
        mock_routes(
            &[
                (MEMBER_REQUEST, member.0, member.1),
                (ORGANIZATION_REQUEST, org.0, org.1),
            ],
            None,
        )
        .await
    }

    /// One poll of an enterprise member whose personal allowance is empty.
    async fn mock_enterprise(
        shared: (u16, &str),
        plan: (u16, &str),
        elapsed: Option<&[u64]>,
    ) -> (FetchAttempt, Vec<String>) {
        mock_routes(
            &[
                (MEMBER_REQUEST, 200, EMPTY_MEMBER),
                (ORGANIZATION_REQUEST, 200, ENTERPRISE),
                (SHARED_REQUEST, shared.0, shared.1),
                (PLAN_REQUEST, plan.0, plan.1),
            ],
            elapsed,
        )
        .await
    }

    /// `elapsed` gives the milliseconds spent at each check of the time budget,
    /// in order; without it the real clock is used.
    async fn mock_routes(
        routes: &[(&str, u16, &str)],
        elapsed: Option<&[u64]>,
    ) -> (FetchAttempt, Vec<String>) {
        mock_routes_with_location(routes, elapsed, "/unexpected").await
    }

    /// `location` is the redirect target every response carries.
    async fn mock_routes_with_location(
        routes: &[(&str, u16, &str)],
        elapsed: Option<&[u64]>,
        location: &str,
    ) -> (FetchAttempt, Vec<String>) {
        let location = location.to_string();
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let routes: Vec<(String, u16, String)> = routes
            .iter()
            .map(|(line, status, body)| (line.to_string(), *status, body.to_string()))
            .collect();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let request = crate::loopback::read_request(&mut stream).await;
                let (status, body) = routes
                    .iter()
                    .find(|(line, _, _)| request.lines().next() == Some(line))
                    .map_or((404, "{}"), |(_, status, body)| (*status, body.as_str()));
                recorded.lock().unwrap().push(request);
                if status == HANG {
                    std::future::pending::<()>().await;
                }
                let response = format!(
                    "HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\nlocation: {location}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let id = "cookie:qoder.com:fixture";
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[(id, "cookie")]);
        let (source, reports) = MockSource::serving(&[(id, credential(COOKIE, 1))]);
        let mut provider = QoderProvider::new_with_handle_loader(Some(source), loader);
        let loopback = |url| format!("{base}{}", reqwest::Url::parse(url).unwrap().path());
        provider.usage_url = loopback(USAGE_URL);
        provider.organization_usage_url = loopback(ORGANIZATION_USAGE_URL);
        provider.shared_usage_url = loopback(SHARED_USAGE_URL);
        provider.user_plan_url = loopback(USER_PLAN_URL);
        if let Some(elapsed) = elapsed {
            let elapsed: Vec<u64> = elapsed.into();
            let checks = Mutex::new(elapsed.into_iter());
            provider.elapsed_since = Box::new(move |_| {
                Duration::from_millis(checks.lock().unwrap().next().expect("an extra check"))
            });
        }
        let handle = provider.handles().unwrap().remove(0);
        let attempt = provider.fetch_handle(&handle).await;
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        assert!(
            reports.lock().unwrap().is_empty(),
            "cookie auth is not reported to the vault"
        );
        (
            attempt,
            Arc::try_unwrap(requests).unwrap().into_inner().unwrap(),
        )
    }

    fn credits(minor: i64) -> Amount {
        Amount {
            minor,
            exponent: 0,
            unit: "credits".to_string(),
        }
    }

    fn only_pool(attempt: &FetchAttempt) -> &Pool {
        match attempt.pools.as_deref() {
            Some([pool]) => pool,
            other => panic!("expected exactly one pool, got {other:?}"),
        }
    }

    fn assert_request_order(requests: &[String], expected: &[&str]) {
        let lines: Vec<_> = requests
            .iter()
            .map(|request| request.lines().next().unwrap())
            .collect();
        assert_eq!(lines, expected);
    }

    #[tokio::test]
    async fn empty_teams_member_keeps_its_window_beside_one_organization_pool() {
        let (attempt, requests) = mock_poll((200, EMPTY_MEMBER), (200, ORGANIZATION)).await;
        assert_request_order(&requests, &[MEMBER_REQUEST, ORGANIZATION_REQUEST]);
        for request in &requests {
            let header = |key| {
                request
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find_map(|(name, value)| name.eq_ignore_ascii_case(key).then(|| value.trim()))
            };
            assert_eq!(header("cookie"), Some(COOKIE));
            assert_eq!(header("origin"), Some("https://qoder.com"));
            assert_eq!(header("referer"), Some("https://qoder.com/account/usage"));
        }
        let usage = attempt.usage.unwrap();
        assert_eq!(usage, normalize_usage(EMPTY_MEMBER.as_bytes()).unwrap());
        let member = usage.primary.unwrap();
        assert_eq!(member.used_percent, 0.0);
        assert_eq!(member.resets_at.as_deref(), Some("2026-01-01T00:00:00Z"));
        assert_eq!(
            attempt.pools.unwrap(),
            vec![Pool {
                id: "organization_credits".to_string(),
                label: "Organization credits".to_string(),
                funding: PoolFunding::Unknown,
                remaining: Some(Amount {
                    minor: 3800,
                    exponent: 0,
                    unit: "credits".to_string()
                }),
                total: Some(Amount {
                    minor: 5000,
                    exponent: 0,
                    unit: "credits".to_string()
                }),
                basis: PoolBasis::Reported,
                spendable: None,
                resets_at: None,
                expires_at: None,
                unlimited: None,
            }]
        );
    }

    #[test]
    fn organization_exhaustion_does_not_override_a_positive_or_invent_a_missing_remainder() {
        // CodexBar v0.87.0, TestsPlugin/QoderTeamsOrgBalanceTests.swift:
        // exhaustedOrganizationJSON, positiveBalanceOrganizationJSON and
        // flagOnlyExhaustedOrganizationJSON.
        let exceeded =
            ORGANIZATION.replace("\"isQuotaExceeded\": false", "\"isQuotaExceeded\": true");
        let zero = exceeded.replace("3800", "0").replace("1200", "0");
        let pool = normalize_organization(zero.as_bytes()).unwrap();
        assert_eq!(pool.remaining.unwrap().minor, 0);
        assert_eq!(pool.basis, PoolBasis::Reported);
        assert_eq!(pool.spendable, Some(false));

        let positive = exceeded.replace("3800", "100").replace("1200", "5000");
        let pool = normalize_organization(positive.as_bytes()).unwrap();
        assert_eq!(pool.remaining.unwrap().minor, 100);
        assert_eq!(pool.spendable, None);

        let unknown = zero.replace("\"remaining\": 0, ", "");
        let pool = normalize_organization(unknown.as_bytes()).unwrap();
        assert_eq!(pool.remaining, None);
        assert_eq!(pool.basis, PoolBasis::Unstated);
        assert_eq!(pool.spendable, Some(false));
    }

    #[test]
    fn organization_credit_amounts_are_exact_and_never_derived_from_unreadable_data() {
        let precise = ORGANIZATION
            .replace("5000", "10000000")
            .replace("3800", "9007199.254740993");
        let amount = normalize_organization(precise.as_bytes())
            .unwrap()
            .remaining
            .unwrap();
        assert_eq!((amount.minor, amount.exponent), (9_007_199_254_740_993, 9));

        let unstated = ORGANIZATION.replace("\"remaining\": 3800, ", "");
        let fractional = unstated.replace("1200", "1199.999999999");
        let pool = normalize_organization(fractional.as_bytes()).unwrap();
        assert_eq!(pool.basis, PoolBasis::Derived);
        let amount = pool.remaining.unwrap();
        assert_eq!((amount.minor, amount.exponent), (3_800_000_000_001, 9));
        let over_cap = unstated.replace("1200", "5001");
        assert_eq!(
            normalize_organization(over_cap.as_bytes())
                .unwrap()
                .remaining
                .unwrap()
                .minor,
            0
        );

        for malformed in ["\"3800\"", "-1", "0.0000000001"] {
            assert!(
                normalize_organization(ORGANIZATION.replace("3800", malformed).as_bytes())
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn an_enterprise_member_of_a_qoder_dashboard_gets_the_organization_package() {
        let (attempt, requests) = mock_poll((200, EMPTY_MEMBER), (200, ENTERPRISE_PACKAGE)).await;
        assert_request_order(&requests, &[MEMBER_REQUEST, ORGANIZATION_REQUEST]);
        assert_eq!(
            attempt.usage.as_ref().unwrap(),
            &normalize_usage(EMPTY_MEMBER.as_bytes()).unwrap()
        );
        let pool = only_pool(&attempt);
        assert_eq!(pool.remaining, Some(credits(3500)));
        assert_eq!(pool.total, Some(credits(6000)));
        assert_eq!((&pool.resets_at, &pool.expires_at), (&None, &None));
    }

    /// `organization_pool` holds 60000 of 80000 credits in this sample, so a
    /// reading taken from it could not produce these amounts.
    #[tokio::test]
    async fn an_enterprise_dashboard_publishes_only_the_members_share_with_its_refresh() {
        let (attempt, requests) = mock_enterprise((200, SHARED), (200, PLAN), None).await;
        assert_request_order(&requests, &ENTERPRISE_REQUESTS);
        for request in &requests {
            assert!(
                request.lines().any(|line| line
                    .split_once(':')
                    .is_some_and(|(name, value)| name.eq_ignore_ascii_case("cookie")
                        && value.trim() == COOKIE)),
                "every request carries the deposited cookie"
            );
        }
        assert_eq!(
            attempt.usage.as_ref().unwrap(),
            &normalize_usage(EMPTY_MEMBER.as_bytes()).unwrap(),
            "the plan's dates belong to the pool, not to the member window"
        );
        assert_eq!(
            only_pool(&attempt),
            &Pool {
                id: "organization_credits".to_string(),
                label: "Organization credits".to_string(),
                funding: PoolFunding::Unknown,
                remaining: Some(credits(3800)),
                total: Some(credits(5000)),
                basis: PoolBasis::Reported,
                spendable: None,
                resets_at: Some("2028-08-16T00:53:20Z".to_string()),
                expires_at: None,
                unlimited: None,
            }
        );
    }

    #[tokio::test]
    async fn an_enterprise_plan_without_a_refresh_date_gives_the_pool_an_expiry() {
        for refresh in ["0", "-1", "\"0\"", "\"1970-01-01T00:00:00Z\"", "null"] {
            let plan = PLAN.replace("1850000000000", refresh);
            let (attempt, _) = mock_enterprise((200, SHARED), (200, &plan), None).await;
            let pool = only_pool(&attempt);
            assert_eq!(pool.resets_at, None, "{refresh}");
            assert_eq!(
                pool.expires_at.as_deref(),
                Some("2028-12-09T18:40:00Z"),
                "{refresh}"
            );
        }
    }

    #[tokio::test]
    async fn a_failed_or_undated_plan_keeps_the_enterprise_balance() {
        for plan in [
            (401, "{}"),
            (403, "{}"),
            (302, PLAN),
            (200, "not JSON"),
            (200, "{}"),
            (200, r#"{"next_refresh_date":0,"end_date":-1}"#),
        ] {
            let (attempt, requests) = mock_enterprise((200, SHARED), plan, None).await;
            assert_request_order(&requests, &ENTERPRISE_REQUESTS);
            let pool = only_pool(&attempt);
            assert_eq!(pool.remaining, Some(credits(3800)), "{plan:?}");
            assert_eq!((&pool.resets_at, &pool.expires_at), (&None, &None));
        }
    }

    #[tokio::test]
    async fn an_unusable_enterprise_share_keeps_the_member_and_asks_for_no_plan() {
        for shared in [
            (401, "{}"),
            (302, SHARED),
            (200, "not JSON"),
            (
                200,
                r#"{"organization_pool":{"used_value":10,"limit_value":100}}"#,
            ),
            (
                200,
                r#"{"shared_quota":{"quota_summary":{"used_value":0,"limit_value":0}}}"#,
            ),
            (
                200,
                r#"{"shared_quota":{"quota_summary":{"used_value":-1,"limit_value":10}}}"#,
            ),
            (
                200,
                r#"{"shared_quota":{"quota_summary":{"used_value":0,"limit_value":1,"remaining_value":2}}}"#,
            ),
        ] {
            let (attempt, requests) = mock_enterprise(shared, (200, PLAN), None).await;
            assert_request_order(&requests, &ENTERPRISE_REQUESTS[..3]);
            assert_eq!(
                attempt.usage.unwrap(),
                normalize_usage(EMPTY_MEMBER.as_bytes()).unwrap(),
                "{shared:?}"
            );
            assert_eq!(attempt.pools, None, "{shared:?}");
        }
    }

    #[test]
    fn enterprise_amounts_are_exact_and_a_missing_remainder_is_marked_derived() {
        let precise = SHARED
            .replace("5000", "10000000")
            .replace("3800", "9007199.254740993");
        let amount = normalize_shared_usage(precise.as_bytes())
            .unwrap()
            .remaining
            .unwrap();
        assert_eq!((amount.minor, amount.exponent), (9_007_199_254_740_993, 9));

        let unstated = SHARED.replace("\"remaining_value\": 3800, ", "");
        let pool = normalize_shared_usage(unstated.as_bytes()).unwrap();
        assert_eq!(pool.remaining, Some(credits(3800)));
        assert_eq!(pool.basis, PoolBasis::Derived);

        for unreadable in ["\"3800\"", "-1"] {
            let body = SHARED.replace("3800", unreadable);
            assert!(normalize_shared_usage(body.as_bytes()).is_none());
        }
        // A stated remainder does not rescue a reading whose usage is negative.
        let negative = SHARED.replace("1200", "-1");
        assert!(normalize_shared_usage(negative.as_bytes()).is_none());
    }

    /// Each row lists the time spent at the check before each optional request;
    /// one past the limit is where the poll must stop asking.
    #[tokio::test]
    async fn every_optional_request_is_skipped_once_the_time_budget_is_spent() {
        for (elapsed, sent, has_pool) in [
            (&[16_001][..], 1, false),
            (&[16_000, 16_001][..], 2, false),
            (&[0, 16_000, 16_001][..], 3, true),
            (&[0, 0, 16_000][..], 4, true),
        ] {
            let (attempt, requests) =
                mock_enterprise((200, SHARED), (200, PLAN), Some(elapsed)).await;
            assert_request_order(&requests, &ENTERPRISE_REQUESTS[..sent]);
            assert_eq!(attempt.pools.is_some(), has_pool, "{elapsed:?}");
            assert_eq!(
                attempt.usage.unwrap(),
                normalize_usage(EMPTY_MEMBER.as_bytes()).unwrap()
            );
        }
    }

    /// A stalled plan request ends at the optional timeout, well before the
    /// member request's fifteen seconds, and costs only the date.
    #[tokio::test]
    async fn a_stalled_plan_request_costs_only_the_date() {
        let started = Instant::now();
        let (attempt, requests) = mock_enterprise((200, SHARED), (HANG, ""), None).await;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_request_order(&requests, &ENTERPRISE_REQUESTS);
        assert!(attempt.usage.unwrap().primary.is_some());
        assert_eq!(attempt.pools.unwrap()[0].resets_at, None);
    }

    /// With no stated percentage an empty allowance reads as fully used, which
    /// would steer a consumer away from an account that has shared credits.
    #[tokio::test]
    async fn an_empty_allowance_is_not_reported_full_beside_usable_shared_credits() {
        let unstated = EMPTY_MEMBER.replace(", \"usage_percentage\": 0", "");
        let stated_full =
            EMPTY_MEMBER.replace("\"usage_percentage\": 0", "\"usage_percentage\": 100");
        for member in [&unstated, &stated_full] {
            let window = normalize_usage(member.as_bytes()).unwrap();
            assert_eq!(window.primary.as_ref().unwrap().used_percent, 100.0);

            for (organization, usable) in [
                (ORGANIZATION.to_string(), true),
                (ENTERPRISE.to_string(), true),
                // Exhausted, unstated and unreadable balances offer nothing to
                // draw on, so the member window stays.
                (ORGANIZATION.replace("3800", "0"), false),
                (
                    ORGANIZATION
                        .replace("\"remaining\": 3800, ", "")
                        .replace("\"isQuotaExceeded\": false", "\"isQuotaExceeded\": true"),
                    false,
                ),
                (ORGANIZATION.replace("3800", "\"3800\""), false),
            ] {
                let (attempt, _) = mock_routes(
                    &[
                        (MEMBER_REQUEST, 200, member),
                        (ORGANIZATION_REQUEST, 200, &organization),
                        (SHARED_REQUEST, 200, SHARED),
                        (PLAN_REQUEST, 200, PLAN),
                    ],
                    None,
                )
                .await;
                let expected = if usable {
                    assert_eq!(only_pool(&attempt).remaining, Some(credits(3800)));
                    Usage::default()
                } else {
                    window.clone()
                };
                assert_eq!(attempt.usage.unwrap(), expected, "{organization}");
            }
        }
    }

    /// The same empty allowance when the organization can't be asked: nobody knows
    /// then whether there are credits, so it isn't reported as used up.
    #[tokio::test]
    async fn an_empty_allowance_is_not_reported_full_when_the_organization_request_fails() {
        let member = EMPTY_MEMBER.replace(", \"usage_percentage\": 0", "");
        for (organization, shared, elapsed) in [
            ((503, "{}"), (200, SHARED), None),
            ((429, "{}"), (200, SHARED), None),
            ((200, ENTERPRISE), (503, "{}"), None),
            ((200, ORGANIZATION), (200, SHARED), Some(&[16_001][..])),
        ] {
            let (attempt, _) = mock_routes(
                &[
                    (MEMBER_REQUEST, 200, &member),
                    (ORGANIZATION_REQUEST, organization.0, organization.1),
                    (SHARED_REQUEST, shared.0, shared.1),
                    (PLAN_REQUEST, 200, PLAN),
                ],
                elapsed,
            )
            .await;
            let case = format!("{organization:?} {shared:?} {elapsed:?}");
            let error = attempt.usage.expect_err(&case);
            assert_eq!(error.error_class(), "upstream_failed", "{case}");
            assert_eq!(attempt.pools, None, "{case}");
        }
    }

    /// A person without a company is refused. That's an answer, so the empty
    /// allowance shows, or the account could never be read.
    #[tokio::test]
    async fn an_empty_allowance_shows_when_the_organization_request_is_refused() {
        let member = EMPTY_MEMBER.replace(", \"usage_percentage\": 0", "");
        for (organization, shared) in [
            ((403, "{}"), (200, SHARED)),
            ((404, "{}"), (200, SHARED)),
            ((401, "{}"), (200, SHARED)),
            ((302, ORGANIZATION), (200, SHARED)),
            ((200, ENTERPRISE), (403, "{}")),
        ] {
            let (attempt, _) = mock_routes(
                &[
                    (MEMBER_REQUEST, 200, &member),
                    (ORGANIZATION_REQUEST, organization.0, organization.1),
                    (SHARED_REQUEST, shared.0, shared.1),
                    (PLAN_REQUEST, 200, PLAN),
                ],
                None,
            )
            .await;
            let case = format!("{organization:?} {shared:?}");
            assert_eq!(attempt.pools, None, "{case}");
            let window = attempt.usage.expect(&case).primary.expect(&case);
            assert_eq!(window.used_percent, 100.0, "{case}");
        }
    }

    #[test]
    fn a_reset_at_or_below_zero_is_not_a_date() {
        let reset = |value: &str| {
            normalize_usage(NONEMPTY_MEMBER.replace("1800000000000", value).as_bytes())
                .unwrap()
                .primary
                .unwrap()
                .resets_at
        };
        for unset in [
            "0",
            "-1",
            "0.5",
            "\"0\"",
            "\"-1\"",
            "\"1970-01-01T00:00:00Z\"",
            "\"0001-01-01T00:00:00Z\"",
        ] {
            assert_eq!(reset(unset), None, "{unset}");
        }
        for stated in ["1800000000", "1800000000000", "\"2027-01-15T08:00:00Z\""] {
            assert_eq!(
                reset(stated).as_deref(),
                Some("2027-01-15T08:00:00Z"),
                "{stated}"
            );
        }
    }

    #[tokio::test]
    async fn personal_plan_never_publishes_an_organization_package() {
        let personal = ORGANIZATION.replace("\"teams\"", "\"personal\"");
        let (attempt, requests) = mock_poll((200, EMPTY_MEMBER), (200, &personal)).await;
        assert_request_order(&requests, &[MEMBER_REQUEST, ORGANIZATION_REQUEST]);
        assert_eq!(
            attempt.usage.unwrap(),
            normalize_usage(EMPTY_MEMBER.as_bytes()).unwrap()
        );
        assert_eq!(attempt.pools, None);
    }

    #[tokio::test]
    async fn nonempty_member_including_shared_allotment_never_probes_the_organization() {
        let shared_only = EMPTY_MEMBER.replace(
            "\"nextResetAt\"",
            r#""sharedQuota": {"quotaSummary": {"usedValue": 100, "limitValue": 100}}, "nextResetAt""#,
        );
        for member in [NONEMPTY_MEMBER, &shared_only] {
            let (attempt, requests) = mock_poll((200, member), (200, ORGANIZATION)).await;
            assert_request_order(&requests, &[MEMBER_REQUEST]);
            assert_eq!(
                attempt.usage.unwrap(),
                normalize_usage(member.as_bytes()).unwrap()
            );
            assert_eq!(attempt.pools, None);
        }
    }

    #[tokio::test]
    async fn failed_optional_request_keeps_the_member_and_does_not_follow_redirects() {
        for org in [
            (401, r#"{"error":"unauthorized"}"#),
            (200, "not JSON"),
            (302, ORGANIZATION),
        ] {
            let (attempt, requests) = mock_poll((200, EMPTY_MEMBER), org).await;
            assert_request_order(&requests, &[MEMBER_REQUEST, ORGANIZATION_REQUEST]);
            assert_eq!(
                attempt.usage.unwrap(),
                normalize_usage(EMPTY_MEMBER.as_bytes()).unwrap()
            );
            assert_eq!(attempt.pools, None);
        }
    }

    #[tokio::test]
    async fn rejected_or_unreadable_member_read_does_not_probe_the_organization() {
        for (status, class) in [
            (401, "credential_rejected"),
            (403, "credential_rejected"),
            (200, "decode_failed"),
        ] {
            let (attempt, requests) = mock_poll((status, "{}"), (200, ORGANIZATION)).await;
            assert_request_order(&requests, &[MEMBER_REQUEST]);
            assert_eq!(attempt.usage.unwrap_err().error_class(), class);
            assert_eq!(attempt.pools, None);
        }
    }

    fn jar_of(names: &[&str]) -> CookieJar {
        CookieJar {
            cookies: names
                .iter()
                .map(|name| crate::cookie_jar::Cookie {
                    name: (*name).to_string(),
                    value: "x".to_string(),
                })
                .collect(),
        }
    }

    /// A deposited header is sent whole, although it carries no per-cookie host.
    ///
    /// A host filter here would see an empty host on every deposited cookie and
    /// drop them all, so a signed-in deposit would report as nobody signed in.
    #[test]
    fn a_deposited_header_is_sent_whole() {
        let jar = CookieJar::from_header("cna=1; qoder_session=abc");
        assert_eq!(
            request_cookie_header(&jar).as_deref(),
            Some("cna=1; qoder_session=abc")
        );
        assert_eq!(request_cookie_header(&CookieJar::from_header("")), None);
    }

    /// A jar holding only tracking cookies means nobody signed in.
    ///
    /// LIVE MEASUREMENT, this host: exactly one cookie, `tfstk`. Sending it
    /// returns 401, which was published as a rejected credential and put qoder
    /// in `cookieLoginsStale` -- telling an operator that a working login had
    /// expired, for an account that never existed.
    #[test]
    fn a_tracking_only_jar_is_nobody_signed_in() {
        assert!(jar_is_tracking_only(&jar_of(&["tfstk"])));
    }

    /// One unrecognised cookie is enough to send the jar as before.
    ///
    /// The asymmetry is deliberate and is the whole shape of this guard. An
    /// unknown cookie could be the session, and reporting a signed-in account as
    /// never configured is the class that authorises a consumer to forget it --
    /// strictly worse than today's wrong-but-visible report. So the judgement
    /// goes back to the upstream, which is the only party that can make it.
    /// The real jar this host holds reads as nobody signed in, once the
    /// shared-infrastructure names are known.
    ///
    /// SHAPE OBSERVED ON THIS HOST 2026-08-22, minus the two names that could
    /// not be attributed. Each of these appears on unrelated Alibaba domains in
    /// the same browser -- `alibabacloud.com`, `aliexpress.com`, `mmstat.com`,
    /// `qwen.ai`, `qwencloud.com` -- which is what admitted them: a name shared
    /// across unrelated properties is infrastructure, not a Qoder session.
    #[test]
    fn a_jar_of_shared_alibaba_infrastructure_is_nobody_signed_in() {
        assert!(jar_is_tracking_only(&jar_of(&[
            "cna", "isg", "tfstk", "xlly_s"
        ])));
        // Order must not matter: the jar arrives in whatever order the store
        // returns, and a rule that depended on it would pass here and fail live.
        assert!(jar_is_tracking_only(&jar_of(&[
            "xlly_s", "tfstk", "isg", "cna"
        ])));
    }

    /// The jar this browser actually holds reports an absent credential.
    ///
    /// LIVE-OBSERVED FIXTURE, 2026-09-04: `.qoder.com` carries exactly these four
    /// cookies on a host whose operator has never logged in to Qoder. Before
    /// `_c_WBKFRo` was admitted, this jar was sent to the upstream, answered 401,
    /// and published `credential_rejected` -- telling an operator their login had
    /// expired when they had never had one.
    ///
    /// The two classes are not interchangeable: `credential_absent` puts the
    /// provider in the unconfigured bucket where nobody is asked to act, while
    /// `credential_rejected` asks for a repair. Getting this backwards is cheap to
    /// do and expensive to read.
    #[test]
    fn the_live_jar_on_a_host_that_never_logged_in_reports_absent() {
        assert!(jar_is_tracking_only(&jar_of(&[
            "_c_WBKFRo",
            "cna",
            "isg",
            "tfstk"
        ])));
    }

    /// A cookie seen only on this domain and never observed without a login stays
    /// off the list.
    ///
    /// THE CONTROL, and the reason the list did not simply widen until the guard
    /// fired. `_nb_ioWEgULi` has the same qoder-only shape `_c_WBKFRo` has, and is
    /// NOT admitted, because the evidence that admitted the other one -- observed
    /// present on a host with no login -- does not exist for this name. Widening on
    /// resemblance would look like progress and would report a signed-in account as
    /// never configured.
    #[test]
    fn a_cookie_with_no_evidence_behind_it_keeps_the_jar_in_play() {
        assert!(!jar_is_tracking_only(&jar_of(&[
            "cna",
            "isg",
            "tfstk",
            "xlly_s",
            "_c_WBKFRo",
            "_nb_ioWEgULi"
        ])));
    }

    #[test]
    fn an_unrecognised_cookie_keeps_the_jar_in_play() {
        assert!(!jar_is_tracking_only(&jar_of(&["tfstk", "qoder_session"])));
        assert!(!jar_is_tracking_only(&jar_of(&["qoder_session"])));
    }

    /// An empty jar is not "tracking only" -- it is handled before this runs.
    ///
    /// Without the emptiness check the predicate answers true for no cookies at
    /// all, which is a different state with its own message, and folding them
    /// would report "only tracking cookies" for a jar that has none.
    #[test]
    fn an_empty_jar_is_a_different_state() {
        assert!(!jar_is_tracking_only(&jar_of(&[])));
    }

    #[test]
    fn maps_snake_case_percentage_and_provider_reset_to_primary() {
        let payload = br#"{
            "next_reset_at": "2024-09-01T00:00:00Z",
            "total_quota": {
                "quota_summary": {
                    "used_value": 125,
                    "limit_value": 500,
                    "remaining_value": 375,
                    "usage_percentage": 37.5,
                    "unit": "credit"
                }
            }
        }"#;

        let usage = normalize_usage(payload).unwrap();
        assert_eq!(
            usage,
            Usage {
                unmetered_pools: None,
                primary: Some(RateWindow {
                    window_kind: None,
                    used_percent: 37.5,
                    raw_used_percent: None,
                    resets_at: Some("2024-09-01T00:00:00Z".to_string()),
                    window_minutes: None,
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
                }),
                secondary: None,
                tertiary: None,
                extra_rate_windows: None,
            }
        );
    }

    #[test]
    fn merges_base_and_shared_quota_before_computing_percentage() {
        let payload = br#"{
            "totalQuota": {
                "quotaSummary": {
                    "usedValue": 1500,
                    "limitValue": 1500,
                    "remainingValue": 0,
                    "usagePercentage": 100
                }
            },
            "sharedQuota": {
                "quotaSummary": {
                    "usedValue": 200,
                    "limitValue": 1000,
                    "remainingValue": 800,
                    "usagePercentage": 20
                }
            }
        }"#;

        let usage = normalize_usage(payload).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 68.0);
        assert_eq!(primary.resets_at, None);
        assert_eq!(primary.window_minutes, None);
        assert_eq!(usage.secondary, None);
        assert_eq!(usage.tertiary, None);
        assert_eq!(usage.extra_rate_windows, None);
    }

    #[test]
    fn emits_percentage_window_when_reset_is_absent() {
        let payload = br#"{
            "total_quota": {
                "quota_summary": {
                    "used_value": 75,
                    "limit_value": 500,
                    "remaining_value": 425,
                    "usage_percentage": 15
                }
            }
        }"#;

        let usage = normalize_usage(payload).unwrap();
        assert_eq!(
            usage,
            Usage {
                unmetered_pools: None,
                primary: Some(RateWindow {
                    window_kind: None,
                    used_percent: 15.0,
                    raw_used_percent: None,
                    resets_at: None,
                    window_minutes: None,
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
                }),
                secondary: None,
                tertiary: None,
                extra_rate_windows: None,
            }
        );
    }

    /// The cases of CodexBar v0.88.2 `Tests/CodexBarTests/CookieProviderCutoverTests.swift`,
    /// `Qoder manual sign-in redirects stay regional and unrelated redirects keep the session`,
    /// with the other redirect statuses and near misses of the path.
    #[test]
    fn only_the_sign_in_page_of_the_same_site_is_an_ended_session() {
        for (status, target, ended) in [
            (302, "https://www.qoder.com/login", true),
            (302, "//www.qoder.com/login", true),
            (302, "//qoder.com.cn/login", false),
            (302, "/login?next=usage", true),
            (200, "https://qoder.com/signin", true),
            (302, "https://qoder.com/maintenance", false),
            (302, "https://qoder.com.invalid/login", false),
            (302, "https://qoder.com.cn/login", false),
            (302, "http://qoder.com/login", false),
            (304, "/login", false),
            (301, "/SignIn", true),
            (303, "/login/", true),
            (307, "/login#form", true),
            (308, "https://qoder.com:443/login", true),
            (302, "https://qoder.com:8443/login", false),
            (302, "/loginhelp", false),
            (302, "/docs/login", false),
            (200, "https://qoder.com.cn/login", false),
            (200, USAGE_URL, false),
            (500, "/login", false),
        ] {
            let (final_url, location) = match status {
                200 => (target, None),
                _ => (USAGE_URL, Some(target)),
            };
            assert_eq!(
                sent_to_sign_in(USAGE_URL, status, final_url, location),
                ended,
                "HTTP {status} {target}"
            );
        }
        assert!(!sent_to_sign_in(USAGE_URL, 302, USAGE_URL, None));
    }

    /// The server offers a readable quota at every redirect target, so following
    /// one would show as a second request and a healthy entry.
    #[tokio::test]
    async fn a_redirected_member_request_is_answered_without_following_it() {
        for (location, class) in [
            ("/login?next=usage", "credential_rejected"),
            ("/signin", "credential_rejected"),
            ("/maintenance", "upstream_failed"),
        ] {
            for status in [301, 302, 303, 307, 308] {
                let target = format!("GET {location} HTTP/1.1");
                let (attempt, requests) = mock_routes_with_location(
                    &[
                        (MEMBER_REQUEST, status, ""),
                        (&target, 200, NONEMPTY_MEMBER),
                    ],
                    None,
                    location,
                )
                .await;
                let case = format!("HTTP {status} to {location}");
                assert_request_order(&requests, &[MEMBER_REQUEST]);
                let error = attempt.usage.unwrap_err();
                assert_eq!(error.error_class(), class, "{case}");
                if class == "upstream_failed" {
                    assert!(error.to_string().contains(&format!("HTTP {status}")));
                }
            }
        }
    }

    #[tokio::test]
    async fn a_sign_in_page_on_another_host_is_never_contacted() {
        let other = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let location = format!("http://{}/login", other.local_addr().unwrap());
        let poll = mock_routes_with_location(&[(MEMBER_REQUEST, 302, "")], None, &location);
        let (attempt, requests) = tokio::select! {
            result = poll => result,
            _ = other.accept() => panic!("the redirect target was contacted"),
        };
        assert_request_order(&requests, &[MEMBER_REQUEST]);
        assert_eq!(attempt.usage.unwrap_err().error_class(), "upstream_failed");
    }
}
