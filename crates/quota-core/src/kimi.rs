//! Kimi (official coding plan) usage fetcher — credential from environment JWT.
//!
//! POST `BillingService/GetUsages` with Bearer + `kimi-auth` cookie and the
//! browser-style client fingerprint CodexBar sends. Weekly quota → `primary`,
//! first 5h rate limit → `secondary`; a best-effort `GetSubscriptionStats` POST
//! adds the monthly and Code 7-day windows to `extra_rate_windows`. A lapsed
//! Code plan, whose GetUsages reply has no FEATURE_CODING usage, publishes
//! those membership windows alone; with none of them it is a decode error.
//! The monthly window's `breakdown` is Kimi Code's part of what was used, from
//! `kimiCodeUsedRatio` (CodexBar v0.88.0 `KimiModels.swift` `KimiCreditBalance`).
//!
//! VERIFICATION: fixture-verified (CodexBar-sourced), NOT live-verified — no
//! `KIMI_AUTH_TOKEN` on this machine. Endpoint, headers, body, and response
//! normalization ported from CodexBar (`Providers/Kimi/KimiUsageFetcher.swift:9-13,
//! 78-172, 200-251`, `KimiModels.swift:3-40`,
//! `KimiUsageSnapshot.swift:34-118`, `KimiSettingsReader.swift:4-22`).
//! Reset parsing also cross-checked with
//! OmniRoute `open-sse/services/usage.ts` `parseResetTime` (~1178-1199) and
//! `getKimiUsage` limit `resetTime` fields (~2492-2517). Rides live-proven `http.rs`.
//!
//! ACCOUNT: the `sub` claim of the `kimi-auth` JWT payload, the same payload
//! already decoded here for the `x-msh-*` headers (it is also sent as
//! `x-traffic-id`). `sub` is the stable Kimi user id, verified on the browser
//! copy of this token. A token that is not a JWT, or carries no `sub`,
//! publishes with no account, as it did before this was read.

use std::future::Future;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use tokio::time::Instant;

use crate::provider::{CredentialHandle, FetchAttempt};
use crate::{
    env,
    http::{optional_within_fetch, Header, JsonRequest},
    model::{ExtraWindow, ProviderUsage, RateWindow, Usage},
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "kimi";
const AUTH_TOKEN_ENV: &[&str] = &["KIMI_AUTH_TOKEN", "kimi_auth_token"];
const USAGE_URL: &str =
    "https://www.kimi.com/apiv2/kimi.gateway.billing.v1.BillingService/GetUsages";
const SUBSCRIPTION_STATS_URL: &str =
    "https://www.kimi.com/apiv2/kimi.gateway.membership.v2.MembershipService/GetSubscriptionStats";
const USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
const RATE_LIMIT_WINDOW_MINUTES: i64 = 300;

#[derive(Debug, Deserialize)]
struct KimiUsageResponse {
    /// Absent (or null) once a Code plan has lapsed: GetUsages then answers
    /// with only a `totalQuota` object and no Code usage pools. Upstream does
    /// not read `totalQuota` either, so neither does this.
    usages: Option<Vec<KimiUsage>>,
}

#[derive(Debug, Deserialize)]
struct KimiUsage {
    scope: String,
    detail: KimiUsageDetail,
    limits: Option<Vec<KimiRateLimit>>,
}

#[derive(Debug, Deserialize)]
struct KimiUsageDetail {
    limit: String,
    used: Option<String>,
    remaining: Option<String>,
    #[serde(rename = "resetTime")]
    reset_time: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KimiRateLimit {
    detail: KimiUsageDetail,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KimiSubscriptionStatsResponse {
    subscription_balance: Option<KimiSubscriptionBalance>,
    ratelimit_code7d: Option<KimiSubscriptionRateLimit>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KimiSubscriptionBalance {
    feature: Option<String>,
    #[serde(rename = "type")]
    balance_type: Option<String>,
    amount_used_ratio: Option<f64>,
    /// Kept as a loose value so that an unreadable share cannot cost the
    /// monthly window it describes.
    kimi_code_used_ratio: Option<serde_json::Value>,
    expire_time: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KimiSubscriptionRateLimit {
    ratio: Option<f64>,
    enabled: Option<bool>,
    reset_time: Option<String>,
}

fn resolve_auth_token() -> Option<String> {
    env::first_env(AUTH_TOKEN_ENV)
}

struct SessionInfo {
    device_id: Option<String>,
    session_id: Option<String>,
    /// The JWT `sub` claim: the Kimi user id. Sent as `x-traffic-id` and also
    /// published as the entry's account.
    traffic_id: Option<String>,
}

/// The account this token belongs to: its `sub` claim, trimmed, or none.
fn session_account(session: Option<&SessionInfo>) -> Option<String> {
    session
        .and_then(|value| value.traffic_id.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// The published entry for one successful fetch, labelled with the token's
/// account when the token names one.
fn web_entry(usage: Usage, session: Option<&SessionInfo>) -> ProviderUsage {
    ProviderUsage::healthy(PROVIDER_NAME, session_account(session), "web", usage)
}

/// Decode JWT payload for optional `x-msh-*` headers (CodexBar `decodeSessionInfo`).
fn decode_session_info(jwt: &str) -> Option<SessionInfo> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut payload = parts[1].replace('-', "+").replace('_', "/");
    while !payload.len().is_multiple_of(4) {
        payload.push('=');
    }
    let payload_bytes = base64_decode(&payload)?;
    let json: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
    let obj = json.as_object()?;
    Some(SessionInfo {
        device_id: obj
            .get("device_id")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        session_id: obj.get("ssid").and_then(|v| v.as_str()).map(str::to_string),
        traffic_id: obj.get("sub").and_then(|v| v.as_str()).map(str::to_string),
    })
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    const DECODE: [u8; 128] = {
        let mut table = [255u8; 128];
        let mut i = 0u8;
        while i < 26 {
            table[(b'A' + i) as usize] = i;
            table[(b'a' + i) as usize] = i + 26;
            i += 1;
        }
        let mut d = 0u8;
        while d < 10 {
            table[(b'0' + d) as usize] = d + 52;
            d += 1;
        }
        table[b'+' as usize] = 62;
        table[b'/' as usize] = 63;
        table
    };

    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &b in bytes {
        if b == b'=' {
            break;
        }
        let val = if b < 128 { DECODE[b as usize] } else { 255 };
        if val == 255 {
            continue;
        }
        buf = (buf << 6) | val as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Parse `resetTime` ISO / epoch (OmniRoute `parseResetTime` + CodexBar ISO8601).
fn parse_reset_time(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(epoch) = trimmed.parse::<f64>() {
        if epoch <= 0.0 {
            return None;
        }
        let secs = if epoch < 1e12 {
            epoch.round() as i64
        } else {
            (epoch / 1000.0).round() as i64
        };
        return env::epoch_to_iso8601(secs);
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.to_utc().format("%Y-%m-%dT%H:%M:%SZ").to_string());
    }
    chrono::DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.fZ")
        .or_else(|_| chrono::DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%SZ"))
        .ok()
        .map(|dt| dt.to_utc().format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn parse_i64(s: &str) -> Option<i64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    t.parse().ok()
}

/// Used count and used-percent from string limit/used/remaining (CodexBar `toUsageSnapshot`).
fn detail_used_percent(detail: &KimiUsageDetail) -> Option<f64> {
    let limit = parse_i64(&detail.limit)?;
    if limit <= 0 {
        return None;
    }
    let used = if let Some(u) = detail.used.as_deref().and_then(parse_i64) {
        u
    } else if let Some(rem) = detail.remaining.as_deref().and_then(parse_i64) {
        limit - rem.clamp(0, limit)
    } else {
        return None;
    };
    let used_clamped = used.clamp(0, limit);
    Some((used_clamped as f64 / limit as f64) * 100.0)
}

fn detail_to_window(detail: &KimiUsageDetail, window_minutes: Option<i64>) -> Option<RateWindow> {
    let used_percent = detail_used_percent(detail)?;
    let resets_at = parse_reset_time(detail.reset_time.as_deref());
    Some(RateWindow {
        window_kind: None,
        used_percent: used_percent.clamp(0.0, 100.0),
        raw_used_percent: None,
        resets_at,
        window_minutes,
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    })
}

/// Normalize GetUsages JSON to the Code plan's weekly and rate-limit windows.
/// Pure — unit-testable.
///
/// `Ok(None)` means the reply carries no FEATURE_CODING usage: `usages` is
/// absent, null, or lists only other scopes. A lapsed Code plan answers this
/// way, so it is not an error on its own; [`publishable_usage`] decides once
/// the membership windows are known. A body of the wrong shape is still a
/// decode error.
fn normalize_coding_usage(body: &[u8]) -> Result<Option<Usage>, FetchError> {
    let response: KimiUsageResponse = serde_json::from_slice(body)
        .map_err(|e| FetchError::Decode(format!("kimi usages not decodable: {e}")))?;

    let Some(coding) = response
        .usages
        .into_iter()
        .flatten()
        .find(|u| u.scope == "FEATURE_CODING")
    else {
        return Ok(None);
    };

    let primary = detail_to_window(&coding.detail, None);
    let secondary = coding
        .limits
        .as_ref()
        .and_then(|limits| limits.first())
        .and_then(|rl| detail_to_window(&rl.detail, Some(RATE_LIMIT_WINDOW_MINUTES)));

    Ok(Some(Usage {
        unmetered_pools: None,
        primary,
        secondary,
        tertiary: None,
        extra_rate_windows: None,
    }))
}

/// Join the Code plan windows from GetUsages with the membership windows from
/// GetSubscriptionStats (the monthly balance and the Code 7-day limit).
///
/// A lapsed Code plan has no FEATURE_CODING usage but can still have a live
/// membership quota, so it publishes the membership windows alone. The weekly
/// and rate-limit slots stay empty: there is no reading for them, and filling
/// them with 0% would claim a fresh quota the account does not have. With no
/// Code usage and no membership window there is nothing to publish, and the
/// reply stays the scope error it has always been. This is CodexBar's rule
/// (`KimiUsageFetcher.fetchUsage`, v0.80.0).
///
/// When the only limit stated is a month that has ended, the reply was read
/// correctly and holds no quota, which is not a decode error.
fn publishable_usage(coding: Option<Usage>, membership: Membership) -> Result<Usage, FetchError> {
    let has_code_window = coding
        .as_ref()
        .is_some_and(|usage| usage.primary.is_some() || usage.secondary.is_some());
    if membership.month_ended && membership.windows.is_empty() && !has_code_window {
        return Err(crate::kimi_for_coding::only_an_ended_month());
    }
    let membership = Some(membership.windows).filter(|windows| !windows.is_empty());
    match coding {
        Some(mut usage) => {
            usage.extra_rate_windows = membership;
            Ok(usage)
        }
        None => match membership {
            Some(windows) => Ok(Usage {
                unmetered_pools: None,
                primary: None,
                secondary: None,
                tertiary: None,
                extra_rate_windows: Some(windows),
            }),
            None => Err(FetchError::Decode(
                "FEATURE_CODING scope not found in response".to_string(),
            )),
        },
    }
}

fn subscription_balance_to_window(balance: KimiSubscriptionBalance) -> Option<ExtraWindow> {
    let matches_feature = balance
        .feature
        .as_deref()
        .is_none_or(|value| value == "FEATURE_OMNI");
    let matches_type = balance
        .balance_type
        .as_deref()
        .is_none_or(|value| value == "SUBSCRIPTION");
    if !matches_feature || !matches_type {
        return None;
    }

    let ratio = balance
        .amount_used_ratio
        .filter(|ratio| ratio.is_finite())?;
    Some(ExtraWindow {
        title: Some("Monthly".to_string()),
        id: Some("kimi-monthly".to_string()),
        window: Some(RateWindow {
            // Kimi's API-key usage endpoint calls this same total
            // `limit_month_total`; neither states its length in days.
            window_kind: Some(cortexkit_provider_usage::window_kind::MONTHLY.to_string()),
            used_percent: (ratio * 100.0).clamp(0.0, 100.0),
            raw_used_percent: None,
            resets_at: parse_reset_time(balance.expire_time.as_deref()),
            window_minutes: None,
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: crate::kimi_for_coding::monthly_breakdown(
                Some(ratio),
                balance
                    .kimi_code_used_ratio
                    .as_ref()
                    .and_then(serde_json::Value::as_f64),
            ),
            model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
        }),
    })
}

fn subscription_rate_limit_to_window(limit: KimiSubscriptionRateLimit) -> Option<ExtraWindow> {
    if limit.enabled == Some(false) {
        return None;
    }

    let ratio = limit.ratio.filter(|ratio| ratio.is_finite())?;
    Some(ExtraWindow {
        title: Some("Code 7-day".to_string()),
        id: Some("kimi-code-7d".to_string()),
        window: Some(RateWindow {
            window_kind: Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
            used_percent: (ratio * 100.0).clamp(0.0, 100.0),
            raw_used_percent: None,
            resets_at: parse_reset_time(limit.reset_time.as_deref()),
            window_minutes: Some(7 * 24 * 60),
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
        }),
    })
}

/// The named quota windows a GetSubscriptionStats reply yields.
#[derive(Debug, Default)]
struct Membership {
    windows: Vec<ExtraWindow>,
    /// The reply had a monthly window whose stated end has passed. It is left
    /// out of `windows`.
    month_ended: bool,
}

/// Normalize GetSubscriptionStats JSON into optional named quota windows.
///
/// A month that ended at or before `now` is not published: its figure describes
/// a period that is over, and what applies since then is unknown.
fn normalize_subscription_stats(body: &[u8], now: DateTime<Utc>) -> Result<Membership, FetchError> {
    let response: KimiSubscriptionStatsResponse = serde_json::from_slice(body)
        .map_err(|e| FetchError::Decode(format!("kimi subscription stats not decodable: {e}")))?;
    let mut membership = Membership::default();
    if let Some(balance) = response.subscription_balance {
        let ended = crate::kimi_for_coding::has_ended(balance.expire_time.as_deref(), now);
        if let Some(monthly) = subscription_balance_to_window(balance) {
            membership.month_ended = ended;
            if !ended {
                membership.windows.push(monthly);
            }
        }
    }
    membership.windows.extend(
        response
            .ratelimit_code7d
            .and_then(subscription_rate_limit_to_window),
    );
    Ok(membership)
}

/// The timezone this module claims when asking Kimi for usage.
///
/// **`TZ` IS ABSENT IN THE SUPERVISED PROCESS**, measured on the running pid
/// rather than in a shell (2026-09-06). launchd sets it for nobody, so this
/// header has always read `UTC` in production while every interactive check from
/// a terminal — where `TZ` is often set — showed the operator's real zone. A
/// value correct where the author looks and absent where the process runs.
///
/// KEPT AS-IS, and the reason is what makes it safe rather than lucky. Upstream
/// treats `r-timezone` as a rendering hint for the console's own display; the
/// quota figures this module reads are absolute counts and epoch-stamped resets,
/// neither of which is zone-relative. So a wrong zone changes nothing we parse.
///
/// That is a claim about a header whose effect we cannot see from here, so it is
/// stated as the reason rather than assumed: if a future payload ever carries a
/// zone-relative field — a local-midnight boundary, a day-partitioned count —
/// this becomes a live defect and the fix is to read the host zone from the OS
/// rather than from the environment, the way a peer replaced `$HOSTNAME` with
/// `gethostname` on exactly this class.
///
/// `UTC` is deliberately not a sentinel in the dangerous sense: it is a real
/// zone that makes the request well-formed, and the alternative — omitting the
/// header — would diverge from the upstream client this lane mirrors.
fn request_timezone() -> String {
    std::env::var("TZ").unwrap_or_else(|_| "UTC".to_string())
}

/// Build either Kimi POST with the same JWT-derived headers CodexBar uses.
fn web_request(
    url: &'static str,
    body: Vec<u8>,
    auth_token: &str,
    session: Option<&SessionInfo>,
) -> JsonRequest {
    let mut req = JsonRequest::post_json(url, body)
        .bearer(auth_token)
        .header(Header::new("Cookie", format!("kimi-auth={auth_token}")))
        .header(Header::new("Origin", "https://www.kimi.com"))
        .header(Header::new("Referer", "https://www.kimi.com/code/console"))
        .header(Header::new("Accept", "*/*"))
        .header(Header::new("Accept-Language", "en-US,en;q=0.9"))
        .header(Header::new("User-Agent", USER_AGENT))
        .header(Header::new("connect-protocol-version", "1"))
        .header(Header::new("x-language", "en-US"))
        .header(Header::new("x-msh-platform", "web"))
        .header(Header::new("r-timezone", request_timezone()));

    if let Some(device_id) = session.and_then(|value| value.device_id.as_deref()) {
        req = req.header(Header::new("x-msh-device-id", device_id));
    }
    if let Some(session_id) = session.and_then(|value| value.session_id.as_deref()) {
        req = req.header(Header::new("x-msh-session-id", session_id));
    }
    if let Some(traffic_id) = session.and_then(|value| value.traffic_id.as_deref()) {
        req = req.header(Header::new("x-traffic-id", traffic_id));
    }

    req
}

async fn fetch_web_usage<F>(
    auth_token: &str,
    started: Instant,
    mut send: impl FnMut(JsonRequest) -> F,
) -> Result<ProviderUsage, FetchError>
where
    F: Future<Output = Result<Vec<u8>, FetchError>>,
{
    let body = serde_json::to_vec(&json!({ "scope": ["FEATURE_CODING"] }))
        .map_err(|e| FetchError::Decode(e.to_string()))?;
    let session = decode_session_info(auth_token);
    let response = send(web_request(USAGE_URL, body, auth_token, session.as_ref())).await?;
    let coding = normalize_coding_usage(&response)?;

    // Membership may add windows or supply the only reading if the Code plan lapses.
    let membership = optional_within_fetch(started, async {
        let response = send(web_request(
            SUBSCRIPTION_STATS_URL,
            b"{}".to_vec(),
            auth_token,
            session.as_ref(),
        ))
        .await?;
        normalize_subscription_stats(&response, Utc::now())
    })
    .await
    .and_then(Result::ok)
    .unwrap_or_default();

    let usage = publishable_usage(coding, membership)?;
    Ok(web_entry(usage, session.as_ref()))
}

/// The Kimi official usage provider.
pub struct KimiProvider {
    http: reqwest::Client,
}

impl KimiProvider {
    pub fn new() -> Self {
        Self {
            http: crate::http::provider_client(),
        }
    }
}

impl Default for KimiProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl UsageProvider for KimiProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let started = Instant::now();
        let result: Result<ProviderUsage, FetchError> = async {
            let auth_token = resolve_auth_token().ok_or_else(|| {
                FetchError::NoSession(format!("none of {AUTH_TOKEN_ENV:?} is set"))
            })?;

            fetch_web_usage(&auth_token, started, |req| req.send(&self.http)).await
        }
        .await;
        FetchAttempt::from_provider_usage(result)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// GetUsages alone, as published when GetSubscriptionStats yields nothing.
    fn normalize_usage(body: &[u8]) -> Result<Usage, FetchError> {
        publishable_usage(normalize_coding_usage(body)?, Membership::default())
    }

    #[tokio::test(start_paused = true)]
    async fn slow_membership_does_not_discard_code_usage() {
        use std::time::Duration;

        let started = Instant::now();
        let mut replies = [
            (
                10,
                br#"{"usages":[{"scope":"FEATURE_CODING","detail":{"limit":"100","used":"25"}}]}"#
                    .as_slice(),
            ),
            (28, b"{}".as_slice()),
        ]
        .into_iter();
        let entry = tokio::time::timeout(
            crate::refresh::FETCH_DEADLINE,
            fetch_web_usage("fixture-token", started, |_| {
                let (delay, body) = replies.next().expect("only two Kimi requests");
                async move {
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                    Ok(body.to_vec())
                }
            }),
        )
        .await
        .expect("membership must not run down the fetch deadline")
        .unwrap();
        assert!(replies.next().is_none());
        assert!(started.elapsed() < Duration::from_secs(16));
        let usage = entry.usage.unwrap();
        assert_eq!(usage.primary.unwrap().used_percent, 25.0);
        assert!(usage.extra_rate_windows.is_none());
    }

    fn at(time: &str) -> DateTime<Utc> {
        time.parse().unwrap()
    }

    /// Read at a moment when no month in these fixtures has ended.
    fn normalize_subscription_stats(body: &[u8]) -> Result<Membership, FetchError> {
        super::normalize_subscription_stats(body, at("2026-06-22T12:00:00Z"))
    }

    /// CodexBar's lapsed-plan GetUsages reply (`KimiLapsedSubscriptionTests`,
    /// v0.80.0): after a paid Code plan lapses, GetUsages answers with only a
    /// `totalQuota` object and no `usages` at all.
    const LAPSED_USAGE_JSON: &[u8] =
        br#"{"totalQuota":{"limit":"100","used":"36","remaining":"64"}}"#;

    /// The GetSubscriptionStats reply from the same upstream test: a live
    /// membership balance with nothing used yet.
    const LAPSED_STATS_JSON: &[u8] = br#"{"subscriptionBalance":{"feature":"FEATURE_OMNI","type":"SUBSCRIPTION","unit":"UNIT_CREDIT",
    "amountUsedRatio":0,"expireTime":"2026-11-22T00:00:00Z"}}"#;

    fn lapsed_usage(stats: &[u8]) -> Result<Usage, FetchError> {
        publishable_usage(
            normalize_coding_usage(LAPSED_USAGE_JSON)?,
            normalize_subscription_stats(stats)?,
        )
    }

    #[test]
    fn decodes_usage_response_without_code_usage_pools() {
        assert!(normalize_coding_usage(LAPSED_USAGE_JSON).unwrap().is_none());
        assert!(normalize_coding_usage(br#"{"usages":null}"#)
            .unwrap()
            .is_none());
    }

    /// The lapsed plan publishes its membership balance, and nothing in the
    /// weekly or rate-limit slots: there is no Code reading to put there.
    #[test]
    fn lapsed_web_session_still_shows_the_membership_balance() {
        let usage = lapsed_usage(LAPSED_STATS_JSON).expect("lapsed plan must publish membership");
        assert!(usage.primary.is_none());
        assert!(usage.secondary.is_none());
        let windows = usage.extra_rate_windows.expect("membership windows");
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].id.as_deref(), Some("kimi-monthly"));
        let monthly = windows[0].window.as_ref().unwrap();
        assert_eq!(monthly.used_percent, 0.0);
        assert_eq!(monthly.resets_at.as_deref(), Some("2026-11-22T00:00:00Z"));
    }

    #[test]
    fn lapsed_web_session_without_membership_balances_keeps_the_scope_error() {
        let err = lapsed_usage(b"{}").unwrap_err();
        assert!(
            matches!(&err, FetchError::Decode(message) if message == "FEATURE_CODING scope not found in response"),
            "{err:?}"
        );
    }

    /// Upstream treats a `usages` list without FEATURE_CODING exactly like an
    /// absent one: membership windows publish, and only their absence errors
    /// (`missing_feature_coding_scope_is_decode_error`).
    #[test]
    fn usages_without_feature_coding_publish_the_membership_windows() {
        let body = br#"{ "usages": [{ "scope": "OTHER", "detail": { "limit": "1" } }] }"#;
        let usage = publishable_usage(
            normalize_coding_usage(body).unwrap(),
            normalize_subscription_stats(&subscription_fixture(true)).unwrap(),
        )
        .expect("membership windows must publish without Code usage");
        assert!(usage.primary.is_none());
        assert!(usage.secondary.is_none());
        let ids: Vec<_> = usage
            .extra_rate_windows
            .unwrap()
            .into_iter()
            .map(|window| window.id.unwrap())
            .collect();
        assert_eq!(ids, ["kimi-monthly", "kimi-code-7d"]);
    }

    /// A live Code plan keeps its own windows and gains the membership ones.
    #[test]
    fn coding_usage_carries_membership_windows_alongside() {
        let usage = publishable_usage(
            normalize_coding_usage(&fixture_body()).unwrap(),
            normalize_subscription_stats(&subscription_fixture(false)).unwrap(),
        )
        .unwrap();
        assert_eq!(usage.primary.unwrap().used_percent, 25.0);
        assert_eq!(usage.secondary.unwrap().used_percent, 20.0);
        assert_eq!(usage.extra_rate_windows.unwrap().len(), 1);
    }

    pub(crate) fn fixture_usage() -> Usage {
        publishable_usage(
            normalize_coding_usage(&fixture_body()).unwrap(),
            normalize_subscription_stats(&subscription_fixture(true)).unwrap(),
        )
        .unwrap()
    }

    fn fixture_body() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "usages": [{
                "scope": "FEATURE_CODING",
                "detail": {
                    "limit": "100",
                    "used": "25",
                    "remaining": "75",
                    "resetTime": "2026-07-01T12:00:00Z"
                },
                "limits": [{
                    "window": { "duration": 5, "timeUnit": "HOUR" },
                    "detail": {
                        "limit": "50",
                        "used": null,
                        "remaining": "40",
                        "resetTime": "2026-06-22T18:00:00Z"
                    }
                }]
            }]
        }))
        .unwrap()
    }

    fn subscription_fixture(enabled: bool) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "ratelimitCode5h": {
                "ratio": 0.4689,
                "enabled": true,
                "resetTime": "2026-07-02T11:56:36.876796734Z"
            },
            "ratelimitCode7d": {
                "ratio": 0.0946,
                "enabled": enabled,
                "resetTime": "2026-07-09T06:56:36.876796734Z"
            },
            "subscriptionBalance": {
                "id": "19eee1de-9092-8315-8000-0000e4e34d79",
                "feature": "FEATURE_OMNI",
                "type": "SUBSCRIPTION",
                "unit": "UNIT_CREDIT",
                "amountUsedRatio": 1.0,
                "kimiCodeUsedRatio": 0.2854,
                "expireTime": "2026-07-23T00:00:00Z"
            }
        }))
        .unwrap()
    }

    #[test]
    fn normalizes_weekly_and_rate_limit_windows() {
        let usage = normalize_usage(&fixture_body()).unwrap();
        let primary = usage.primary.as_ref().unwrap();
        assert_eq!(primary.used_percent, 25.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-07-01T12:00:00Z"));
        assert_eq!(primary.window_minutes, None);

        let secondary = usage.secondary.as_ref().unwrap();
        assert_eq!(secondary.used_percent, 20.0);
        assert_eq!(secondary.resets_at.as_deref(), Some("2026-06-22T18:00:00Z"));
        assert_eq!(secondary.window_minutes, Some(300));
    }

    #[test]
    fn normalizes_subscription_stats_into_two_extra_windows() {
        let windows = normalize_subscription_stats(&subscription_fixture(true))
            .unwrap()
            .windows;
        assert_eq!(windows.len(), 2);

        let monthly = &windows[0];
        assert_eq!(monthly.id.as_deref(), Some("kimi-monthly"));
        assert_eq!(monthly.title.as_deref(), Some("Monthly"));
        let monthly_window = monthly.window.as_ref().unwrap();
        assert_eq!(monthly_window.used_percent, 100.0);
        assert_eq!(
            monthly_window.resets_at.as_deref(),
            Some("2026-07-23T00:00:00Z")
        );
        assert_eq!(monthly_window.window_minutes, None);
        assert_eq!(monthly_window.window_kind.as_deref(), Some("monthly"));

        let code_weekly = &windows[1];
        assert_eq!(code_weekly.id.as_deref(), Some("kimi-code-7d"));
        assert_eq!(code_weekly.title.as_deref(), Some("Code 7-day"));
        let code_weekly_window = code_weekly.window.as_ref().unwrap();
        assert_eq!(code_weekly_window.used_percent, 9.46);
        assert_eq!(
            code_weekly_window.resets_at.as_deref(),
            Some("2026-07-09T06:56:36Z")
        );
        assert_eq!(code_weekly_window.window_kind.as_deref(), Some("weekly"));
        assert_eq!(code_weekly_window.window_minutes, Some(10_080));
    }

    /// The one `kimi-monthly` window of a membership reply holding `balance`.
    fn only_monthly_window(balance: serde_json::Value) -> RateWindow {
        let body = serde_json::to_vec(&json!({ "subscriptionBalance": balance })).unwrap();
        let mut windows = normalize_subscription_stats(&body).unwrap().windows;
        assert_eq!(windows.len(), 1, "a router reads every window as a limit");
        assert_eq!(windows[0].id.as_deref(), Some("kimi-monthly"));
        windows.remove(0).window.unwrap()
    }

    /// Ratios from CodexBar v0.88.0
    /// `Tests/CodexBarTests/KimiMonthlyBreakdownTests.swift`.
    #[test]
    fn the_membership_code_share_is_a_breakdown_and_never_a_window() {
        let window = only_monthly_window(json!({
            "feature": "FEATURE_OMNI",
            "type": "SUBSCRIPTION",
            "amountUsedRatio": 0.5761,
            "kimiCodeUsedRatio": 0.0426,
            "expireTime": "2026-10-22T00:00:00Z"
        }));
        let rows = window.breakdown.expect("Kimi Code share").rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "limit_month_code");
        // 0.0426 of the 0.5761 consumed, not 4.26% of the limit.
        assert_eq!(rows[0].share_percent, Some(7.39));
    }

    #[test]
    fn an_unusable_membership_code_share_leaves_the_monthly_window_alone() {
        for share in [json!(null), json!("x"), json!(-0.1)] {
            let window = only_monthly_window(json!({
                "amountUsedRatio": 0.5,
                "kimiCodeUsedRatio": share
            }));
            assert_eq!(window.used_percent, 50.0, "{share}");
            assert_eq!(window.breakdown, None, "{share}");
        }
        let without_share = only_monthly_window(json!({ "amountUsedRatio": 0.5 }));
        assert_eq!(without_share.breakdown, None);
    }

    #[test]
    fn omits_disabled_subscription_code_window() {
        let windows = normalize_subscription_stats(&subscription_fixture(false))
            .unwrap()
            .windows;
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].id.as_deref(), Some("kimi-monthly"));
        assert!(windows
            .iter()
            .all(|window| window.id.as_deref() != Some("kimi-code-7d")));
    }

    #[test]
    fn remaining_derives_used_when_used_absent() {
        let body = br#"{
            "usages": [{
                "scope": "FEATURE_CODING",
                "detail": {
                    "limit": "10",
                    "remaining": "3",
                    "resetTime": "2026-06-23T00:00:00Z"
                },
                "limits": []
            }]
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 70.0);
        assert!(usage.secondary.is_none());
    }

    #[test]
    fn coding_limits_require_readable_usage_or_remaining() {
        let body = br#"{
            "usages": [{
                "scope": "FEATURE_CODING",
                "detail": {"limit": "100", "used": "unknown", "remaining": "unknown"},
                "limits": [{"detail": {"limit": "100", "used": "0"}}]
            }]
        }"#;
        let usage = normalize_usage(body).unwrap();
        assert!(usage.primary.is_none());
        assert_eq!(usage.secondary.unwrap().used_percent, 0.0);

        let body = br#"{
            "usages": [{
                "scope": "FEATURE_CODING",
                "detail": {"limit": "100", "remaining": "75"},
                "limits": [{"detail": {"limit": "100"}}]
            }]
        }"#;
        let usage = normalize_usage(body).unwrap();
        assert_eq!(usage.primary.unwrap().used_percent, 25.0);
        assert!(usage.secondary.is_none());
    }

    #[test]
    fn missing_reset_keeps_primary_window() {
        let body = br#"{
            "usages": [{
                "scope": "FEATURE_CODING",
                "detail": { "limit": "10", "used": "1" },
                "limits": [{
                    "detail": { "limit": "5", "used": "1", "resetTime": "2026-06-23T00:00:00Z" }
                }]
            }]
        }"#;
        let usage = normalize_usage(body).unwrap();
        let primary = usage.primary.expect("usage data should emit a window");
        assert_eq!(primary.used_percent, 10.0);
        assert_eq!(primary.resets_at, None);
        assert!(usage.secondary.is_some());
    }

    #[test]
    fn exhausted_usage_without_reset_is_kept() {
        let body = br#"{
            "usages": [{
                "scope": "FEATURE_CODING",
                "detail": { "limit": "10", "used": "10" },
                "limits": []
            }]
        }"#;
        let primary = normalize_usage(body)
            .unwrap()
            .primary
            .expect("usage data should emit a window");
        assert_eq!(primary.used_percent, 100.0);
        assert_eq!(primary.resets_at, None);
    }

    #[test]
    fn garbage_body_is_decode_error() {
        let err = normalize_usage(b"not json").unwrap_err();
        // The message names the provider, so the published error says where it
        // came from.
        assert!(
            matches!(&err, FetchError::Decode(m) if m.starts_with("kimi usages not decodable")),
            "{err}"
        );
    }

    #[test]
    fn missing_feature_coding_scope_is_decode_error() {
        let body = br#"{ "usages": [{ "scope": "OTHER", "detail": { "limit": "1" } }] }"#;
        let err = normalize_usage(body).unwrap_err();
        assert!(matches!(err, FetchError::Decode(_)));
    }

    /// Build a `header.payload.signature` token around `claims`, with the
    /// payload base64url-encoded without padding as a real JWT is.
    fn token_with_claims(claims: serde_json::Value) -> String {
        use base64::Engine as _;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).unwrap());
        format!("header.{payload}.signature")
    }

    /// The `kimi-auth` token names its user in `sub`, and a successful fetch
    /// publishes that as the account, so the entry can be told apart from
    /// another credential's.
    #[test]
    fn a_token_with_sub_labels_the_entry_with_that_account() {
        let token = token_with_claims(json!({
            "sub": "kimi-user-0000000001",
            "abstract_user_id": "kimi-user-0000000001",
            "device_id": "device-1",
            "ssid": "session-1"
        }));
        let session = decode_session_info(&token);
        let usage = normalize_usage(&fixture_body()).unwrap();

        let attempt = FetchAttempt::from_provider_usage(Ok(web_entry(usage, session.as_ref())));

        assert_eq!(
            attempt.observed.unwrap().account_id.as_deref(),
            Some("kimi-user-0000000001")
        );
        assert_eq!(attempt.usage.unwrap().primary.unwrap().used_percent, 25.0);
    }

    /// No `sub` claim, or a token that is not a JWT at all: the entry still
    /// publishes its usage, with no account, exactly as before the claim was read.
    #[test]
    fn a_token_without_sub_publishes_usage_with_no_account() {
        let without_sub = token_with_claims(json!({ "device_id": "device-1", "ssid": "s" }));
        for token in [without_sub.as_str(), "opaque-not-a-jwt"] {
            let session = decode_session_info(token);
            let usage = normalize_usage(&fixture_body()).unwrap();

            let attempt = FetchAttempt::from_provider_usage(Ok(web_entry(usage, session.as_ref())));

            assert_eq!(attempt.observed.unwrap().account_id, None, "{token}");
            assert_eq!(attempt.usage.unwrap().primary.unwrap().used_percent, 25.0);
        }
    }

    #[test]
    fn parse_reset_time_accepts_epoch_seconds() {
        assert_eq!(
            parse_reset_time(Some("1782135879")).as_deref(),
            Some("2026-06-22T13:44:39Z")
        );
    }

    /// CodexBar v0.88.2 `Tests/CodexBarTests/KimiMenuBarWindowTests.swift` states
    /// the three moments: an hour ahead, exactly now, and a minute ago.
    #[test]
    fn an_ended_membership_month_is_not_published() {
        let end = "2026-07-23T00:00:00Z";
        let read = |now: &str, with_code_7d| {
            super::normalize_subscription_stats(&subscription_fixture(with_code_7d), at(now))
                .unwrap()
        };
        let ids = |usage: &Usage| -> Vec<String> {
            usage
                .extra_rate_windows
                .iter()
                .flatten()
                .filter_map(|window| window.id.clone())
                .collect()
        };

        let live = publishable_usage(None, read("2026-07-22T23:59:59Z", false)).unwrap();
        assert_eq!(ids(&live), ["kimi-monthly"]);

        for now in [end, "2026-07-23T00:01:00Z"] {
            // Free Code windows keep standing without a full month beside them.
            let coding = normalize_coding_usage(&fixture_body()).unwrap();
            let usage = publishable_usage(coding, read(now, false)).unwrap();
            assert_eq!(usage.primary.as_ref().unwrap().used_percent, 25.0);
            assert_eq!(usage.extra_rate_windows, None, "{now}");

            // So does another membership window on its own.
            let usage = publishable_usage(None, read(now, true)).unwrap();
            assert_eq!(ids(&usage), ["kimi-code-7d"], "{now}");

            // With nothing else, the reply was readable but states no quota.
            let error = publishable_usage(None, read(now, false)).unwrap_err();
            assert_eq!(error.error_class(), "no_quota_reported", "{now}");
        }
    }

    #[test]
    fn a_membership_month_without_a_stated_end_is_published() {
        for end in [json!(null), json!(""), json!("soon"), json!("0")] {
            let window = only_monthly_window(json!({ "amountUsedRatio": 0.5, "expireTime": end }));
            assert_eq!(window.used_percent, 50.0, "{end}");
            assert_eq!(window.resets_at, None, "{end}");
        }
    }
}
