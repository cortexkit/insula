//! Sakana AI usage — the API key's quota endpoint, or the billing page read
//! with an environment cookie when no key is configured.
//!
//! API KEY LANE. `GET https://api.sakana.ai/v1/usage` with a bearer key
//! states the 5-hour and weekly percentages with their resets, and the
//! pay-as-you-go balance in micro-dollars. The key comes from the vault family
//! `apikey:sakana`, otherwise from `CODEXBAR_SAKANA_API_KEY`, the variable
//! CodexBar reads. `SAKANA_API_KEY` is deliberately not read: Sakana Code uses
//! that name for the keys of custom upstreams too, so it may hold another
//! vendor's key.
//!
//! Neither credential names an account, so a key and a cookie side by side
//! would be two competing unlabelled rows. A key therefore replaces the cookie
//! lane, also when the key is refused or unusable: falling back could show a
//! different account's quota as if it were the key's. CodexBar's automatic mode
//! makes the opposite choice and prefers a saved cookie.
//!
//! Reference: CodexBar v0.88.0
//! `Sources/CodexBarCore/Resources/Plugins/sakana-api.js:12-73`,
//! `Sources/CodexBarCore/Providers/Sakana/SakanaSettingsReader.swift:5-19` and
//! `docs/sakana.md`. Tested with the sample data in
//! `TestsPlugin/SakanaPluginTests.swift` at the same tag, not with a live key.
//!
//! COOKIE LANE. Reads a complete `Cookie` header from `SAKANA_COOKIE`, then
//! fetches the subscription quota cards rendered by the Sakana AI console.
//!
//! VERIFICATION of the cookie lane: fixture-verified (CodexBar-sourced), NOT
//! live-verified — no
//! Sakana session is available on the build machine. Credential normalization,
//! endpoint, request headers, response checks, HTML fields, UTC reset parsing,
//! and window mapping follow CodexBar
//! `Sources/CodexBarCore/Providers/Sakana/SakanaSettingsReader.swift:4-21` and
//! `Sources/CodexBarCore/Providers/Sakana/SakanaUsageFetcher.swift:40-54,135-165,182-201,349-440`.
//! Unit-tested with the billing-page fixture from
//! `Tests/CodexBarTests/SakanaUsageFetcherTests.swift:376-390`.
//!
//! `SakanaUsageFetcher.swift` and `SakanaUsageFetcherTests.swift` exist up to
//! CodexBar v0.66.0 and NO LONGER EXIST from v0.67.0: upstream made its bundled
//! plugin, `Sources/CodexBarCore/Resources/Plugins/sakana.js`, the fetch path, and
//! its tests moved to `TestsPlugin/SakanaPluginTests.swift`. Read the fetcher and
//! fixture citations of the cookie lane at v0.66.0 or earlier; the plugin is where to
//! look for later changes. `SakanaSettingsReader.swift` is still present.
//! (Recorded for `scripts/parity-citations.py`, which reports a cited file that is
//! gone at the current anchor until its module says what replaced it.)

use std::ffi::OsString;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use reqwest::Url;
use serde_json::Value;

use crate::credential_source::{
    get_vault_credential, report_vault_auth_failure, take_utf8_payload, CredentialSource,
    VaultGetError, VAULT_READ_MIN_TTL_MS,
};
use crate::http::{provider_client_without_redirects, JsonRequest};
use crate::provider::{AccountObservation, CredentialHandle, FetchAttempt, HandlesError};
use crate::vault_handles::{handle_id_names_family, VaultHandleLoader};
use crate::{
    env,
    model::{Amount, Pool, PoolBasis, PoolFunding, ProviderUsage, RateWindow, Usage},
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "sakana";
const API_KEY_FAMILY: &str = "apikey:sakana";
const API_KEY_ENV: &[&str] = &["CODEXBAR_SAKANA_API_KEY"];
const USAGE_URL: &str = "https://api.sakana.ai/v1/usage";
/// The largest integer a JavaScript number holds exactly, upstream's bound for
/// the balance.
const MAX_MICRODOLLARS: i64 = 9_007_199_254_740_991;
const COOKIE_ENV: &[&str] = &["SAKANA_COOKIE"];
const BILLING_URL: &str = "https://console.sakana.ai/billing";
const BILLING_HOST: &str = "console.sakana.ai";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const FIVE_HOUR_MINUTES: i64 = 5 * 60;
const WEEKLY_MINUTES: i64 = 7 * 24 * 60;

#[derive(Debug)]
struct Paragraph {
    start: usize,
    end: usize,
    text: String,
}

/// The request header in the cookie setting, without a literal `Cookie:` prefix.
///
/// The environment reader already removed quotes around the whole setting. A value
/// pasted from a devtools copy can also arrive as `cookie: "a=b"`.
fn normalize_cookie_header(raw: &str) -> Option<String> {
    let has_prefix = raw
        .get(.."cookie:".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("cookie:"));
    if has_prefix {
        crate::text::strip_wrapping_quotes(&raw["cookie:".len()..])
    } else {
        Some(raw.to_string())
    }
}

fn load_cookie_header_from(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<String, FetchError> {
    env::first_env_from(COOKIE_ENV, lookup)
        .and_then(|raw| normalize_cookie_header(&raw))
        .ok_or_else(|| {
            FetchError::NoSession(
                "no apikey:sakana vault deposit, and neither CODEXBAR_SAKANA_API_KEY nor \
                 SAKANA_COOKIE is set"
                    .to_string(),
            )
        })
}

/// Clean a configured key as upstream does: surrounding quotes and an optional
/// `Bearer ` prefix are not part of it.
///
/// `None` means there is nothing that can be sent as a key, which is a
/// configured credential that needs fixing, not an absent one.
fn normalize_api_key(raw: &str) -> Option<String> {
    let unquoted = crate::text::strip_wrapping_quotes(raw)?;
    let has_prefix = unquoted
        .get(.."bearer ".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "));
    let key = if has_prefix {
        crate::text::strip_wrapping_quotes(&unquoted["bearer ".len()..])?
    } else {
        unquoted
    };
    key.bytes()
        .all(|byte| byte.is_ascii_graphic())
        .then_some(key)
}

/// Decode failures never quote the body, which may echo the request.
fn api_decode_error(what: &str) -> FetchError {
    FetchError::Decode(format!("sakana usage API: {what}"))
}

/// One rate window of the usage answer, or `None` when the answer states none.
///
/// An unreadable percentage fails the reading, as upstream fails it: dropping
/// the window instead would hide a limit that exists. A percentage above 100 is
/// a used-up window and is published as 100. An unreadable reset only leaves
/// the reset out.
fn api_window(
    value: Option<&Value>,
    label: &str,
    window_kind: &str,
    window_minutes: i64,
) -> Result<Option<RateWindow>, FetchError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let percent = value
        .get("usage_percent")
        .and_then(Value::as_f64)
        .filter(|percent| percent.is_finite() && *percent >= 0.0)
        .ok_or_else(|| api_decode_error(&format!("invalid {label} usage percentage")))?;
    let resets_at = value
        .get("reset_at")
        .and_then(Value::as_str)
        .and_then(|reset| DateTime::parse_from_rfc3339(reset).ok())
        // The epoch or the zero date means that no reset is scheduled.
        .filter(|reset| reset.timestamp() > 0)
        .map(|reset| {
            reset
                .with_timezone(&Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
        });
    Ok(Some(RateWindow {
        window_kind: Some(window_kind.to_string()),
        used_percent: percent.min(100.0),
        raw_used_percent: None,
        resets_at,
        window_minutes: Some(window_minutes),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    }))
}

/// The pay-as-you-go balance, exact in integer micro-dollars, or `None` when
/// the answer states none. A malformed balance fails the reading, as upstream
/// fails it, and is never published as zero.
fn pay_as_you_go_pool(value: Option<&Value>) -> Result<Option<Pool>, FetchError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let minor = value
        .get("available_amount_micro_usd")
        .and_then(Value::as_i64)
        .filter(|minor| (0..=MAX_MICRODOLLARS).contains(minor))
        .ok_or_else(|| api_decode_error("invalid pay-as-you-go balance"))?;
    Ok(Some(Pool {
        id: "pay_as_you_go".to_string(),
        label: "Pay-as-you-go balance".to_string(),
        // Upstream documents this as prepaid credit, separate from the
        // subscription quotas: spending it costs money.
        funding: PoolFunding::Purchased,
        remaining: Some(Amount {
            minor,
            exponent: 6,
            unit: "USD".to_string(),
        }),
        total: None,
        basis: PoolBasis::Reported,
        // The billing mode names how usage is charged; it is not an enable
        // flag for this balance.
        spendable: None,
        resets_at: None,
        expires_at: None,
        unlimited: None,
    }))
}

/// Turn a `/v1/usage` answer into the windows and the pool to publish.
///
/// The windows count only on a subscription. Other billing modes can still
/// carry window objects, which limit nothing there and are not published.
fn normalize_api_usage(body: &[u8]) -> Result<(Usage, Option<Vec<Pool>>), FetchError> {
    let answer: Value =
        serde_json::from_slice(body).map_err(|_| api_decode_error("the answer is not JSON"))?;
    let billing_mode = answer.get("billing_mode").and_then(Value::as_str);
    let subscribed = matches!(
        billing_mode,
        Some("subscription" | "subscription_then_payasyougo")
    );
    let known_mode = subscribed || matches!(billing_mode, Some("payasyougo" | "postpaid_invoice"));

    let mut usage = Usage::default();
    if subscribed {
        usage.primary = api_window(
            answer.get("window_usage"),
            "5-hour",
            cortexkit_provider_usage::window_kind::FIVE_HOUR,
            FIVE_HOUR_MINUTES,
        )?;
        usage.secondary = api_window(
            answer.get("weekly_usage"),
            "weekly",
            cortexkit_provider_usage::window_kind::WEEKLY,
            WEEKLY_MINUTES,
        )?;
    }
    let pool = pay_as_you_go_pool(answer.get("pay_as_you_go"))?;
    if usage.primary.is_none() && usage.secondary.is_none() && pool.is_none() {
        // Only a billing mode this version knows makes "nothing to report" a
        // finding. Without one, the answer may state a quota that was not read.
        return Err(if known_mode {
            FetchError::NoQuotaReported(
                "sakana: the billing mode reports no usage window and no balance".to_string(),
            )
        } else {
            api_decode_error("no recognized billing mode and no balance")
        });
    }
    Ok((usage, pool.map(|pool| vec![pool])))
}

fn visible_text(fragment: &str) -> String {
    let mut text = String::with_capacity(fragment.len());
    let mut in_tag = false;
    for ch in fragment.chars() {
        match ch {
            '<' => {
                in_tag = true;
                text.push(' ');
            }
            '>' => {
                in_tag = false;
                text.push(' ');
            }
            _ if !in_tag => text.push(ch),
            _ => {}
        }
    }
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn paragraphs(html: &str) -> Vec<Paragraph> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut cursor = 0;

    while let Some(relative_start) = lower[cursor..].find("<p") {
        let start = cursor + relative_start;
        let after_name = lower.as_bytes().get(start + 2).copied();
        if !matches!(after_name, Some(b'>') | Some(b' ' | b'\t' | b'\r' | b'\n')) {
            cursor = start + 2;
            continue;
        }

        let Some(relative_open_end) = lower[start..].find('>') else {
            break;
        };
        let open_end = start + relative_open_end;
        let content_start = open_end + 1;
        let Some(relative_close) = lower[content_start..].find("</p>") else {
            break;
        };
        let close_start = content_start + relative_close;
        let end = close_start + "</p>".len();
        out.push(Paragraph {
            start,
            end,
            text: visible_text(&html[content_start..close_start]),
        });
        cursor = end;
    }

    out
}

fn next_card_boundary(html: &str, after: usize) -> Option<usize> {
    let lower = html.to_ascii_lowercase();
    let mut cursor = after;

    while let Some(relative_start) = lower[cursor..].find("<div") {
        let start = cursor + relative_start;
        let after_name = lower.as_bytes().get(start + 4).copied();
        if !matches!(after_name, Some(b'>') | Some(b' ' | b'\t' | b'\r' | b'\n')) {
            cursor = start + 4;
            continue;
        }
        let relative_end = lower[start..].find('>')?;
        let end = start + relative_end + 1;
        let opening_tag = &lower[start..end];
        if opening_tag.contains("data-slot=\"card\"")
            || opening_tag.contains("data-slot='card'")
            || opening_tag.contains("data-slot=\"card-title\"")
            || opening_tag.contains("data-slot='card-title'")
        {
            return Some(start);
        }
        cursor = end;
    }

    None
}

fn window_body<'a>(label: &str, html: &'a str) -> Option<&'a str> {
    let paragraphs = paragraphs(html);
    let label_paragraph = paragraphs
        .iter()
        .find(|paragraph| paragraph.text.eq_ignore_ascii_case(label))?;
    let body_start = label_paragraph.end;

    let next_label = paragraphs
        .iter()
        .filter(|paragraph| paragraph.start >= body_start)
        .find(|paragraph| {
            paragraph.text.eq_ignore_ascii_case("5-hour")
                || paragraph.text.eq_ignore_ascii_case("Weekly")
        })
        .map(|paragraph| paragraph.start);
    let body_end = next_label
        .into_iter()
        .chain(next_card_boundary(html, body_start))
        .min()
        .unwrap_or(html.len());
    let body = html[body_start..body_end].trim();
    (!body.is_empty()).then_some(body)
}

fn used_percent(text: &str) -> Option<f64> {
    let lower = text.to_ascii_lowercase();
    let raw = lower.strip_suffix("% used")?.trim();
    if raw.is_empty()
        || raw.chars().filter(|ch| *ch == '.').count() > 1
        || !raw.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
    {
        return None;
    }
    let percent = raw.parse::<f64>().ok()?;
    (percent.is_finite() && (0.0..=100.0).contains(&percent)).then_some(percent)
}

fn reset_value(text: &str) -> Option<&str> {
    const PREFIX: &str = "resets on ";
    text.get(..PREFIX.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(PREFIX))?;
    let value = text[PREFIX.len()..].trim();
    (!value.is_empty()).then_some(value)
}

fn parse_reset_date(value: &str) -> Option<String> {
    let reset = NaiveDateTime::parse_from_str(value.trim(), "%B %e, %Y at %l:%M %p").ok()?;
    Some(
        Utc.from_utc_datetime(&reset)
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
    )
}

fn parse_window(
    label: &str,
    html: &str,
    window_minutes: i64,
) -> Result<Option<RateWindow>, FetchError> {
    let Some(body) = window_body(label, html) else {
        return Ok(None);
    };
    let paragraphs = paragraphs(body);
    let percent = paragraphs
        .iter()
        .find_map(|paragraph| used_percent(&paragraph.text))
        .ok_or_else(|| FetchError::Decode(format!("sakana: invalid {label} usage percentage")))?;
    let resets_at = paragraphs
        .iter()
        .find_map(|paragraph| reset_value(&paragraph.text))
        .and_then(parse_reset_date);

    Ok(Some(RateWindow {
        window_kind: match label {
            "5-hour" => Some(cortexkit_provider_usage::window_kind::FIVE_HOUR.to_string()),
            "Weekly" => Some(cortexkit_provider_usage::window_kind::WEEKLY.to_string()),
            _ => None,
        },
        used_percent: percent,
        raw_used_percent: None,
        resets_at,
        window_minutes: Some(window_minutes),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    }))
}

/// Parse Sakana's server-rendered subscription quota cards.
pub fn parse_billing_html(html: &str) -> Result<Usage, FetchError> {
    let primary = parse_window("5-hour", html, FIVE_HOUR_MINUTES)?;
    let secondary = parse_window("Weekly", html, WEEKLY_MINUTES)?;
    if primary.is_none() && secondary.is_none() {
        return Err(FetchError::Decode(
            "sakana: usage limit windows were not found".to_string(),
        ));
    }

    Ok(Usage {
        unmetered_pools: None,
        primary,
        secondary,
        tertiary: None,
        extra_rate_windows: None,
    })
}

fn normalize_response(status: u16, final_url: &Url, body: &[u8]) -> Result<Usage, FetchError> {
    if status == 401 || status == 403 || (300..400).contains(&status) {
        return Err(FetchError::Unauthorized(
            "sakana login is required".to_string(),
        ));
    }
    if final_url.scheme() != "https"
        || final_url
            .host_str()
            .is_none_or(|host| !host.eq_ignore_ascii_case(BILLING_HOST))
    {
        return Err(FetchError::Unauthorized(
            "sakana billing request left console.sakana.ai".to_string(),
        ));
    }
    if status != 200 {
        return Err(FetchError::Upstream(format!(
            "sakana billing fetch failed (HTTP {status})"
        )));
    }

    let html = std::str::from_utf8(body)
        .map_err(|e| FetchError::Decode(format!("sakana billing page is not UTF-8: {e}")))?;
    if html.is_empty() {
        return Err(FetchError::Decode(
            "sakana billing page response was empty".to_string(),
        ));
    }
    parse_billing_html(html)
}

/// Whether a redirect target is the same origin as the request that produced it,
/// and therefore still safe to carry the session cookie to.
///
/// This provider sends its cookie as an explicit header, so following a redirect
/// sends it onward. The HTTP client removes sensitive headers on a cross-host
/// redirect by itself, but its test is host and port only -- a redirect from
/// `https://host/x` to `http://host:443/x` keeps the same host and the same
/// resolved port, so the client considers it same-origin and forwards the cookie
/// over cleartext. Requiring both ends to be HTTPS closes that downgrade, which
/// is why the scheme is checked here rather than left to the client.
///
/// Ports are compared after defaulting, so `https://host` and `https://host:443`
/// are one origin rather than two.
fn same_origin(original: &Url, redirected: &Url) -> bool {
    original.scheme().eq_ignore_ascii_case("https")
        && redirected.scheme().eq_ignore_ascii_case("https")
        && original.host_str().map(str::to_ascii_lowercase)
            == redirected.host_str().map(str::to_ascii_lowercase)
        && original.port_or_known_default() == redirected.port_or_known_default()
}

fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt
            .previous()
            .first()
            .is_some_and(|original| same_origin(original, attempt.url()))
        {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// Reads one environment variable. Injected so tests never see a developer's
/// real Sakana credentials.
type EnvLookup = Arc<dyn Fn(&str) -> Option<OsString> + Send + Sync>;

#[cfg(not(test))]
fn default_env() -> EnvLookup {
    Arc::new(|key| std::env::var_os(key))
}

/// Registry tests build production providers too; they get an empty
/// environment.
#[cfg(test)]
fn default_env() -> EnvLookup {
    Arc::new(|_| None)
}

/// The Sakana AI usage provider.
pub struct SakanaProvider {
    http: Result<reqwest::Client, String>,
    usage_url: String,
    billing_url: String,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    env: EnvLookup,
}

impl SakanaProvider {
    // Builds its own client to turn redirects off, so a session cookie never
    // follows one. It does not set the shared pool idle bound from
    // `http::provider_client()`; see clippy.toml for why that bound matters.
    #[allow(clippy::disallowed_methods)]
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            http: reqwest::Client::builder()
                .redirect(redirect_policy())
                .build()
                // reqwest appends the request URL to every error message, and
                // a URL can carry a credential in a query parameter. This text
                // is published to consumers, so the URL comes off here as well
                // as on the request errors, rather than by case-by-case
                // judgement about which errors are likely to be seen.
                .map_err(|error| error.without_url().to_string()),
            usage_url: USAGE_URL.to_string(),
            billing_url: BILLING_URL.to_string(),
            credential_source,
            handle_loader,
            env: default_env(),
        }
    }

    /// Whether the vault lists any key of this family.
    ///
    /// The handle mapping alone cannot answer that: it refuses two deposits of
    /// one identity-less family by mapping neither, which looks the same as no
    /// deposit at all.
    fn vault_lists_a_key(&self) -> bool {
        self.handle_loader
            .installed_credential_ids()
            .iter()
            .any(|id| handle_id_names_family(id, API_KEY_FAMILY))
    }

    async fn read_api(&self, key: &str) -> Result<(Usage, Option<Vec<Pool>>), FetchError> {
        // The key goes to one origin only, so no redirect is followed.
        let http = provider_client_without_redirects()?;
        let response = JsonRequest::get(&self.usage_url)
            .bearer(key)
            .timeout(REQUEST_TIMEOUT)
            .send_provider_status_first(&http, PROVIDER_NAME)
            .await
            .map_err(|error| match error {
                // The numeric status is kept because the vault report depends
                // on it. The refusal text is replaced: it is never published.
                FetchError::ProviderStatus(401, _) => {
                    FetchError::ProviderStatus(401, "Sakana refused the API key".to_string())
                }
                FetchError::ProviderStatus(403, _) => {
                    FetchError::ProviderStatus(403, "Sakana refused the API key".to_string())
                }
                FetchError::ProviderStatus(status, _) => {
                    FetchError::Upstream(format!("Sakana usage API returned HTTP {status}"))
                }
                other => other,
            })?;
        if response.status != 200 {
            return Err(FetchError::Upstream(format!(
                "Sakana usage API returned HTTP {}",
                response.status
            )));
        }
        normalize_api_usage(&response.body)
    }

    async fn fetch_vault(&self, handle: &CredentialHandle) -> FetchAttempt {
        let Some(source) = &self.credential_source else {
            return FetchAttempt::unverified_vault_failure(VaultGetError::Permanent);
        };
        let mut credential = match get_vault_credential(source, handle, VAULT_READ_MIN_TTL_MS).await
        {
            Ok(credential) => credential,
            Err(error) => return FetchAttempt::unverified_vault_failure(error),
        };
        // The answer names no account; the served version keeps a replacement
        // key from inheriting the previous key's reading.
        let observed = Some(AccountObservation::new(
            None,
            Some(credential.record_version),
        ));
        let payload = match take_utf8_payload(&mut credential.payload) {
            Ok(payload) => payload,
            Err(error) => return FetchAttempt::failure(observed, Some("vault".into()), error),
        };
        let Some(key) = normalize_api_key(&payload) else {
            return FetchAttempt::failure(
                observed,
                Some("vault".into()),
                FetchError::CredentialUnusable(
                    "the apikey:sakana deposit is not an API key".into(),
                ),
            );
        };
        let result = self.read_api(&key).await;
        if let Err(error) = &result {
            report_vault_auth_failure(Some(source), handle, credential.record_version, error);
        }
        api_attempt(result, observed, "vault")
    }

    async fn fetch_env_key(&self, configured: &str) -> FetchAttempt {
        let Some(key) = normalize_api_key(configured) else {
            return FetchAttempt::failure(
                None,
                Some("api".into()),
                FetchError::CredentialUnusable("CODEXBAR_SAKANA_API_KEY is not an API key".into()),
            );
        };
        api_attempt(self.read_api(&key).await, None, "api")
    }

    async fn fetch_cookie(&self) -> FetchAttempt {
        let result: Result<ProviderUsage, FetchError> = async {
            let cookie = load_cookie_header_from(|key| (self.env)(key))?;
            let http = self.http.as_ref().map_err(|message| {
                FetchError::Upstream(format!("building Sakana HTTP client: {message}"))
            })?;
            let response = http
                .get(&self.billing_url)
                .timeout(REQUEST_TIMEOUT)
                .header("Accept", "text/html,application/xhtml+xml")
                .header("Accept-Language", "en-US,en;q=0.9")
                .header("Cookie", cookie)
                .send()
                .await
                .map_err(crate::http::transport_error)?;
            let status = response.status().as_u16();
            let final_url = response.url().clone();
            // This provider drives reqwest directly rather than through
            // `JsonRequest`, because it needs the final URL after redirects to
            // detect a login bounce. That means its transport errors must be
            // converted through the same helper, which strips the request URL:
            // reqwest appends it to every error message, and a URL can carry a
            // credential in a query parameter.
            let body = response
                .bytes()
                .await
                .map_err(crate::http::transport_error)?;
            let usage = normalize_response(status, &final_url, &body)?;

            Ok(ProviderUsage::healthy(PROVIDER_NAME, None, "web", usage))
        }
        .await;
        FetchAttempt::from_provider_usage(result)
    }
}

fn api_attempt(
    result: Result<(Usage, Option<Vec<Pool>>), FetchError>,
    observed: Option<AccountObservation>,
    source: &str,
) -> FetchAttempt {
    match result {
        Ok((usage, pools)) => {
            let mut attempt = FetchAttempt::success(observed, source, usage);
            attempt.pools = pools;
            attempt
        }
        Err(error) => FetchAttempt::failure(observed, Some(source.to_string()), error),
    }
}

#[async_trait]
impl UsageProvider for SakanaProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    /// One lane at a time: a vault key, else the environment's key, else the
    /// environment's cookie.
    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() {
            let vault = self.handle_loader.sakana_handles()?;
            // With competing deposits the mapping is empty while keys exist.
            // That publishes no row, and vault health names the family; reading
            // the environment instead could show some other account.
            if !vault.is_empty() || self.vault_lists_a_key() {
                return Ok(vault);
            }
        }
        // The environment's key and cookie share the implicit handle, so they
        // can never be two rows; `fetch_handle` picks the key first.
        Ok(vec![CredentialHandle::implicit()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.is_vault() {
            return self.fetch_vault(handle).await;
        }
        if let Some(key) = env::first_env_from(API_KEY_ENV, |key| (self.env)(key)) {
            return self.fetch_env_key(&key).await;
        }
        self.fetch_cookie().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vercel::testkit::{credential, routes, Log, MockSource, Reports};
    use crate::Registry;
    use serde_json::json;
    use tokio_util::sync::CancellationToken;

    const KEY_ID: &str = "apikey:sakana:fixture";
    const KEY: &str = "CODEXBAR_SAKANA_API_KEY";
    const COOKIE: &str = "SAKANA_COOKIE";

    /// `subscriptionJSON` from CodexBar v0.88.0
    /// `TestsPlugin/SakanaPluginTests.swift`.
    const SUBSCRIPTION: &str = r#"{
      "billing_mode": "subscription_then_payasyougo",
      "plan": null,
      "window_seconds": 18000,
      "window_usage": {"usage_percent": 10.5, "reset_at": "2026-11-20T10:43:32Z"},
      "weekly_usage": {"usage_percent": 32.25, "reset_at": "2026-11-23T00:00:00Z"},
      "pay_as_you_go": {"available_amount_micro_usd": 12345678}
    }"#;
    /// The pay-as-you-go body of the same upstream test file.
    const PAY_AS_YOU_GO: &str = r#"{
      "billing_mode": "payasyougo",
      "window_usage": {"usage_percent": 90, "reset_at": "2026-11-20T10:43:32Z"},
      "weekly_usage": {"usage_percent": 80, "reset_at": "2026-11-23T00:00:00Z"},
      "pay_as_you_go": {"available_amount_micro_usd": 0}
    }"#;

    /// A provider whose key and cookie lanes each have their own server, so a
    /// test can see which lane sent a request.
    struct Setup {
        provider: SakanaProvider,
        api: Log,
        billing: Log,
        reports: Reports,
    }

    async fn setup(
        status: u16,
        body: &str,
        deposits: &[&str],
        payload: &str,
        env: &[(&str, &str)],
    ) -> Setup {
        let body = body.as_bytes().to_vec();
        let (api_base, api) = routes(move |_, _| (status, body.clone())).await;
        let (billing_base, billing) =
            routes(|_, _| (200, BILLING_FIXTURE.as_bytes().to_vec())).await;
        let loader = Arc::new(VaultHandleLoader::default());
        let rows: Vec<_> = deposits.iter().map(|id| (*id, "apikey")).collect();
        loader.install_rows_for_test(&rows);
        let credentials: Vec<_> = deposits
            .iter()
            .map(|id| (*id, credential(payload, 7)))
            .collect();
        let (source, reports) = MockSource::serving(&credentials);
        let mut provider = SakanaProvider::new_with_handle_loader(Some(source), loader);
        provider.usage_url = format!("{api_base}/v1/usage");
        provider.billing_url = format!("{billing_base}/billing");
        let env: Vec<(String, OsString)> = env
            .iter()
            .map(|(name, value)| (name.to_string(), OsString::from(value)))
            .collect();
        provider.env = Arc::new(move |key| {
            env.iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        });
        Setup {
            provider,
            api,
            billing,
            reports,
        }
    }

    /// Refresh once through the registry and return the published rows.
    async fn wire(provider: SakanaProvider) -> Vec<Value> {
        let registry = Registry::new(vec![Box::new(provider)]);
        registry.refresh_tick(&CancellationToken::new()).await;
        registry
            .get_usage(Some("sakana"))
            .await
            .iter()
            .map(|entry| serde_json::to_value(entry).unwrap())
            .collect()
    }

    fn error_class(body: &str) -> &'static str {
        normalize_api_usage(body.as_bytes())
            .unwrap_err()
            .error_class()
    }

    #[tokio::test]
    async fn a_deposited_key_publishes_both_windows_and_the_exact_balance() {
        let setup = setup(200, SUBSCRIPTION, &[KEY_ID], "fixture-api-key", &[]).await;
        let rows = wire(setup.provider).await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["source"], "vault");
        assert!(rows[0].get("errorClass").is_none(), "{rows:?}");
        assert_eq!(
            rows[0]["usage"],
            json!({
                "primary": {
                    "windowKind": "five_hour", "windowMinutes": 300, "modelScope": "all",
                    "usedPercent": 10.5, "resetsAt": "2026-11-20T10:43:32Z"
                },
                "secondary": {
                    "windowKind": "weekly", "windowMinutes": 10080, "modelScope": "all",
                    "usedPercent": 32.25, "resetsAt": "2026-11-23T00:00:00Z"
                }
            })
        );
        assert_eq!(
            rows[0]["spend"],
            json!([{
                "id": "pay_as_you_go", "label": "Pay-as-you-go balance",
                "funding": "purchased", "basis": "reported",
                "remaining": {"minor": 12345678, "exponent": 6, "unit": "USD"}
            }])
        );
        let requests = setup.api.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/v1/usage");
        assert_eq!(
            requests[0].authorization.as_deref(),
            Some("Bearer fixture-api-key")
        );
        assert!(setup.reports.lock().unwrap().is_empty());
    }

    /// The key goes to the vendor's API host, never to the console's.
    #[test]
    fn the_key_request_goes_to_the_upstream_endpoint() {
        let provider = SakanaProvider::new_with_handle_loader(None, Arc::default());
        assert_eq!(provider.usage_url, "https://api.sakana.ai/v1/usage");
        assert_eq!(provider.billing_url, "https://console.sakana.ai/billing");
    }

    #[test]
    fn windows_outside_a_subscription_are_not_published_and_a_zero_balance_is() {
        let (usage, pools) = normalize_api_usage(PAY_AS_YOU_GO.as_bytes()).unwrap();
        assert!(usage.primary.is_none() && usage.secondary.is_none());
        assert_eq!(pools.unwrap()[0].remaining.as_ref().unwrap().minor, 0);

        // A billing mode this version does not know keeps its balance too.
        let unknown = PAY_AS_YOU_GO.replace("payasyougo", "future_mode");
        let (usage, pools) = normalize_api_usage(unknown.as_bytes()).unwrap();
        assert!(usage.primary.is_none() && usage.secondary.is_none());
        assert_eq!(pools.unwrap().len(), 1);
    }

    #[test]
    fn a_plain_subscription_without_a_balance_publishes_only_its_windows() {
        let (usage, pools) = normalize_api_usage(
            br#"{"billing_mode":"subscription","window_usage":null,"weekly_usage":{"usage_percent":0}}"#,
        )
        .unwrap();
        // An unstated window stays absent instead of reading as unused.
        assert!(usage.primary.is_none());
        let weekly = usage.secondary.unwrap();
        assert_eq!((weekly.used_percent, weekly.resets_at), (0.0, None));
        assert!(pools.is_none());
    }

    #[test]
    fn malformed_figures_are_decode_failures_without_echoing_the_body() {
        let window =
            |value: &str| format!(r#"{{"billing_mode":"subscription","window_usage":{value}}}"#);
        let balance = |value: &str| {
            format!(
                r#"{{"billing_mode":"payasyougo","pay_as_you_go":{{"available_amount_micro_usd":{value}}}}}"#
            )
        };
        for body in [
            "private body".to_string(),
            "[]".to_string(),
            window(r#"{"usage_percent":-1}"#),
            window(r#"{"usage_percent":"12"}"#),
            window("{}"),
            window("[]"),
            window("5"),
            r#"{"billing_mode":"subscription","weekly_usage":{"usage_percent":null}}"#.to_string(),
            r#"{"pay_as_you_go":{"available_amount_micro_usd":-1}}"#.to_string(),
            r#"{"billing_mode":"payasyougo","pay_as_you_go":{}}"#.to_string(),
            r#"{"billing_mode":"payasyougo","pay_as_you_go":7}"#.to_string(),
            balance("null"),
            balance("1.5"),
            balance(r#""12345678""#),
            balance("9007199254740992"),
        ] {
            match normalize_api_usage(body.as_bytes()) {
                Err(FetchError::Decode(message)) => {
                    assert!(!message.contains("private body"), "{message}")
                }
                other => panic!("{body} must be a decode failure, got {other:?}"),
            }
        }
        let (_, pools) = normalize_api_usage(balance("9007199254740991").as_bytes()).unwrap();
        assert_eq!(
            pools.unwrap()[0].remaining.as_ref().unwrap().minor,
            MAX_MICRODOLLARS
        );
    }

    #[test]
    fn nothing_reported_is_no_quota_only_in_a_known_billing_mode() {
        for mode in [
            "subscription",
            "subscription_then_payasyougo",
            "payasyougo",
            "postpaid_invoice",
        ] {
            let body = format!(r#"{{"billing_mode":"{mode}","window_usage":null}}"#);
            assert_eq!(error_class(&body), "no_quota_reported", "{mode}");
        }
        // The first body is upstream's own; the second states a quota in a mode
        // this version cannot interpret.
        for body in [
            r#"{"window_usage":null,"weekly_usage":null}"#,
            r#"{"billing_mode":"future_mode","window_usage":{"usage_percent":90}}"#,
        ] {
            assert_eq!(error_class(body), "decode_failed", "{body}");
        }
    }

    #[test]
    fn an_overrun_percentage_reads_as_used_up_and_resets_are_utc_or_absent() {
        let (usage, _) = normalize_api_usage(
            br#"{"billing_mode":"subscription",
                "window_usage":{"usage_percent":120,"reset_at":"soon-ish"},
                "weekly_usage":{"usage_percent":100,"reset_at":"2026-11-23T09:00:00+09:00"}}"#,
        )
        .unwrap();
        let session = usage.primary.unwrap();
        assert_eq!((session.used_percent, session.resets_at), (100.0, None));
        let weekly = usage.secondary.unwrap();
        assert_eq!(weekly.used_percent, 100.0);
        assert_eq!(weekly.resets_at.as_deref(), Some("2026-11-23T00:00:00Z"));

        for unscheduled in ["1970-01-01T00:00:00Z", "0001-01-01T00:00:00Z"] {
            let window = serde_json::json!({"usage_percent": 0, "reset_at": unscheduled});
            let window = api_window(Some(&window), "weekly", "weekly", WEEKLY_MINUTES)
                .unwrap()
                .unwrap();
            assert_eq!(window.resets_at, None, "{unscheduled}");
        }
    }

    /// A key replaces the cookie even when its request fails, and the vault's
    /// key comes before the environment's.
    #[tokio::test]
    async fn a_key_is_the_only_lane_even_when_it_fails() {
        let both: &[(&str, &str)] = &[(KEY, "env-key"), (COOKIE, "session=fixture")];
        for status in [200, 401, 500] {
            for (deposits, source, bearer) in [
                (&[KEY_ID][..], "vault", "Bearer vault-key"),
                (&[][..], "api", "Bearer env-key"),
            ] {
                let setup = setup(status, SUBSCRIPTION, deposits, "vault-key", both).await;
                let rows = wire(setup.provider).await;
                assert_eq!(rows.len(), 1, "{status} {source}: {rows:?}");
                // A failed row states no source; the request below names the key.
                let expected = (status == 200).then_some(source);
                assert_eq!(rows[0]["source"].as_str(), expected, "{status}: {rows:?}");
                assert_eq!(rows[0].get("errorClass").is_none(), status == 200);
                let requests = setup.api.lock().unwrap().clone();
                assert_eq!(requests.len(), 1, "{status} {source}");
                assert_eq!(requests[0].authorization.as_deref(), Some(bearer));
                assert!(
                    setup.billing.lock().unwrap().is_empty(),
                    "{status} {source}: the billing page must not be read"
                );
            }
        }
    }

    #[tokio::test]
    async fn without_a_key_the_cookie_lane_reads_the_billing_page() {
        // A blank variable is not a configured key.
        let env = [(KEY, "  "), (COOKIE, "session=fixture")];
        let setup = setup(200, SUBSCRIPTION, &[], "", &env).await;
        let attempt = setup
            .provider
            .fetch_handle(&setup.provider.handles().unwrap()[0])
            .await;
        // The local server is not console.sakana.ai, which the billing lane
        // reports as a sign-in bounce.
        assert_eq!(
            attempt.usage.unwrap_err().error_class(),
            "credential_rejected"
        );
        assert_eq!(setup.billing.lock().unwrap()[0].path, "/billing");
        assert!(setup.api.lock().unwrap().is_empty());
        assert!(setup.reports.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn competing_deposits_open_no_lane_instead_of_the_cookie() {
        let env = [(KEY, "env-key"), (COOKIE, "session=fixture")];
        let deposits = ["apikey:sakana", KEY_ID];
        let setup = setup(200, SUBSCRIPTION, &deposits, "vault-key", &env).await;
        assert!(setup.provider.handles().unwrap().is_empty());
        assert!(setup
            .provider
            .handle_loader
            .warning()
            .is_some_and(|warning| {
                warning.contains("multiple identity-less credentials name `apikey:sakana`")
            }));
    }

    /// Before the vault has answered, nobody knows whether a key exists.
    #[tokio::test]
    async fn an_unanswered_vault_is_not_read_as_no_key() {
        let setup = setup(200, SUBSCRIPTION, &[], "", &[(COOKIE, "session=fixture")]).await;
        let mut provider = setup.provider;
        provider.handle_loader = Arc::default();
        provider.handle_loader.await_first_answer();
        assert!(provider.handles().is_err());
        provider
            .handle_loader
            .mark_unavailable("no vault on this host");
        assert_eq!(
            provider.handles().unwrap(),
            vec![CredentialHandle::implicit()]
        );
    }

    /// A listed key the vault cannot serve is neither an absent credential nor
    /// a reason to read the cookie.
    #[tokio::test]
    async fn an_unreadable_deposit_stays_on_the_vault_lane() {
        struct Unreadable;
        #[async_trait]
        impl CredentialSource for Unreadable {
            async fn get_scoped(
                &self,
                _credential_id: &str,
                _min_ttl_ms: u64,
            ) -> Result<crate::credential_source::VaultCredential, VaultGetError> {
                Err(VaultGetError::Transient)
            }

            async fn report_auth_failure_scoped(&self, _: &str, _: u16, _: u64) {
                panic!("a failed vault read is not an auth failure");
            }
        }
        let env = [(COOKIE, "session=fixture")];
        let mut setup = setup(200, SUBSCRIPTION, &[KEY_ID], "vault-key", &env).await;
        setup.provider.credential_source = Some(Arc::new(Unreadable));
        let handle = setup.provider.handles().unwrap().remove(0);
        let error = setup
            .provider
            .fetch_handle(&handle)
            .await
            .usage
            .unwrap_err();
        assert_ne!(error.error_class(), "credential_absent", "{error:?}");
        assert!(setup.api.lock().unwrap().is_empty());
        assert!(setup.billing.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn no_credential_anywhere_is_credential_absent_and_sends_nothing() {
        let setup = setup(200, SUBSCRIPTION, &[], "", &[]).await;
        let attempt = setup
            .provider
            .fetch_handle(&CredentialHandle::implicit())
            .await;
        assert_eq!(
            attempt.usage.unwrap_err().error_class(),
            "credential_absent"
        );
        assert!(setup.api.lock().unwrap().is_empty());
        assert!(setup.billing.lock().unwrap().is_empty());
    }

    /// Each refusal lands in its class, no refusal text is published, and only
    /// a 401 on the served key is reported to the vault.
    #[tokio::test]
    async fn each_status_maps_to_its_class_and_only_a_401_is_reported() {
        for (status, class) in [
            (401, "credential_rejected"),
            (403, "credential_rejected"),
            (204, "upstream_failed"),
            (206, "upstream_failed"),
            (302, "upstream_failed"),
            (404, "upstream_failed"),
            (429, "upstream_failed"),
            (503, "upstream_failed"),
        ] {
            let body = r#"{"billing_mode":"payasyougo","private":"private body",
                "pay_as_you_go":{"available_amount_micro_usd":1}}"#;
            let setup = setup(status, body, &[KEY_ID], "vault-key", &[]).await;
            let handle = setup.provider.handles().unwrap().remove(0);
            let attempt = setup.provider.fetch_handle(&handle).await;
            assert_eq!(attempt.observed.unwrap().record_version, Some(7));
            let error = attempt.usage.unwrap_err();
            assert_eq!(error.error_class(), class, "HTTP {status}: {error:?}");
            assert!(!format!("{error:?}").contains("private body"), "{error:?}");
            // The report runs in a task of its own on this thread.
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            let expected = if status == 401 {
                vec![(KEY_ID.to_string(), 401, 7)]
            } else {
                Vec::new()
            };
            assert_eq!(*setup.reports.lock().unwrap(), expected, "HTTP {status}");
        }
    }

    #[tokio::test]
    async fn the_key_request_follows_no_redirect() {
        use tokio::io::AsyncWriteExt;
        let (target, target_log) = routes(|_, _| (200, SUBSCRIPTION.as_bytes().to_vec())).await;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            crate::loopback::read_request(&mut stream).await;
            let head = format!(
                "HTTP/1.1 302 Found\r\nlocation: {target}/v1/usage\r\n\
                 content-length: 0\r\nconnection: close\r\n\r\n"
            );
            stream.write_all(head.as_bytes()).await.unwrap();
        });
        let mut setup = setup(200, SUBSCRIPTION, &[KEY_ID], "vault-key", &[]).await;
        setup.provider.usage_url = format!("{base}/v1/usage");
        let handle = setup.provider.handles().unwrap().remove(0);
        let attempt = setup.provider.fetch_handle(&handle).await;
        assert_eq!(attempt.usage.unwrap_err().error_class(), "upstream_failed");
        server.await.unwrap();
        assert!(target_log.lock().unwrap().is_empty());
    }

    #[test]
    fn a_configured_key_loses_quotes_and_a_bearer_prefix_only() {
        for raw in [
            "fixture-key",
            "  \"fixture-key\"\n",
            "Bearer fixture-key",
            "'bearer  fixture-key'",
            "BEARER \"fixture-key\"",
        ] {
            assert_eq!(
                normalize_api_key(raw).as_deref(),
                Some("fixture-key"),
                "{raw}"
            );
        }
        for raw in [
            "",
            "  ",
            "\"\"",
            "two words",
            "Bearer two words",
            "cl\u{e9}",
        ] {
            assert_eq!(normalize_api_key(raw), None, "{raw}");
        }
    }

    /// A key that cannot be sent needs fixing; it does not open the cookie lane.
    #[tokio::test]
    async fn an_unusable_key_is_credential_unusable_and_sends_nothing() {
        for (deposits, payload, env_key) in [
            (&[KEY_ID][..], "two words", "env-key"),
            (&[KEY_ID][..], " ", "env-key"),
            (&[][..], "", "two words"),
        ] {
            let env = [(KEY, env_key), (COOKIE, "session=fixture")];
            let setup = setup(200, SUBSCRIPTION, deposits, payload, &env).await;
            let handle = setup.provider.handles().unwrap().remove(0);
            let attempt = setup.provider.fetch_handle(&handle).await;
            assert_eq!(
                attempt.usage.unwrap_err().error_class(),
                "credential_unusable"
            );
            assert!(setup.api.lock().unwrap().is_empty());
            assert!(setup.billing.lock().unwrap().is_empty());
        }
    }

    /// Every condition on the redirect guard must be load-bearing.
    ///
    /// A redirect this returns true for carries the session cookie onward, so a
    /// condition that stops being enforced leaks a live credential to whatever
    /// the redirect names. Each case below fails on its own, because a test that
    /// only checked a fully-matching origin would prove the guard permits rather
    /// than that it refuses.
    #[test]
    fn every_condition_on_the_redirect_guard_protects_the_cookie() {
        let parse = |raw: &str| Url::parse(raw).expect("fixture URLs must parse");
        let origin = parse("https://console.sakana.ai/billing");

        // The control: a genuine same-origin redirect is followed. Without it the
        // refusals below would pass against a guard that blocks everything.
        assert!(same_origin(
            &origin,
            &parse("https://console.sakana.ai/billing/summary")
        ));

        // A different host is a different site, whatever it claims to be.
        assert!(!same_origin(
            &origin,
            &parse("https://evil.example/billing")
        ));

        // A sibling subdomain is still a different host.
        assert!(!same_origin(
            &origin,
            &parse("https://other.sakana.ai/billing")
        ));

        // A different port is a different origin even on the same host.
        assert!(!same_origin(
            &origin,
            &parse("https://console.sakana.ai:8443/billing")
        ));

        // The downgrade the HTTP client does not catch on its own: same host, and
        // an explicit :443 makes the resolved port match, so only the scheme check
        // keeps the cookie off the wire in cleartext.
        assert!(!same_origin(
            &origin,
            &parse("http://console.sakana.ai:443/billing")
        ));

        // The same downgrade without the explicit port, which the client would
        // catch -- asserted so this guard does not depend on the client's help.
        assert!(!same_origin(
            &origin,
            &parse("http://console.sakana.ai/billing")
        ));

        // An origin that was never HTTPS must not become followable by matching
        // itself: the guard requires both ends to be secure, not merely equal.
        let insecure = parse("http://console.sakana.ai/billing");
        assert!(!same_origin(&insecure, &insecure));

        // A request that started insecure stays untrusted even when the redirect
        // is HTTPS on a matching port. This is the only case that requires the
        // *original* scheme to be checked, and it is unreachable from the single
        // call site today, where the request always starts at a constant HTTPS
        // URL. It is asserted so the condition cannot be removed as redundant:
        // its cost is one comparison, and the caller it protects against is a
        // future one that starts somewhere else.
        assert!(!same_origin(
            &parse("http://console.sakana.ai:443/billing"),
            &parse("https://console.sakana.ai:443/billing")
        ));

        // A default port on one side and the same port written out on the other
        // are one origin, so a redirect that only makes the port explicit is not
        // treated as a cross-origin hop.
        assert!(same_origin(
            &origin,
            &parse("https://console.sakana.ai:443/billing")
        ));
    }

    const BILLING_FIXTURE: &str = r#"
    <main>
      <div data-slot="card-title"><span>Standard</span><span>$20/mo</span></div>
      <div data-slot="card-title">Usage limit</div>
      <p class="font-medium text-sm">5-hour</p>
      <p class="text-muted-foreground text-xs tabular-nums">Resets on June 23, 2026 at 2:53 PM</p>
      <button aria-label="The 5-hour window starts with your first request."></button>
      <p class="text-muted-foreground text-sm">92% used</p>
      <p class="font-medium text-sm">Weekly</p>
      <p class="text-muted-foreground text-xs tabular-nums">Resets on June 29, 2026 at 12:00 AM</p>
      <button aria-label="Weekly usage resets every Monday at 00:00 UTC."></button>
      <p class="text-muted-foreground text-sm">32% used</p>
    </main>
    "#;

    #[test]
    fn billing_html_maps_five_hour_and_weekly_windows() {
        let usage = parse_billing_html(BILLING_FIXTURE).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 92.0);
        assert_eq!(primary.resets_at.as_deref(), Some("2026-06-23T14:53:00Z"));
        assert_eq!(primary.window_kind.as_deref(), Some("five_hour"));
        assert_eq!(primary.window_minutes, Some(300));

        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 32.0);
        assert_eq!(secondary.resets_at.as_deref(), Some("2026-06-29T00:00:00Z"));
        assert_eq!(secondary.window_kind.as_deref(), Some("weekly"));
        assert_eq!(secondary.window_minutes, Some(10080));
        assert!(usage.tertiary.is_none());
        assert!(usage.extra_rate_windows.is_none());
    }

    #[test]
    fn cross_origin_login_redirect_is_unauthorized() {
        let login_url = Url::parse("https://auth.sakana.ai/login").unwrap();
        let result = normalize_response(200, &login_url, BILLING_FIXTURE.as_bytes());
        assert!(matches!(result, Err(FetchError::Unauthorized(_))));
    }

    #[test]
    fn cookie_setting_accepts_quotes_and_header_prefix() {
        for raw in [
            "  \"Cookie: session=abc; theme=dark\"  ",
            "cookie: \"session=abc; theme=dark\"",
            "'session=abc; theme=dark'",
        ] {
            assert_eq!(
                load_cookie_header_from(|_| Some(raw.into())).unwrap(),
                "session=abc; theme=dark",
                "{raw}"
            );
        }
    }
}
