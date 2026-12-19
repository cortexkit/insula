//! OpenCode Zen — legacy subscription windows and migrated prepaid balance.
//!
//! Flow: the deposited `cookie:opencode.ai` header → workspace id via
//! `_server` → subscription payload → parse `rollingUsage` + `weeklyUsage`.
//!
//! Needs a deposited login. Dead cookie, login markers, or missing windows →
//! [`FetchError`] (degrade-never-wrong).
//!
//! VERIFICATION: fixture-verified against CodexBar source, NOT live-verified (no
//! logged-in session was available when it was written). Ported from
//! `OpenCode/OpenCodeUsageFetcher.swift` (cookies/headers :112-310, window keys
//! :32-64, parse :312-756, signed-out :451-462, workspace :361-401) and
//! `OpenCode/OpenCodeWebCookieSupport.swift` at CodexBar v0.64.1 (cookie names:
//! `auth` / `__Host-auth` for the legacy pages, `__Host-console_session` for the
//! console OpenCode migrated workspaces to).
//!
//! MIGRATED ACCOUNTS -- live-verified 2026-09-23. OpenCode has moved accounts to
//! a new console. For a migrated account the workspaces server function answers
//! HTTP 200 with a serialised redirect to `/console/login` in the body, which the
//! signed-out markers match. That is not an expired session: in the same minute
//! the same cookie jar was accepted by the console (`opencodego` read
//! `/console/api/orgs` and `/console/api/go/status` through it). So a signed-out
//! verdict from the workspaces call is checked against the console first: if
//! the console lists a workspace, its billing status can supply a prepaid PAYG
//! balance. No balance keeps the moved-account diagnosis; no recurring console
//! Zen usage window is inferred from money. The balance port is fixture-verified
//! against CodexBar v0.82.0's OpenCodeGoZenBalanceFetcher/Parser and console tests,
//! NOT live-verified: no prepaid Zen account or opencode.ai vault deposit was
//! available on the porting host.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::{
    cookie_jar::CookieJar,
    env,
    http::{Header, JsonRequest},
    model::{Amount, Pool, PoolBasis, PoolFunding, ProviderUsage, RateWindow, Usage},
    provider::{FetchError, UsageProvider},
};
use crate::{
    credential_source::CredentialSource,
    provider::{CredentialHandle, FetchAttempt},
    vault_handles::VaultHandleLoader,
};

/// The bare vault credential id for this domain. A suffixed deposit
/// (`cookie:opencode.ai:work`) names an account and outranks this bare one.
///
/// Note `opencode` and `opencodego` deliberately share this id: they are two
/// plans on ONE session, so there is one record and both providers consume it.
pub const COOKIE_FAMILY: &str = "cookie:opencode.ai";

const PROVIDER_NAME: &str = "opencode";
pub(crate) const SERVER_BASE: &str = "https://opencode.ai/_server";
pub(crate) const ORIGIN: &str = "https://opencode.ai";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// OPAQUE-UPSTREAM-CONSTANT: copied from the upstream, unvalidatable here.
///
/// Hash naming the server function that lists workspaces. Rotates whenever they
/// rebundle, and a stale one surfaces only as a rejected request -- which reads
/// exactly like an outage while the defect is this line.
pub const WORKSPACES_SERVER_ID: &str =
    "def39973159c7f0483d8793a822b8dbb10d067e12c65455fcb4608459ba0234f";
/// OPAQUE-UPSTREAM-CONSTANT: copied from the upstream, unvalidatable here.
///
/// Customer/billing server function, carrying the monthly spend a pay-as-you-go
/// workspace bills against.
///
/// A workspace on that plan has no subscription object at all, so the
/// subscription function answers null or fails outright -- which this module
/// reported as an upstream failure indistinguishable from an outage. Added at
/// CodexBar v0.49.6 for the same reason.
pub const BILLING_SERVER_ID: &str =
    "c83b78a614689c38ebee981f9b39a8b377716db85c1fd7dbab604adc02d3313d";

/// OPAQUE-UPSTREAM-CONSTANT: copied from the upstream, unvalidatable here.
///
/// Hash naming the subscription server function. Same rotation risk as the
/// workspaces id.
pub const SUBSCRIPTION_SERVER_ID: &str =
    "7abeebee372f304e050aaaf92be863f4a86490e382f8c79db68fd94040d691b4";

/// Shared with `opencodego`'s console lane, which must publish the same window
/// lengths the legacy scrape does -- consumers key on these durations.
pub(crate) const ROLLING_WINDOW_MINUTES: i64 = 5 * 60;
pub(crate) const WEEKLY_WINDOW_MINUTES: i64 = 7 * 24 * 60;
pub(crate) const MONTHLY_WINDOW_MINUTES: i64 = 30 * 24 * 60;

pub const USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

pub(crate) const PERCENT_KEYS: &[&str] = &[
    "usagePercent",
    "usedPercent",
    "percentUsed",
    "percent",
    "usage_percent",
    "used_percent",
    "utilization",
    "utilizationPercent",
    "utilization_percent",
    "usage",
];
pub(crate) const RESET_IN_KEYS: &[&str] = &[
    "resetInSec",
    "resetInSeconds",
    "resetSeconds",
    "reset_sec",
    "reset_in_sec",
    "resetsInSec",
    "resetsInSeconds",
    "resetIn",
    "resetSec",
];
pub(crate) const RESET_AT_KEYS: &[&str] = &[
    "resetAt",
    "resetsAt",
    "reset_at",
    "resets_at",
    "nextReset",
    "next_reset",
    "renewAt",
    "renew_at",
];

/// `auth` serves the legacy pages and server functions. The console signs
/// requests with its own session cookie, so both are forwarded while workspaces
/// migrate (CodexBar v0.64.1 `OpenCode/OpenCodeWebCookieSupport.swift`).
pub(crate) const LEGACY_SESSION_COOKIE_NAMES: &[&str] = &["auth", "__Host-auth"];
pub(crate) const CONSOLE_SESSION_COOKIE_NAMES: &[&str] = &["__Host-console_session"];
const SESSION_COOKIE_NAMES: &[&str] = &["auth", "__Host-auth", "__Host-console_session"];

pub fn has_session_cookie(jar: &CookieJar) -> bool {
    jar.has_cookie_named(|n| SESSION_COOKIE_NAMES.contains(&n))
}

pub fn request_cookie_header(jar: &CookieJar) -> Option<String> {
    let parts: Vec<String> = jar
        .cookies
        .iter()
        .filter(|c| SESSION_COOKIE_NAMES.contains(&c.name.as_str()))
        .map(|c| format!("{}={}", c.name, c.value))
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

/// The phrases [`looks_signed_out`] treats as a sign-in page, in match order.
const SIGNED_OUT_MARKERS: &[&str] = &[
    "login",
    "sign in",
    "auth/authorize",
    "not associated with an account",
    "actor of type \"public\"",
];

pub fn looks_signed_out(text: &str) -> bool {
    signed_out_marker(text).is_some()
}

/// Which marker made [`looks_signed_out`] say yes, and where.
///
/// For diagnostics: the verdict is a substring match on the response body, so
/// "signed out" can mean a real sign-in page or any body that happens to mention
/// one of these words. Seeing the matched word in its context is what tells them
/// apart, and a probe must ask this function rather than re-list the markers, or
/// it would answer for its own copy instead of the provider's.
pub fn signed_out_marker(text: &str) -> Option<(&'static str, usize)> {
    let lower = text.to_ascii_lowercase();
    SIGNED_OUT_MARKERS
        .iter()
        .find_map(|marker| lower.find(marker).map(|at| (*marker, at)))
}

/// The raw answer to the workspaces call, for a probe that needs to see the
/// status, the URL that finally answered and the body, rather than the verdict
/// the provider draws from them.
pub async fn fetch_workspaces_raw(
    client: &reqwest::Client,
    cookie: &str,
) -> Result<crate::http::HttpResponse, FetchError> {
    apply_headers(
        JsonRequest::get(server_get_url(WORKSPACES_SERVER_ID, None)).timeout(REQUEST_TIMEOUT),
        common_server_headers(cookie, WORKSPACES_SERVER_ID, ORIGIN),
    )
    .send_raw(client)
    .await
}

fn server_instance_header() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("server-fn:{nanos:x}{:x}", std::process::id())
}

pub fn server_get_url(server_id: &str, args: Option<&[String]>) -> String {
    server_get_url_at(SERVER_BASE, server_id, args)
}

/// Build the URL against an explicit server base, so tests can point the fetch
/// at a loopback server. Production callers go through [`server_get_url`].
fn server_get_url_at(server_base: &str, server_id: &str, args: Option<&[String]>) -> String {
    let mut url = match url::Url::parse(server_base) {
        Ok(u) => u,
        Err(_) => return server_base.to_string(),
    };
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("id", server_id);
        if let Some(args) = args {
            if !args.is_empty() {
                if let Ok(encoded) = serde_json::to_string(args) {
                    pairs.append_pair("args", &encoded);
                }
            }
        }
    }
    url.to_string()
}

fn common_server_headers(cookie: &str, server_id: &str, referer: &str) -> Vec<Header> {
    vec![
        Header::new("Cookie", cookie.to_string()),
        Header::new("X-Server-Id", server_id.to_string()),
        Header::new("X-Server-Instance", server_instance_header()),
        Header::new("User-Agent", USER_AGENT.to_string()),
        Header::new("Origin", ORIGIN.to_string()),
        Header::new("Referer", referer.to_string()),
        Header::new(
            "Accept",
            "text/javascript, application/json;q=0.9, */*;q=0.8".to_string(),
        ),
    ]
}

fn apply_headers(req: JsonRequest, headers: Vec<Header>) -> JsonRequest {
    headers.into_iter().fold(req, |r, h| r.header(h))
}

pub fn parse_workspace_ids(text: &str) -> Vec<String> {
    let mut ids = Vec::new();
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        collect_workspace_ids(&value, &mut ids);
    } else {
        collect_serialized_workspace_ids(text, &mut ids);
    }
    ids.sort();
    ids.dedup();
    ids
}

fn is_legacy_workspace_id(id: &str) -> bool {
    id.strip_prefix("wrk_").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    })
}

/// The legacy workspace response can serialize object fields with unquoted keys. Read an
/// `id` property in that form too, but skip whole quoted tokens so a user-chosen
/// name cannot supply a workspace id or imitate a property.
fn collect_serialized_workspace_ids(mut text: &str, out: &mut Vec<String>) {
    let mut at_field = true;
    while let Some(first) = text.trim_start().chars().next() {
        text = text.trim_start();
        let (token, rest) = if matches!(first, '"' | '\'' | '`') {
            let Some(parts) = quoted_token(text) else {
                break;
            };
            parts
        } else {
            let word_len = text
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
                .count();
            text.split_at(word_len.max(first.len_utf8()))
        };
        if at_field && matches!(token, "id" | r#""id""# | "'id'") {
            if let Some(value) = rest.trim_start().strip_prefix(':') {
                if let Some((literal, after)) = quoted_token(value.trim_start()) {
                    let id = &literal[1..literal.len() - 1];
                    if is_legacy_workspace_id(id)
                        && (after.trim_start().is_empty()
                            || after.trim_start().starts_with([',', '}']))
                    {
                        out.push(id.to_owned());
                    }
                }
            }
        }
        at_field = matches!(token, "{" | ",");
        text = rest;
    }
}

fn quoted_token(text: &str) -> Option<(&str, &str)> {
    let quote = text
        .chars()
        .next()
        .filter(|c| matches!(c, '"' | '\'' | '`'))?;
    let mut escaped = false;
    for (offset, c) in text.char_indices().skip(1) {
        if escaped {
            escaped = false;
        } else if c == quote {
            return Some(text.split_at(offset + 1));
        } else if c == '\\' {
            escaped = true;
        }
    }
    None
}

fn collect_workspace_ids(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Array(a) => {
            for v in a {
                collect_workspace_ids(v, out);
            }
        }
        Value::Object(m) => {
            if let Some(id) = m
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| is_legacy_workspace_id(id))
            {
                out.push(id.to_owned());
            }
            for v in m.values() {
                collect_workspace_ids(v, out);
            }
        }
        _ => {}
    }
}

#[derive(Debug)]
pub(crate) enum WorkspaceLookupError {
    Fetch(FetchError),
    Ambiguous { source: &'static str, count: usize },
}

impl From<FetchError> for WorkspaceLookupError {
    fn from(error: FetchError) -> Self {
        Self::Fetch(error)
    }
}

impl From<WorkspaceLookupError> for FetchError {
    fn from(error: WorkspaceLookupError) -> Self {
        match error {
            WorkspaceLookupError::Fetch(error) => error,
            WorkspaceLookupError::Ambiguous { source, count } => Self::Decode(format!(
                "{source}: ambiguous workspace selection ({count} workspaces)"
            )),
        }
    }
}

pub(crate) fn select_workspace_id(
    mut ids: Vec<String>,
    source: &'static str,
    missing: &str,
) -> Result<String, WorkspaceLookupError> {
    ids.sort_unstable();
    ids.dedup();
    match ids.len() {
        0 => Err(FetchError::Decode(missing.to_owned()).into()),
        1 => Ok(ids.pop().unwrap()),
        count => Err(WorkspaceLookupError::Ambiguous { source, count }),
    }
}

pub async fn fetch_workspace_id(
    client: &reqwest::Client,
    cookie: &str,
) -> Result<String, FetchError> {
    fetch_workspace_id_at(client, cookie, SERVER_BASE, Some(ORIGIN))
        .await
        .map_err(FetchError::from)
}

/// Ask the OpenCode console whether it accepts this cookie, answering with the
/// only distinct workspace id it lists.
///
/// The same console call the provider makes before it publishes a signed-out
/// verdict for the workspaces stage, exposed so a diagnostic asks the real
/// thing rather than a copy of it. `Unauthorized` means the console answered
/// 401: the session really is expired.
pub async fn fetch_console_workspace_id(
    client: &reqwest::Client,
    cookie: &str,
) -> Result<String, FetchError> {
    crate::opencodego::fetch_console_workspace_id(client, cookie, ORIGIN)
        .await
        .map_err(FetchError::from)
}

/// [`fetch_workspace_id`] against an explicit server base, so both providers
/// can be driven against a loopback server in tests.
///
/// `console_origin` is where to ask the console before publishing a signed-out
/// verdict (see [`signed_out_workspace`]). `None` skips that check, for a caller
/// that has already asked the console itself -- `opencodego` reads the console
/// first and only reaches this call once the console has failed.
pub(crate) async fn fetch_workspace_id_at(
    client: &reqwest::Client,
    cookie: &str,
    server_base: &str,
    console_origin: Option<&str>,
) -> Result<String, WorkspaceLookupError> {
    match fetch_workspace_at(client, cookie, server_base, console_origin).await? {
        Workspace::Legacy(id) => Ok(id),
        Workspace::Console { no_balance, .. } => Err(no_balance.into()),
    }
}

enum Workspace {
    Legacy(String),
    Console { id: String, no_balance: FetchError },
}

async fn fetch_workspace_at(
    client: &reqwest::Client,
    cookie: &str,
    server_base: &str,
    console_origin: Option<&str>,
) -> Result<Workspace, WorkspaceLookupError> {
    let get_url = server_get_url_at(server_base, WORKSPACES_SERVER_ID, None);
    let text = server_get(
        client,
        &get_url,
        common_server_headers(cookie, WORKSPACES_SERVER_ID, ORIGIN),
        "workspaces",
    )
    .await?;
    if looks_signed_out(&text) {
        return signed_out_workspace(client, cookie, console_origin, "workspace fetch").await;
    }
    // Checked before the retry, for the same reason it is checked on the
    // subscription call: an empty result and a stated "there is nothing here"
    // are different answers that both yield no ids. Without this, an account
    // with no workspace retries, fails to parse again, and is published as
    // Decode -- our parser blamed for a fact about the account, and counted as a
    // stale cookie login on an entirely working session.
    if is_explicit_null(&text) {
        return Err(FetchError::NoQuotaReported(
            "opencode: this account has no workspace".to_string(),
        )
        .into());
    }
    let mut ids = parse_workspace_ids(&text);
    if ids.is_empty() {
        let post_req = apply_headers(
            JsonRequest::post_json(server_base, b"[]".to_vec()).timeout(REQUEST_TIMEOUT),
            common_server_headers(cookie, WORKSPACES_SERVER_ID, ORIGIN),
        );
        let body = post_req
            .send(client)
            .await
            .map_err(|error| error.stage("workspaces POST"))?;
        let fallback = String::from_utf8_lossy(&body);
        if looks_signed_out(&fallback) {
            return signed_out_workspace(client, cookie, console_origin, "workspace POST").await;
        }
        if is_explicit_null(&fallback) {
            return Err(FetchError::NoQuotaReported(
                "opencode: this account has no workspace".to_string(),
            )
            .into());
        }
        ids = parse_workspace_ids(&fallback);
    }
    select_workspace_id(
        ids,
        "opencode legacy",
        "opencode: missing workspace id in _server response",
    )
    .map(Workspace::Legacy)
}

/// Resolve a sign-in redirect without discarding an accepted console workspace.
///
/// That reading is a substring match (`login` and friends), and for an account
/// OpenCode has moved to its console the legacy call answers HTTP 200 with a
/// serialised redirect to `/console/login` on a session that is perfectly
/// valid. Publishing that as an expired session sends the operator to sign in
/// again, which cannot help, and counts toward the stale-login health metric.
/// So the console is asked first, with the same cookie:
///
/// - it lists a workspace: the session is valid and the account is on the
///   console. Keep that id for the prepaid balance read, and retain the existing
///   `Decode` diagnosis if billing supplies no balance. `Decode` is not counted
///   as a stale login.
/// - it answers 401: the session really is expired; the original verdict.
/// - it lists several distinct workspaces: the session is valid, but there is
///   no safe workspace to read.
/// - anything else (transport error, 5xx, unreadable body, empty list): we
///   cannot tell, so the original verdict stands. This check must never make a
///   genuinely expired session read as something else.
async fn signed_out_workspace(
    client: &reqwest::Client,
    cookie: &str,
    console_origin: Option<&str>,
    stage: &str,
) -> Result<Workspace, WorkspaceLookupError> {
    let original = FetchError::Unauthorized(format!("opencode session expired ({stage})"));
    let moved = || {
        FetchError::Decode(format!(
            "opencode: this account has moved to the OpenCode console, whose Zen usage \
             this module does not read yet (the legacy {stage} answered a sign-in \
             redirect on a session the console accepts)"
        ))
    };
    let Some(origin) = console_origin else {
        return Err(original.into());
    };
    match crate::opencodego::fetch_console_workspace_id(client, cookie, origin).await {
        Ok(id) => Ok(Workspace::Console {
            id,
            no_balance: moved(),
        }),
        Err(error @ WorkspaceLookupError::Ambiguous { .. }) => Err(error),
        Err(WorkspaceLookupError::Fetch(_)) => Err(original.into()),
    }
}

/// The balance is a remainder, not a spend limit or a recurring allowance.
/// Keep the console's eight decimal USD places exactly, including fractional
/// cents; converting through a float would lose low digits on large balances.
fn parse_console_balance(text: &str) -> Result<Option<Pool>, FetchError> {
    let body: Value = serde_json::from_str(text)
        .map_err(|_| FetchError::Decode("opencode: invalid console billing payload".to_string()))?;
    if !body.is_object() {
        return Err(FetchError::Decode(
            "opencode: invalid console billing payload".to_string(),
        ));
    }
    if body.get("billingMode").and_then(Value::as_str) != Some("prepaid")
        || body.get("mode").and_then(Value::as_str) != Some("pay-as-you-go")
    {
        return Ok(None);
    }
    let Some(raw) = body.get("balanceMicroCents") else {
        return Ok(None);
    };
    let minor = raw.as_str().and_then(|raw| {
        let digits = raw.strip_prefix('-').unwrap_or(raw);
        (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            .then(|| raw.parse::<i64>().ok())
            .flatten()
    });
    let minor = minor.ok_or_else(|| {
        FetchError::Decode("opencode: invalid console balanceMicroCents".to_string())
    })?;
    Ok(Some(Pool {
        id: "prepaid_balance".to_string(),
        label: "Prepaid balance".to_string(),
        funding: PoolFunding::Purchased,
        remaining: Some(Amount {
            minor,
            exponent: 8,
            unit: "USD".to_string(),
        }),
        total: None,
        basis: PoolBasis::Reported,
        spendable: None,
        resets_at: None,
        expires_at: None,
        unlimited: None,
    }))
}

async fn fetch_console_balance(
    client: &reqwest::Client,
    cookie: &str,
    origin: &str,
    workspace_id: &str,
) -> Result<Option<Pool>, FetchError> {
    // Reuse Go's console status policy: only 401 proves rejection. In particular
    // a billing outage after org discovery must never send a valid user to login.
    let text = crate::opencodego::fetch_console_text(
        client,
        cookie,
        &format!("{origin}/console/api/billing/status"),
        Some(workspace_id),
    )
    .await
    .map_err(|error| error.stage("console billing status"))?;
    parse_console_balance(&text)
}

/// Fetch the billing payload for a workspace.
///
/// Separate from the subscription call rather than folded into it: the two
/// answer for different workspace types, and a helper that tried both would
/// report one error for two questions -- which is the ambiguity that made a
/// persistent failure here read as an outage for weeks.
pub async fn fetch_billing_text(
    client: &reqwest::Client,
    cookie: &str,
    workspace_id: &str,
) -> Result<String, FetchError> {
    let referer = format!("{ORIGIN}/workspace/{workspace_id}");
    let args = vec![workspace_id.to_string()];
    let text = server_get(
        client,
        &server_get_url(BILLING_SERVER_ID, Some(&args)),
        common_server_headers(cookie, BILLING_SERVER_ID, &referer),
        "billing",
    )
    .await?;
    if looks_signed_out(&text) {
        return Err(FetchError::Unauthorized(
            "opencode session expired (billing)".to_string(),
        ));
    }
    Ok(text)
}

/// Call one server function, naming the stage in any error it produces.
///
/// This provider makes several of these calls per fetch and every one can fail
/// the same way, so an unnamed error is compatible with every explanation --
/// which is how a persistent HTTP 500 here read as a site outage for weeks. It
/// was in fact one specific call: a live probe found the workspaces and billing
/// functions answering on the same cookie while the subscription function
/// returned 500, and none of that was visible in the published error.
///
/// The stage name goes in the error rather than only in a log line because the
/// published `error` string is what a consumer and an operator both see.
async fn server_get(
    client: &reqwest::Client,
    url: &str,
    headers: Vec<Header>,
    stage: &str,
) -> Result<String, FetchError> {
    let req = apply_headers(JsonRequest::get(url).timeout(REQUEST_TIMEOUT), headers);
    let bytes = req.send(client).await.map_err(|error| error.stage(stage))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Fetch only the subscription GET, without the POST retry behind it.
///
/// The provider's own path retries when the GET body does not parse and then
/// reports one error for both, so a diagnostic cannot tell a GET that answered
/// something we misread from a retry the site refused. Those have different
/// fixes -- one is ours and one is theirs.
pub async fn fetch_subscription_get(
    client: &reqwest::Client,
    cookie: &str,
    workspace_id: &str,
) -> Result<String, FetchError> {
    let referer = format!("{ORIGIN}/workspace/{workspace_id}/billing");
    let args = vec![workspace_id.to_string()];
    server_get(
        client,
        &server_get_url(SUBSCRIPTION_SERVER_ID, Some(&args)),
        common_server_headers(cookie, SUBSCRIPTION_SERVER_ID, &referer),
        "subscription GET",
    )
    .await
}

/// Whether the subscription parser accepts a body, for diagnostics.
///
/// Exposed so a probe asks the REAL parser rather than reimplementing its
/// acceptance -- a second copy would answer for itself rather than for the
/// provider, which is the failure mode being investigated here.
pub fn subscription_get_parses(text: &str) -> bool {
    parse_windows(text, Utc::now().timestamp(), false).is_ok()
}

pub async fn fetch_subscription_text(
    client: &reqwest::Client,
    cookie: &str,
    workspace_id: &str,
) -> Result<String, FetchError> {
    fetch_subscription_text_at(client, cookie, workspace_id, SERVER_BASE).await
}

/// [`fetch_subscription_text`] against an explicit server base, so the
/// provider's whole fetch can be driven against a loopback server in tests.
async fn fetch_subscription_text_at(
    client: &reqwest::Client,
    cookie: &str,
    workspace_id: &str,
    server_base: &str,
) -> Result<String, FetchError> {
    let referer = format!("{ORIGIN}/workspace/{workspace_id}/billing");
    let args = vec![workspace_id.to_string()];
    let get_url = server_get_url_at(server_base, SUBSCRIPTION_SERVER_ID, Some(&args));
    let text = server_get(
        client,
        &get_url,
        common_server_headers(cookie, SUBSCRIPTION_SERVER_ID, &referer),
        "subscription",
    )
    .await?;
    if looks_signed_out(&text) {
        return Err(FetchError::Unauthorized(
            "opencode session expired (subscription)".to_string(),
        ));
    }
    if is_explicit_null(&text) {
        // Not a Decode: the payload is well formed and states that this
        // workspace has no subscription, which is a fact about the account
        // rather than a failure of ours or theirs. The class is load-bearing --
        // Decode is counted as a stale cookie login, so reporting it that way
        // sends an operator to re-authenticate a session that is working.
        // opencodego already answers its own no-plan case this way.
        return Err(FetchError::NoQuotaReported(format!(
            "opencode: workspace {workspace_id} has no subscription"
        )));
    }
    let now = Utc::now().timestamp();
    if parse_windows(&text, now, false).is_err() {
        let post_body = serde_json::to_vec(&args).map_err(|e| FetchError::Decode(e.to_string()))?;
        let post_req = apply_headers(
            JsonRequest::post_json(server_base, post_body).timeout(REQUEST_TIMEOUT),
            common_server_headers(cookie, SUBSCRIPTION_SERVER_ID, &referer),
        );
        let body = post_req
            .send(client)
            .await
            .map_err(|error| error.stage("subscription POST"))?;
        let fallback = String::from_utf8_lossy(&body);
        if looks_signed_out(&fallback) {
            return Err(FetchError::Unauthorized(
                "opencode session expired (subscription POST)".to_string(),
            ));
        }
        if is_explicit_null(&fallback) {
            return Err(FetchError::NoQuotaReported(format!(
                "opencode: workspace {workspace_id} has no subscription"
            )));
        }
        return Ok(fallback.into_owned());
    }
    Ok(text)
}

/// Whether a server-function response states "there is nothing here".
///
/// The upstream says this three ways and only two were recognised: a bare
/// `null`, a JSON null, and -- the one that reached production -- a null in the
/// VALUE SLOT of the server-function envelope, which is a JavaScript statement
/// rather than JSON and so parses as neither:
///
/// ```text
/// ;0x41;((self.$R=self.$R||{})["server-fn:18cb..."]=[],null)
/// ```
///
/// Missing it is not inert. The caller retries as a POST when the body does not
/// parse, that retry answers HTTP 500, and the account is published as an
/// upstream failure -- so a workspace with no subscription reads as a broken
/// provider indefinitely. This host carried that for weeks, and the published
/// error supported an outage reading the whole time.
///
/// Matched TIGHTLY, on the envelope's closing `,null)` rather than on `null`
/// appearing anywhere, because the two directions cost differently: failing to
/// recognise a null costs the current false failure, while wrongly recognising
/// one would publish "no quota here" for an account that has some, and that
/// reads as a true fact about the user rather than as an error.
fn is_explicit_null(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.eq_ignore_ascii_case("null") {
        return true;
    }
    if serde_json::from_str::<Value>(trimmed)
        .ok()
        .map(|v| v.is_null())
        .unwrap_or(false)
    {
        return true;
    }
    // The value slot is the last element of the envelope's comma expression, so
    // a null there ends the statement exactly this way.
    trimmed.contains("server-fn:") && trimmed.ends_with(",null)")
}

pub(crate) fn parse_date_value(val: &Value) -> Option<i64> {
    if let Some(n) = val.as_f64() {
        // A non-finite or absurd magnitude (e.g. "1e308") is not a real timestamp;
        // reject it explicitly rather than letting a saturating float→int cast
        // produce a garbage epoch (the window is then dropped, never fabricated).
        if !n.is_finite() || n >= i64::MAX as f64 {
            return None;
        }
        if n > 1_000_000_000_000.0 {
            return Some((n / 1000.0) as i64);
        }
        if n > 1_000_000_000.0 {
            return Some(n as i64);
        }
    }
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if let Ok(n) = t.parse::<f64>() {
            return parse_date_value(&Value::from(n));
        }
        if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
            return Some(dt.timestamp());
        }
    }
    None
}

fn reset_epoch_for_map(map: &serde_json::Map<String, Value>, now_secs: i64) -> Option<i64> {
    if let Some(sec) = crate::json_scan::first_i64(map, RESET_IN_KEYS) {
        return Some(now_secs + sec.max(0));
    }
    for key in RESET_AT_KEYS {
        if let Some(v) = map.get(*key) {
            if let Some(epoch) = parse_date_value(v) {
                return Some(epoch);
            }
        }
    }
    None
}

fn percent_from_map(map: &serde_json::Map<String, Value>) -> Option<f64> {
    // A direct percent field (e.g. `usagePercent`) may arrive as a 0..1 fraction
    // or a 0..100 percent, so it goes through the fraction heuristic below. A
    // computed used/limit ratio is already 0..100 and must NOT be rescaled,
    // otherwise a genuine sub-1% account (used=1, limit=100 -> 1.0) reads as a
    // false 100% exhausted. Track which path produced the value (CodexBar
    // v0.45.2 `percentIsDirect` gate).
    let direct = crate::json_scan::first_finite_f64(map, PERCENT_KEYS);
    let mut p = direct.or_else(|| {
        const USED: &[&str] = &["used", "usage", "consumed", "count", "usedTokens"];
        const LIMIT: &[&str] = &["limit", "total", "quota", "max", "cap", "tokenLimit"];
        let used = crate::json_scan::first_finite_f64(map, USED)?;
        let limit = crate::json_scan::first_finite_f64(map, LIMIT)?;
        if limit > 0.0 {
            Some((used / limit * 100.0).clamp(0.0, 100.0))
        } else {
            None
        }
    })?;
    if !p.is_finite() {
        return None;
    }
    if direct.is_some() && (0.0..=1.0).contains(&p) {
        p *= 100.0;
    }
    Some(p.clamp(0.0, 100.0))
}

fn window_from_map(
    map: &serde_json::Map<String, Value>,
    now_secs: i64,
    window_minutes: i64,
    kind: Option<&str>,
) -> Option<RateWindow> {
    let used_percent = percent_from_map(map)?;
    let resets_at = reset_epoch_for_map(map, now_secs).and_then(env::epoch_to_iso8601);
    Some(RateWindow {
        window_kind: kind.map(str::to_string),
        used_percent,
        raw_used_percent: None,
        resets_at,
        window_minutes: Some(window_minutes),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    })
}

fn first_window_dict<'a>(
    dict: &'a serde_json::Map<String, Value>,
    keys: &[&str],
) -> Option<&'a serde_json::Map<String, Value>> {
    keys.iter()
        .find_map(|k| dict.get(*k).and_then(|v| v.as_object()))
}

fn parse_usage_dict(
    dict: &serde_json::Map<String, Value>,
    now_secs: i64,
    include_monthly: bool,
) -> Option<Usage> {
    let rolling_keys = [
        "rollingUsage",
        "rolling",
        "rolling_usage",
        "rollingWindow",
        "rolling_window",
    ];
    let weekly_keys = [
        "weeklyUsage",
        "weekly",
        "weekly_usage",
        "weeklyWindow",
        "weekly_window",
    ];
    let monthly_keys = [
        "monthlyUsage",
        "monthly",
        "monthly_usage",
        "monthlyWindow",
        "monthly_window",
    ];

    let rolling = first_window_dict(dict, &rolling_keys);
    let weekly = first_window_dict(dict, &weekly_keys);
    let monthly = first_window_dict(dict, &monthly_keys);

    let primary = rolling.and_then(|m| window_from_map(m, now_secs, ROLLING_WINDOW_MINUTES, None));
    let secondary = weekly.and_then(|m| {
        window_from_map(
            m,
            now_secs,
            WEEKLY_WINDOW_MINUTES,
            Some(cortexkit_provider_usage::window_kind::WEEKLY),
        )
    });
    let tertiary = if include_monthly {
        monthly.and_then(|m| {
            window_from_map(
                m,
                now_secs,
                MONTHLY_WINDOW_MINUTES,
                Some(cortexkit_provider_usage::window_kind::MONTHLY),
            )
        })
    } else {
        None
    };

    if primary.is_none() && secondary.is_none() && tertiary.is_none() {
        return None;
    }

    Some(Usage {
        unmetered_pools: None,
        primary,
        secondary,
        tertiary,
        extra_rate_windows: None,
    })
}

fn try_parse_json_usage(text: &str, now_secs: i64, include_monthly: bool) -> Option<Usage> {
    let root: Value = serde_json::from_str(text).ok()?;
    let root = root.as_object()?;

    if let Some(u) = parse_usage_dict(root, now_secs, include_monthly) {
        if u.primary.is_some() || u.secondary.is_some() || u.tertiary.is_some() {
            return Some(u);
        }
    }

    for key in ["data", "result", "usage", "billing", "payload"] {
        if let Some(nested) = root.get(key).and_then(|v| v.as_object()) {
            if let Some(u) = parse_usage_dict(nested, now_secs, include_monthly) {
                if u.primary.is_some() || u.secondary.is_some() || u.tertiary.is_some() {
                    return Some(u);
                }
            }
        }
    }
    None
}

/// Bound one window's block at its closing brace, or at a fixed byte budget when
/// the brace is missing.
///
/// That fallback is a BYTE budget and the response can carry user-chosen text
/// (workspace and plan names), so it is rounded down to a character boundary
/// before slicing — an offset landing inside a multibyte character would panic.
/// The brace position needs no rounding, since a match is always on a boundary.
fn window_block<'a>(text: &'a str, window_key: &str) -> Option<&'a str> {
    let pos = text.find(window_key)?;
    let slice = &text[pos..];
    let end = slice
        .find('}')
        .unwrap_or_else(|| crate::text::floor_char_boundary(slice, slice.len().min(2500)));
    Some(&slice[..end])
}

fn field_after_key(block: &str, key: &str) -> Option<f64> {
    let mut search = block;
    while let Some(pos) = search.find(key) {
        let after = &search[pos + key.len()..];
        let after = after.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
        let num_end = after
            .char_indices()
            .find(|(_, c)| !c.is_ascii_digit() && *c != '.')
            .map(|(i, _)| i)
            .unwrap_or(after.len());
        if num_end > 0 {
            return after[..num_end].trim().parse().ok();
        }
        if search.len() <= pos + 1 {
            break;
        }
        search = &search[pos + 1..];
    }
    None
}

fn field_after_key_i64(block: &str, key: &str) -> Option<i64> {
    field_after_key(block, key).map(|n| n as i64)
}

fn parse_windows_regex(text: &str, now_secs: i64, include_monthly: bool) -> Option<Usage> {
    let rolling_block = window_block(text, "rollingUsage")?;
    let rolling_p = field_after_key(rolling_block, "usagePercent")
        .or_else(|| field_after_key(rolling_block, "usedPercent"))?;
    let rolling_r = RESET_IN_KEYS
        .iter()
        .find_map(|k| field_after_key_i64(rolling_block, k))?;

    // Weekly is optional: a response with only the rolling window must still serve
    // the primary, rather than dropping everything when weekly is absent.
    let weekly = window_block(text, "weeklyUsage").and_then(|weekly_block| {
        let weekly_p = field_after_key(weekly_block, "usagePercent")
            .or_else(|| field_after_key(weekly_block, "usedPercent"))?;
        let weekly_r = RESET_IN_KEYS
            .iter()
            .find_map(|k| field_after_key_i64(weekly_block, k))?;
        window_from_parts(
            weekly_p,
            weekly_r,
            now_secs,
            WEEKLY_WINDOW_MINUTES,
            Some(cortexkit_provider_usage::window_kind::WEEKLY),
        )
    });

    let primary = window_from_parts(rolling_p, rolling_r, now_secs, ROLLING_WINDOW_MINUTES, None);
    let secondary = weekly;
    let tertiary = if include_monthly {
        window_block(text, "monthlyUsage").and_then(|block| {
            let p = field_after_key(block, "usagePercent")?;
            let r = RESET_IN_KEYS
                .iter()
                .find_map(|k| field_after_key_i64(block, k))?;
            window_from_parts(
                p,
                r,
                now_secs,
                MONTHLY_WINDOW_MINUTES,
                Some(cortexkit_provider_usage::window_kind::MONTHLY),
            )
        })
    } else {
        None
    };

    if primary.is_none() && secondary.is_none() && tertiary.is_none() {
        return None;
    }
    Some(Usage {
        unmetered_pools: None,
        primary,
        secondary,
        tertiary,
        extra_rate_windows: None,
    })
}

fn window_from_parts(
    percent: f64,
    reset_in_sec: i64,
    now_secs: i64,
    window_minutes: i64,
    kind: Option<&str>,
) -> Option<RateWindow> {
    let mut p = percent;
    if (0.0..=1.0).contains(&p) {
        p *= 100.0;
    }
    let reset_epoch = now_secs + reset_in_sec.max(0);
    let resets_at = env::epoch_to_iso8601(reset_epoch)?;
    Some(RateWindow {
        window_kind: kind.map(str::to_string),
        used_percent: p.clamp(0.0, 100.0),
        raw_used_percent: None,
        resets_at: Some(resets_at),
        window_minutes: Some(window_minutes),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
    })
}

pub fn parse_windows(
    text: &str,
    now_secs: i64,
    include_monthly: bool,
) -> Result<Usage, FetchError> {
    if looks_signed_out(text) {
        return Err(FetchError::Unauthorized(
            "opencode: signed-out response body".to_string(),
        ));
    }

    if let Some(usage) = try_parse_json_usage(text, now_secs, include_monthly) {
        if usage.primary.is_some() || usage.secondary.is_some() || usage.tertiary.is_some() {
            return Ok(usage);
        }
    }

    if let Some(usage) = parse_windows_regex(text, now_secs, include_monthly) {
        if usage.primary.is_some() || usage.secondary.is_some() || usage.tertiary.is_some() {
            return Ok(usage);
        }
    }

    Err(FetchError::Decode(
        "opencode: no usage windows in response".to_string(),
    ))
}

pub struct OpenCodeProvider {
    http: reqwest::Client,
    vault: crate::cookie_vault::CookieVault,
    /// The legacy server-function endpoint. Production never overrides it;
    /// tests point it at a loopback server.
    server_base: String,
    /// The console origin asked before a signed-out verdict is published.
    /// Overridden only by tests, like `server_base`.
    console_origin: String,
}

impl OpenCodeProvider {
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            http: crate::http::provider_client(),
            vault: crate::cookie_vault::CookieVault::new(
                credential_source,
                handle_loader,
                COOKIE_FAMILY,
            ),
            server_base: SERVER_BASE.to_string(),
            console_origin: ORIGIN.to_string(),
        }
    }
}

#[async_trait]
impl UsageProvider for OpenCodeProvider {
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
        let mut balance = None;
        let result: Result<ProviderUsage, FetchError> = async {
            let (cookie, source) = self.vault.cookie_for(handle).await?;
            let workspace = fetch_workspace_at(
                &self.http,
                &cookie,
                &self.server_base,
                Some(&self.console_origin),
            )
            .await?;
            let workspace_id = match workspace {
                Workspace::Legacy(id) => id,
                Workspace::Console { id, no_balance } => {
                    balance = fetch_console_balance(&self.http, &cookie, &self.console_origin, &id)
                        .await?;
                    if balance.is_none() {
                        return Err(no_balance);
                    }
                    return Ok(ProviderUsage::healthy(
                        PROVIDER_NAME,
                        None,
                        source,
                        Usage::default(),
                    ));
                }
            };
            let text =
                fetch_subscription_text_at(&self.http, &cookie, &workspace_id, &self.server_base)
                    .await?;
            let now = Utc::now().timestamp();
            let usage = parse_windows(&text, now, false)?;
            Ok(ProviderUsage::healthy(PROVIDER_NAME, None, source, usage))
        }
        .await;
        let mut attempt = FetchAttempt::from_provider_usage(result);
        if let Some(pool) = balance {
            attempt.pools = Some(vec![pool]);
        }
        attempt
    }
}

#[cfg(test)]
mod stage_tests {
    // Test clients live for one test, so the pool bound in clippy.toml's
    // client rule does not apply to them.
    #![allow(clippy::disallowed_methods)]
    use super::*;

    /// The stage name reaches the published error, for every call this provider makes.
    ///
    /// Without it an HTTP 500 from any of three server functions produces one
    /// indistinguishable string, and the reading that requires no evidence --
    /// "the site is down" -- is the one a reader lands on. A live probe found
    /// the workspaces and billing functions answering while subscription
    /// returned 500; none of that was visible in what we published.
    #[test]
    fn every_stage_names_itself_in_the_published_error() {
        for stage in ["workspaces", "subscription", "billing"] {
            let published = FetchError::Upstream("HTTP 500".to_string())
                .stage(stage)
                .to_string();
            assert!(
                published.contains(stage),
                "the {stage} call must name itself: {published}"
            );
            // Not vacuous: the original message survives beside the stage, so
            // this cannot pass by replacing the error with its stage name.
            assert!(
                published.contains("HTTP 500"),
                "the upstream message must survive: {published}"
            );
        }
    }

    /// The stage reaches the error through the real call, not just the helper.
    ///
    /// Testing `FetchError::stage` alone proves the helper works and says
    /// nothing about whether any call site uses it -- deleting the `.stage()`
    /// from `server_get` leaves those tests green. This drives a real HTTP 500
    /// through the same function the provider calls.
    #[tokio::test]
    async fn a_failing_call_names_its_stage_through_server_get() {
        let (base, task) = crate::loopback::serve_once(500, b"{\"status\":500}".to_vec()).await;
        let client = reqwest::Client::new();
        let error = server_get(&client, &base, Vec::new(), "subscription")
            .await
            .expect_err("a 500 must fail");
        let _ = task.await;

        let published = error.to_string();
        assert!(
            published.contains("subscription"),
            "the failing stage must name itself on the wire: {published}"
        );
        // Not vacuous: the upstream detail survives beside the stage name, so a
        // call site that replaced the error entirely would fail here.
        assert!(
            published.contains("500"),
            "the upstream status must survive: {published}"
        );
    }

    /// A null in the server-function envelope is recognised as "nothing here".
    ///
    /// The live capture from a workspace with no subscription. Before this, the
    /// body parsed as neither a bare null nor JSON, so the caller retried as a
    /// POST, that retry answered 500, and the account was published as an
    /// upstream failure for weeks.
    #[test]
    fn an_enveloped_null_states_that_there_is_nothing_here() {
        // LIVE CAPTURE, 2026-08-14, subscription server function.
        let live = ";0x00000041;((self.$R=self.$R||{})\
[\"server-fn:18cbb183f80b87d88d59\"]=[],null)";
        assert!(
            is_explicit_null(live),
            "the enveloped null must be recognised: {live}"
        );
    }

    /// Answer every request by its method: `get` for a GET and `post` for a
    /// POST, recording the methods seen in order.
    async fn serve_by_method(
        get: (u16, &'static str),
        post: (u16, &'static str),
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let methods = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&methods);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let request = crate::loopback::read_request(&mut stream).await;
                let method = request.split_whitespace().next().unwrap_or("").to_string();
                let (status, body) = if method == "POST" { post } else { get };
                recorded.lock().unwrap().push(method);
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                if stream.write_all(response.as_bytes()).await.is_err() {
                    return;
                }
            }
        });
        (format!("http://{address}/_server"), methods)
    }

    /// Which server call to drive against the loopback base.
    #[derive(Clone, Copy, Debug)]
    enum Call {
        Workspaces,
        Subscription,
    }

    async fn drive(call: Call, base: &str) -> Result<String, FetchError> {
        let client = reqwest::Client::new();
        match call {
            Call::Workspaces => fetch_workspace_id_at(&client, "auth=test", base, None)
                .await
                .map_err(FetchError::from),
            Call::Subscription => {
                fetch_subscription_text_at(&client, "auth=test", "wrk_TEST", base).await
            }
        }
    }

    /// Every server-function body this provider parses is checked for a null:
    /// the workspaces GET and its POST retry, and the subscription GET and its
    /// POST retry.
    ///
    /// The subscription call was fixed first and the workspaces call had the
    /// identical defect one level up: a stated "nothing here" yields no ids,
    /// falls through, and is published as our parse failure. Each of the four
    /// bodies is driven here, so a null check dropped from any one of them
    /// fails its own row.
    #[tokio::test]
    async fn every_parsed_server_body_is_checked_for_a_null() {
        // `{}` is neither a null nor a usable answer, so it sends each call on
        // to its POST retry.
        for (call, get, methods) in [
            (Call::Workspaces, "null", vec!["GET"]),
            (Call::Workspaces, "{}", vec!["GET", "POST"]),
            (Call::Subscription, "null", vec!["GET"]),
            (Call::Subscription, "{}", vec!["GET", "POST"]),
        ] {
            let (base, seen) = serve_by_method((200, get), (200, "null")).await;
            let error = drive(call, &base)
                .await
                .expect_err("a stated null must not read as an answer");
            assert!(
                matches!(error, FetchError::NoQuotaReported(_)),
                "{call:?} with GET {get:?}: a null publishes a fact about the account, \
                 not a defect of ours: {error:?}"
            );
            assert_eq!(*seen.lock().unwrap(), methods, "{call:?} with GET {get:?}");
        }
    }

    #[tokio::test]
    async fn external_audit_finding_14_legacy_workspace_selection_rejects_ambiguity() {
        let body = br#"[{"id":"wrk_Z"},{"id":"wrk_A"}]"#.to_vec();
        let (base, server) = crate::loopback::serve_once(200, body).await;
        let client = reqwest::Client::new();
        let error = fetch_workspace_id_at(&client, "auth=test", &format!("{base}/_server"), None)
            .await
            .map_err(FetchError::from)
            .unwrap_err();
        let _ = server.await;

        assert!(
            matches!(&error, FetchError::Decode(message) if message.contains("ambiguous") && message.contains("2 workspaces")),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn external_audit_finding_14_legacy_workspace_ids_ignore_display_text() {
        let body = br#"[{"id":"wrk_Z_REAL","name":"wrk_A_DISPLAY"}]"#.to_vec();
        let (base, server) = crate::loopback::serve_once(200, body).await;
        let client = reqwest::Client::new();
        let selected =
            fetch_workspace_id_at(&client, "auth=test", &format!("{base}/_server"), None)
                .await
                .expect("one structured workspace id must be selectable");
        let _ = server.await;

        assert_eq!(selected, "wrk_Z_REAL");
    }

    /// A payload carrying data is not mistaken for a null.
    ///
    /// The must-not-fire control, and it holds a real builder rather than a
    /// hand-made blob: the two directions cost differently. Missing a null
    /// produces the false failure above, while a false null publishes "no quota
    /// here" for an account that has some -- which reads as a true fact about
    /// the user and is the more expensive mistake.
    #[test]
    fn a_payload_with_data_is_not_read_as_null() {
        // LIVE CAPTURE, 2026-08-14, billing server function on the same host.
        let live = ";0x0000024c;((self.$R=self.$R||{})\
[\"server-fn:18cbabdd5145c658f84d\"]=[],($R=>$R[0]={customerID:\"cus_x\",\
balance:0,monthlyLimit:null,monthlyUsage:null})(self.$R))";
        assert!(
            !is_explicit_null(live),
            "a payload with fields must not read as null: {live}"
        );
        // The word appears inside it as a FIELD VALUE, which is exactly what a
        // looser match on "null" anywhere would trip over.
        assert!(live.contains("null"), "the control must contain the word");
    }

    /// Every send in this provider names its stage, including the POST retries.
    ///
    /// Found by deploying the first version and reading the wire: the published
    /// error was unchanged, because both server functions retry as a POST when
    /// the GET parses to nothing and those two sends bypass `server_get`. The
    /// live 500 comes from the subscription RETRY, not the call, which is a
    /// materially different fact -- the GET answers. The GET's own stage is
    /// driven through `server_get` above; this drives a 500 on each retry.
    #[tokio::test]
    async fn every_send_in_this_provider_names_its_stage() {
        for (call, stage) in [
            (Call::Workspaces, "workspaces POST"),
            (Call::Subscription, "subscription POST"),
        ] {
            let (base, seen) = serve_by_method((200, "{}"), (500, "{\"status\":500}")).await;
            let published = drive(call, &base)
                .await
                .expect_err("a 500 on the retry must fail")
                .to_string();
            assert!(
                published.contains(stage),
                "the failing retry must name itself on the wire: {published}"
            );
            assert!(published.contains("500"), "{published}");
            assert_eq!(*seen.lock().unwrap(), vec!["GET", "POST"]);
        }
    }

    /// Naming a stage must not change how the failure is classified.
    ///
    /// The variant decides transient versus non-transient, which decides whether
    /// a cached window survives. A helper that rebuilt the error into one
    /// variant would move every stage-named failure onto the wrong side of that
    /// line, and nothing about the published string would show it.
    #[test]
    fn naming_a_stage_preserves_the_variant() {
        assert!(matches!(
            FetchError::Upstream("x".into()).stage("s"),
            FetchError::Upstream(_)
        ));
        assert!(matches!(
            FetchError::Unauthorized("x".into()).stage("s"),
            FetchError::Unauthorized(_)
        ));
        assert!(matches!(
            FetchError::Decode("x".into()).stage("s"),
            FetchError::Decode(_)
        ));
        // A bare status has no message to prefix and must come back untouched:
        // widening it to a string would lose the code auth reporting reads.
        assert!(matches!(
            FetchError::ProviderStatus(500, String::new()).stage("s"),
            FetchError::ProviderStatus(500, _)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookie_jar::Cookie;

    const SUBSCRIPTION_FIXTURE: &str = r#"{
      "rollingUsage": { "usagePercent": 42.5, "resetInSec": 7200 },
      "weeklyUsage": { "usagePercent": 10, "resetInSec": 86400 }
    }"#;

    const GO_HTML_FIXTURE: &str = r#"
    rollingUsage: { usagePercent: 5, resetInSec: 18000 },
    weeklyUsage: { usagePercent: 20, resetInSec: 500000 },
    monthlyUsage: { usagePercent: 55, resetInSec: 2000000 }
    "#;

    const SIGNED_OUT: &str = r#"{"error":"Please sign in to continue","login":true}"#;

    #[test]
    fn brace_less_block_with_a_multibyte_character_at_the_cap_does_not_panic() {
        // window_block falls back to a fixed BYTE budget when no closing brace is
        // found. The response carries user-chosen text (workspace and plan names),
        // so a multibyte character can straddle that cutoff; slicing at the raw
        // byte offset would panic, and a fetch panic is classified non-transient,
        // which would make a working provider read as absent rather than degraded.
        let mut text = String::from("rollingUsage");
        text.push_str(&"a".repeat(2500 - "rollingUsage".len() - 1));
        text.push('\u{e9}'); // straddles the 2500-byte fallback cap
        text.push_str("trailing");
        assert!(
            !text.contains('}'),
            "the fallback path requires a brace-less block"
        );

        let block = window_block(&text, "rollingUsage").expect("block is present");
        assert!(
            block.len() < 2500,
            "the cap must round back off the split character"
        );
    }

    #[test]
    fn parses_subscription_rolling_and_weekly() {
        let now = 1_700_000_000_i64;
        let usage = parse_windows(SUBSCRIPTION_FIXTURE, now, false).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 42.5);
        assert_eq!(primary.window_minutes, Some(300));
        assert_eq!(primary.resets_at, env::epoch_to_iso8601(now + 7200));
        let secondary = usage.secondary.unwrap();
        assert_eq!(secondary.used_percent, 10.0);
        assert_eq!(secondary.window_kind.as_deref(), Some("weekly"));
        assert_eq!(secondary.window_minutes, Some(10080));
        assert!(usage.tertiary.is_none());
    }

    #[test]
    fn parses_go_html_with_monthly() {
        let now = 1_700_000_000_i64;
        let usage = parse_windows(GO_HTML_FIXTURE, now, true).unwrap();
        assert!(usage.primary.is_some());
        assert!(usage.secondary.is_some());
        let tertiary = usage.tertiary.unwrap();
        assert_eq!(tertiary.used_percent, 55.0);
        assert_eq!(tertiary.window_kind.as_deref(), Some("monthly"));
        assert_eq!(tertiary.window_minutes, Some(43200));
    }

    /// A healthy payload must not be read as a sign-in page.
    ///
    /// This predicate is consulted *before* parsing, so unlike the other HTML
    /// providers here -- where it is a last resort after extraction has already
    /// failed -- a false positive costs a working provider its usage. It would
    /// report the credential as rejected, which asks someone to re-login a
    /// session that never expired.
    ///
    /// The needles are broad by necessity (`login` matches anywhere in the
    /// body), so this asserts the real fixtures against them: adding a needle
    /// that a healthy payload contains has to fail here rather than in
    /// production. The signed-out fixture is the control, so this cannot pass by
    /// a predicate that never matches anything.
    #[test]
    fn a_healthy_payload_is_not_mistaken_for_a_sign_in_page() {
        for (name, fixture) in [
            ("subscription", SUBSCRIPTION_FIXTURE),
            ("go html", GO_HTML_FIXTURE),
        ] {
            assert!(
                !looks_signed_out(fixture),
                "{name} fixture classified as signed out"
            );
            // Not vacuous: the fixture really is one this provider parses, so a
            // pass here is about the predicate and not about an inert string.
            assert!(
                parse_windows(fixture, 1_700_000_000, false).is_ok(),
                "{name} fixture must be parseable"
            );
        }

        assert!(
            looks_signed_out(SIGNED_OUT),
            "control: a real sign-in body must still be detected"
        );
    }

    #[test]
    fn signed_out_body_is_unauthorized() {
        assert!(matches!(
            parse_windows(SIGNED_OUT, 0, false),
            Err(FetchError::Unauthorized(_))
        ));
    }

    /// The console session cookie alone is a session, for both providers.
    ///
    /// A migrated workspace's cookie jar may carry ONLY `__Host-console_session`
    /// (CodexBar v0.64.1 `OpenCodeCookieImporter` accepts exactly this), so a jar
    /// holding nothing else must neither read as "no session cookie" nor be
    /// filtered out of the request header. The tracker-cookie arm is the control:
    /// an unrecognised cookie still counts as no session and stays off the wire.
    #[test]
    fn the_console_session_cookie_alone_is_a_session() {
        let jar = |pairs: &[(&str, &str)]| CookieJar {
            cookies: pairs
                .iter()
                .map(|(name, value)| Cookie {
                    name: (*name).to_string(),
                    value: (*value).to_string(),
                })
                .collect(),
        };

        let console_only = jar(&[("__Host-console_session", "synthetic")]);
        assert!(
            has_session_cookie(&console_only),
            "a migrated workspace may carry only the console session cookie"
        );
        let header = request_cookie_header(&console_only).expect("a session is present");
        assert!(header.contains("__Host-console_session=synthetic"));

        let with_tracker = jar(&[("_rdt_uuid", "tracker"), ("__Host-console_session", "s")]);
        let header = request_cookie_header(&with_tracker).expect("a session is present");
        assert!(
            !header.contains("tracker"),
            "the filter still keeps incidental cookies off the wire: {header}"
        );

        let tracker_only = jar(&[("_rdt_uuid", "tracker")]);
        assert!(
            !has_session_cookie(&tracker_only),
            "an unrecognised cookie is still no session"
        );
    }

    #[test]
    fn percent_without_reset_keeps_window() {
        let html = r#"{"rollingUsage":{"usagePercent":50},"weeklyUsage":{"usagePercent":10,"resetInSec":3600}}"#;
        let usage = parse_windows(html, 1_700_000_000, false).unwrap();
        let primary = usage.primary.expect("usage data should emit a window");
        assert_eq!(primary.used_percent, 50.0);
        assert_eq!(primary.resets_at, None);
        assert_eq!(usage.secondary.unwrap().used_percent, 10.0);
    }

    #[test]
    fn exhausted_percent_without_reset_is_kept() {
        let html = r#"{"rollingUsage":{"usagePercent":100}}"#;
        let primary = parse_windows(html, 1_700_000_000, false)
            .unwrap()
            .primary
            .expect("usage data should emit a window");
        assert_eq!(primary.used_percent, 100.0);
        assert_eq!(primary.resets_at, None);
    }

    #[test]
    fn nonfinite_percent_drops_that_window() {
        // A "NaN" string percent must never become a served value; the rolling
        // window is dropped while a well-formed weekly still emits.
        let json = r#"{"rollingUsage":{"usagePercent":"NaN"},
                       "weeklyUsage":{"usagePercent":10,"resetInSec":3600}}"#;
        let usage = parse_windows(json, 1_700_000_000, false).unwrap();
        assert!(usage.primary.is_none(), "NaN percent → no window");
        assert_eq!(usage.secondary.unwrap().used_percent, 10.0);
    }

    #[test]
    fn out_of_range_reset_omits_reset_without_dropping_window() {
        // An absurd resetAt ("1e308") is not a real timestamp; the window remains
        // available with no reset rather than receiving a fabricated timestamp.
        let json = r#"{"rollingUsage":{"usagePercent":50,"resetAt":1e308},
                       "weeklyUsage":{"usagePercent":10,"resetInSec":3600}}"#;
        let usage = parse_windows(json, 1_700_000_000, false).unwrap();
        let primary = usage.primary.expect("usage data should emit a window");
        assert_eq!(primary.used_percent, 50.0);
        assert_eq!(primary.resets_at, None);
        assert_eq!(usage.secondary.unwrap().used_percent, 10.0);
    }

    #[test]
    fn go_html_with_only_rolling_still_serves_primary() {
        // A response missing the weekly block must still serve the rolling/primary
        // window instead of dropping everything.
        let html = r#" rollingUsage: { usagePercent: 5, resetInSec: 18000 } "#;
        let usage = parse_windows(html, 1_700_000_000, false).unwrap();
        assert_eq!(usage.primary.unwrap().used_percent, 5.0);
        assert!(usage.secondary.is_none(), "no weekly block → no secondary");
    }

    #[test]
    fn request_cookie_header_filters_names() {
        let jar = CookieJar {
            cookies: vec![
                Cookie {
                    name: "auth".into(),
                    value: "tok".into(),
                },
                Cookie {
                    name: "other".into(),
                    value: "x".into(),
                },
            ],
        };
        assert_eq!(request_cookie_header(&jar).as_deref(), Some("auth=tok"));
    }

    #[test]
    fn parse_workspace_ids_from_serialized() {
        for text in [
            r#"id:"wrk_abc123xyz",name:"Main""#,
            r#"[{name:"fake, id:\"wrk_DISPLAY\"", id : "wrk_abc123xyz"}, {"id":"wrk_abc123xyz"}]"#,
        ] {
            assert_eq!(parse_workspace_ids(text), vec!["wrk_abc123xyz"]);
        }
        assert!(parse_workspace_ids(r#"{name:'Café, id:"wrk_DISPLAY"'}"#).is_empty());
        assert!(parse_workspace_ids(r#"["wrk_DISPLAY", {"name":"wrk_OTHER"}]"#).is_empty());
    }

    #[test]
    fn parse_workspace_ids_handles_multibyte_names() {
        // Workspace names are user-chosen and can contain any UTF-8.
        let text = "{\"name\":\"Café 中文 😀\",\"id\":\"wrk_abc123xyz\"}";
        let ids = parse_workspace_ids(text);
        assert_eq!(ids, vec!["wrk_abc123xyz"]);
    }

    #[test]
    fn computed_sub_one_percent_is_not_rescaled_to_exhausted() {
        // used=1, limit=100 -> a genuine 1% computed ratio. The fraction
        // heuristic must NOT touch the computed path, else 1.0 is misread as a
        // 0..1 fraction and rescaled to a false 100% (CodexBar v0.45.2 fix).
        // Half a percent likewise stays half a percent.
        for (limit, percent) in [(100, 1.0), (200, 0.5)] {
            let map = serde_json::json!({ "used": 1, "limit": limit })
                .as_object()
                .unwrap()
                .clone();
            assert_eq!(percent_from_map(&map), Some(percent), "1 of {limit}");
        }
    }

    #[test]
    fn direct_fraction_is_scaled_but_direct_percent_is_not() {
        // A direct percent field may be a 0..1 fraction (scaled to a percent) or
        // already a 0..100 percent (left alone). `percent` is a PERCENT_KEYS
        // entry that is not a used/limit key, so it routes through the direct
        // path and exercises the gated heuristic.
        let frac = serde_json::json!({ "percent": 0.5 })
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(percent_from_map(&frac), Some(50.0));
        let pct = serde_json::json!({ "percent": 50.0 })
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(percent_from_map(&pct), Some(50.0));
    }
}

/// The workspaces stage asks the console before it publishes "signed out".
///
/// Every test drives the provider's real `fetch_handle` against one loopback
/// server standing in for both the legacy server functions and the console, so
/// the assertion is on what the provider publishes, not on a helper.
#[cfg(test)]
mod console_check_tests {
    use super::*;
    use crate::opencodego::CONSOLE_WORKSPACES_PATH;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// The workspaces answer for a migrated account: HTTP 200 carrying a
    /// serialised 302 to the console login. The `$R[5]=["location",...]`,
    /// `status:302,statusText:"Found"` part is the live fragment captured
    /// 2026-09-23; the envelope around it is the server-function shape.
    const MIGRATED_WORKSPACES_BODY: &str = concat!(
        r#";0x000000f1;((self.$R=self.$R||{})["server-fn:18cb"]=[],"#,
        r#"($R=>$R[0]=new Response(null,{headers:$R[4]=new Headers($R[3]=[$R[5]="#,
        r#"["location","https://opencode.ai/console/login"]]),status:302,statusText:"Found"}))"#,
        r#"($R["server-fn:18cb"]))"#,
    );

    const WORKSPACES_BODY: &str = r#"[{"id":"wrk_TEST123","name":"Default"}]"#;
    const SUBSCRIPTION_BODY: &str = r#"{
      "rollingUsage": { "usagePercent": 42.5, "resetInSec": 7200 },
      "weeklyUsage": { "usagePercent": 10, "resetInSec": 86400 }
    }"#;

    // CodexBar v0.82.0 Tests/CodexBarTests/OpenCodeGoConsoleBalanceTests.swift,
    // billingStatus. Keep the unrelated available credit: it must never replace
    // a missing or malformed prepaid balance. No live Zen deposit was available.
    const BILLING_BODY: &str = concat!(
        r#"{"billingMode":"prepaid","mode":"pay-as-you-go","balanceMicroCents":"1234567890","#,
        r#""availableMicroCents":"9876543210","creditLimitMicroCents":null}"#,
    );

    /// Serve every request with `respond(path_and_query)`, recording each one.
    async fn serve(
        respond: impl Fn(&str) -> (u16, &'static str) + Send + Sync + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        serve_request(move |request| {
            let (status, body) = respond(request.split_whitespace().nth(1).unwrap_or("/"));
            (status, body.to_string())
        })
        .await
    }

    async fn serve_request(
        respond: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let request = crate::loopback::read_request(&mut stream).await;
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                recorded.lock().unwrap().push(path.clone());
                let (status, body) = respond(&request);
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                if stream.write_all(response.as_bytes()).await.is_err() {
                    return;
                }
            }
        });
        (format!("http://{address}"), requests)
    }

    /// A vault-backed provider pointed at the loopback server, and its handle.
    fn loopback_provider(base: &str) -> (OpenCodeProvider, CredentialHandle) {
        struct DepositedCookie;

        #[async_trait]
        impl CredentialSource for DepositedCookie {
            async fn get_scoped(
                &self,
                _credential_id: &str,
                _min_ttl_ms: u64,
            ) -> Result<
                crate::credential_source::VaultCredential,
                crate::credential_source::VaultGetError,
            > {
                Ok(crate::credential_source::VaultCredential {
                    person_id: None,
                    payload: b"auth=test; __Host-console_session=synthetic".to_vec(),
                    expires_at_ms: None,
                    record_version: 1,
                    account_id: None,
                    email: None,
                    org_name: None,
                    project_id: None,
                })
            }
        }

        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[("cookie:opencode.ai:test", "cookie")]);
        let mut provider =
            OpenCodeProvider::new_with_handle_loader(Some(Arc::new(DepositedCookie)), loader);
        provider.server_base = format!("{base}/_server");
        provider.console_origin = base.to_string();
        let handle = provider.handles().unwrap().into_iter().next().unwrap();
        (provider, handle)
    }

    /// The legacy workspaces call answers the migrated redirect, and the console
    /// answers `console_status` / `console_body`. Returns the published error and
    /// the paths the loopback saw.
    async fn signed_out_workspaces_with_console(
        console_status: u16,
        console_body: &'static str,
    ) -> (FetchError, Vec<String>) {
        let (base, requests) = serve(move |path| {
            if path == CONSOLE_WORKSPACES_PATH {
                return (console_status, console_body);
            }
            if path == "/console/api/billing/status" {
                return (200, r#"{"billingMode":"legacy","mode":"pay-as-you-go"}"#);
            }
            (200, MIGRATED_WORKSPACES_BODY)
        })
        .await;
        let (provider, handle) = loopback_provider(&base);
        let error = provider
            .fetch_handle(&handle)
            .await
            .usage
            .expect_err("a signed-out workspaces answer must fail the fetch");
        let seen = requests.lock().unwrap().clone();
        (error, seen)
    }

    #[tokio::test]
    async fn migrated_zen_refuses_ambiguous_workspaces_without_reading_billing() {
        let (error, seen) = signed_out_workspaces_with_console(
            200,
            r#"[{"id":"org_TEST123"},{"id":"wrk_TEST456"}]"#,
        )
        .await;
        assert!(
            matches!(&error, FetchError::Decode(message) if message.contains("ambiguous") && message.contains("2 workspaces")),
            "{error:?}"
        );
        assert!(seen.iter().any(|path| path == CONSOLE_WORKSPACES_PATH));
        assert!(!seen
            .iter()
            .any(|path| path == "/console/api/billing/status"));
    }

    /// A migrated account on a valid session, as observed live on 2026-09-23.
    ///
    /// The legacy call reads as signed out, the console lists a workspace on the
    /// same cookie, so the account is published as moved -- a decode failure,
    /// which does not tell anyone to sign in again.
    #[tokio::test]
    async fn a_migrated_account_the_console_accepts_is_not_an_expired_session() {
        assert!(
            looks_signed_out(MIGRATED_WORKSPACES_BODY),
            "the fixture must be one the legacy call reads as signed out"
        );
        let (error, seen) = signed_out_workspaces_with_console(200, WORKSPACES_BODY).await;

        assert_eq!(
            error.error_class(),
            "decode_failed",
            "a session the console accepts is not expired: {error}"
        );
        assert!(
            error.to_string().contains("moved to the OpenCode console"),
            "the message must name the console: {error}"
        );
        assert!(
            seen.iter().any(|path| path == CONSOLE_WORKSPACES_PATH),
            "the console must have been asked: {seen:?}"
        );
    }

    /// A console 401 confirms the expiry, so the verdict is unchanged.
    #[tokio::test]
    async fn a_console_401_keeps_the_expired_session_verdict() {
        let (error, seen) =
            signed_out_workspaces_with_console(401, r#"{"message":"Unauthorized"}"#).await;

        assert!(
            matches!(&error, FetchError::Unauthorized(m) if m.contains("workspace fetch")),
            "a real expiry must still read as one: {error:?}"
        );
        assert_eq!(error.error_class(), "credential_rejected");
        assert!(
            seen.iter().any(|path| path == CONSOLE_WORKSPACES_PATH),
            "the console must have been asked: {seen:?}"
        );
    }

    /// A console that cannot answer says nothing about the session, so the
    /// original verdict stands.
    #[tokio::test]
    async fn a_console_that_cannot_answer_keeps_the_expired_session_verdict() {
        let (error, seen) = signed_out_workspaces_with_console(503, "unavailable").await;

        assert!(
            matches!(&error, FetchError::Unauthorized(m) if m.contains("workspace fetch")),
            "an unanswered console must not change the verdict: {error:?}"
        );
        assert_eq!(error.error_class(), "credential_rejected");
        assert!(
            seen.iter().any(|path| path == CONSOLE_WORKSPACES_PATH),
            "the console must have been asked: {seen:?}"
        );
    }

    async fn migrated_billing(status: u16, body: String) -> (FetchAttempt, Vec<String>) {
        let (base, requests) = serve_request(move |request| {
            let path = request.split_whitespace().nth(1).unwrap();
            let headers = request.to_ascii_lowercase();
            assert!(headers.contains("cookie: auth=test; __host-console_session=synthetic\r\n"));
            match path {
                CONSOLE_WORKSPACES_PATH => {
                    assert!(!headers.contains("x-org-id:"));
                    // Org id fixture from v0.82.0 OpenCodeGoConsoleMigrationTests,
                    // `console organization IDs preserve workspace scope`.
                    (
                        200,
                        r#"[{"id":"org_TEST123"},{"id":"org_TEST123"}]"#.to_string(),
                    )
                }
                "/console/api/billing/status" => {
                    assert!(request.starts_with("GET "));
                    assert!(headers.contains("x-org-id: org_test123\r\n"));
                    assert!(headers.contains("accept: application/json\r\n"));
                    (status, body.clone())
                }
                _ => (200, MIGRATED_WORKSPACES_BODY.to_string()),
            }
        })
        .await;
        let (provider, handle) = loopback_provider(&base);
        let attempt = provider.fetch_handle(&handle).await;
        let seen = requests.lock().unwrap().clone();
        (attempt, seen)
    }

    #[tokio::test]
    async fn migrated_prepaid_payg_serves_only_a_reported_usd_pool() {
        let (attempt, seen) = migrated_billing(200, BILLING_BODY.to_string()).await;
        let usage = attempt.usage.expect("balance serves the migrated entry");
        assert_eq!(
            usage,
            Usage::default(),
            "money must not invent rate windows"
        );
        let pools = attempt.pools.expect("prepaid balance");
        assert_eq!(pools.len(), 1);
        let pool = &pools[0];
        assert_eq!(pool.funding, PoolFunding::Purchased);
        assert_eq!(pool.basis, PoolBasis::Reported);
        assert_eq!(
            pool.remaining,
            Some(Amount {
                minor: 1_234_567_890,
                exponent: 8,
                unit: "USD".to_string(),
            })
        );
        assert_eq!(pool.total, None);
        assert_eq!(pool.resets_at, None);
        assert_eq!(pool.expires_at, None);
        assert_eq!(pool.spendable, None);
        assert_eq!(pool.unlimited, None);
        assert_eq!(
            seen.len(),
            3,
            "reuse the org discovery, with no legacy retry: {seen:?}"
        );
        assert_eq!(
            seen[1..],
            [CONSOLE_WORKSPACES_PATH, "/console/api/billing/status"]
        );
    }

    #[tokio::test]
    async fn only_prepaid_payg_can_replace_the_moved_account_diagnosis() {
        let (original, _) = signed_out_workspaces_with_console(200, WORKSPACES_BODY).await;
        // Variants of CodexBar's billingStatus fixture, matching its unsupported
        // modes and invoiceable tests; even an attached balance cannot fund PAYG.
        for billing_mode in ["prepaid", "legacy", "seat", "credit", "future"] {
            for mode in ["pay-as-you-go", "invoiceable", "future"] {
                if billing_mode == "prepaid" && mode == "pay-as-you-go" {
                    continue;
                }
                let body = BILLING_BODY
                    .replace("prepaid", billing_mode)
                    .replace("pay-as-you-go", mode);
                let (attempt, _) = migrated_billing(200, body).await;
                assert!(
                    attempt.pools.is_none(),
                    "{billing_mode}/{mode} is not prepaid PAYG"
                );
                assert_eq!(attempt.usage.unwrap_err().to_string(), original.to_string());
            }
        }
    }

    #[tokio::test]
    async fn missing_balance_keeps_the_moved_account_diagnosis() {
        let (original, _) = signed_out_workspaces_with_console(200, WORKSPACES_BODY).await;
        let body = BILLING_BODY.replace(r#""balanceMicroCents":"1234567890","#, "");
        let (attempt, _) = migrated_billing(200, body).await;
        assert!(
            attempt.pools.is_none(),
            "available credit is not a prepaid balance"
        );
        assert_eq!(attempt.usage.unwrap_err().to_string(), original.to_string());
    }

    #[test]
    fn console_balance_keeps_exact_micro_cent_scaling() {
        // Zero/negative/fractional variants follow CodexBar's console balance
        // tests. The large integer exceeds f64's exact range, guarding our exact
        // money representation rather than repeating upstream's float arithmetic.
        for (raw, minor) in [
            ("0", 0),
            ("-125000000", -125_000_000),
            ("1234567890", 1_234_567_890),
            ("2786781005", 2_786_781_005),
            ("1", 1),
            ("9007199254740993", 9_007_199_254_740_993),
            ("-9223372036854775808", i64::MIN),
        ] {
            let body = BILLING_BODY.replace("1234567890", raw);
            let amount = parse_console_balance(&body)
                .unwrap()
                .unwrap()
                .remaining
                .unwrap();
            assert_eq!(
                amount,
                Amount {
                    minor,
                    exponent: 8,
                    unit: "USD".to_string()
                }
            );
        }
    }

    #[tokio::test]
    async fn invalid_console_balances_never_reject_an_accepted_session() {
        for raw in [
            "null",
            "true",
            "12",
            r#""NaN""#,
            r#""Infinity""#,
            r#""1e999""#,
            r#""1.5""#,
            r#""+1""#,
            r#"" 1""#,
            r#""""#,
            r#""9223372036854775808""#,
        ] {
            let body = BILLING_BODY.replace(r#""1234567890""#, raw);
            let (attempt, _) = migrated_billing(200, body).await;
            assert!(attempt.pools.is_none());
            let error = attempt.usage.unwrap_err();
            assert_eq!(error.error_class(), "decode_failed", "{raw}: {error}");
        }
        for body in ["invalid", "null", "<html>login</html>"] {
            let (attempt, _) = migrated_billing(200, body.to_string()).await;
            assert_eq!(attempt.usage.unwrap_err().error_class(), "decode_failed");
        }
    }

    #[tokio::test]
    async fn only_a_billing_401_rejects_the_console_session() {
        for (status, expected) in [
            (401, "credential_rejected"),
            (403, "upstream_failed"),
            (500, "upstream_failed"),
            (503, "upstream_failed"),
        ] {
            let (attempt, _) = migrated_billing(status, "unavailable".to_string()).await;
            assert!(attempt.pools.is_none());
            let error = attempt.usage.unwrap_err();
            assert_eq!(error.error_class(), expected, "{status}: {error}");
            assert!(error.to_string().contains("console billing status"));
        }
    }

    /// A working account never pays for the console check.
    #[tokio::test]
    async fn a_healthy_workspaces_answer_never_asks_the_console() {
        let (base, requests) = serve(|path| {
            if path.contains(SUBSCRIPTION_SERVER_ID) {
                return (200, SUBSCRIPTION_BODY);
            }
            if path.contains(WORKSPACES_SERVER_ID) {
                return (200, r#"id:"wrk_TEST123",name:"Default""#);
            }
            (500, "unexpected request")
        })
        .await;
        let (provider, handle) = loopback_provider(&base);

        let usage = provider
            .fetch_handle(&handle)
            .await
            .usage
            .expect("a healthy account must fetch");
        assert_eq!(usage.primary.expect("rolling window").used_percent, 42.5);

        let seen = requests.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "workspaces then subscription only: {seen:?}");
        assert!(
            !seen.iter().any(|path| path.starts_with("/console")),
            "a healthy account must not touch the console: {seen:?}"
        );
    }
}
