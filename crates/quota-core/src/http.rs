//! Shared HTTP helper for usage fetchers.
//!
//! Almost every window-bearing provider is "attach a credential header → GET (or
//! POST) one URL → decode JSON", with identical error mapping: 401/403 →
//! `Unauthorized`, any other non-2xx → `Upstream`, transport failure → `Upstream`.
//! Centralizing that here keeps each provider fetcher to its real work — auth
//! source + endpoint + window normalization — and keeps the error→FetchError
//! mapping uniform so silent-degrade behaves identically across providers.
//!
//! It deliberately returns the raw response BYTES rather than a decoded type: the
//! per-provider normalizer owns decoding (its own response shape), and keeping the
//! bytes makes those normalizers unit-testable against recorded real payloads
//! without going through this module.

use std::{future::Future, time::Duration};

use tokio::time::Instant;

use crate::provider::FetchError;
use crate::LOG_TAG;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Bound the full enrichment sequence so the fetch can still publish the usage it already read.
pub(crate) async fn optional_within_fetch<T>(
    started: Instant,
    task: impl Future<Output = T>,
) -> Option<T> {
    let now = Instant::now();
    let publish_by = started + (crate::refresh::FETCH_DEADLINE - Duration::from_secs(1));
    if now >= publish_by {
        return None;
    }
    let deadline = publish_by.min(now + Duration::from_secs(5));
    tokio::time::timeout_at(deadline, task).await.ok()
}

/// Safety bound, not a limit tuned to observed provider payloads. A 32 MiB quota
/// response is already implausibly large, so this leaves generous compatibility
/// headroom while keeping an untrusted response from growing memory without bound.
/// Crossing the bound is a provider contract violation and therefore `Decode`:
/// retrying it as a transient upstream failure would stale-serve indefinitely.
const MAX_RESPONSE_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Preserve far more than the 200 characters used in diagnostics while bounding
/// rejected-body draining. Normal short errors are still drained to EOF so their
/// connections remain reusable; only oversized errors forfeit pool reuse.
const ERROR_BODY_PREFIX_BYTES: usize = 8 * 1024;

/// Render a transport failure for the wire, without the request URL.
///
/// `reqwest::Error`'s `Display` appends ` for url (<the request URL>)`, so any
/// credential in that URL reaches the `error` string of a degraded entry, which
/// is published to consumers and stored by them. A query parameter is the
/// reachable case and prints verbatim; userinfo is not, because reqwest removes
/// it from the URL it retains.
///
/// The URL adds nothing a consumer can act on -- the entry already names the
/// provider -- and reqwest documents `without_url` for exactly this situation.
/// Stripping it here, at the one place transport errors become text, keeps the
/// property from depending on every provider keeping credentials out of its
/// URLs.
pub(crate) fn transport_error(error: reqwest::Error) -> FetchError {
    let stripped = error.without_url();
    // THE CAUSE IS ENTIRELY IN THE SOURCE CHAIN. `reqwest::Error`'s own Display
    // is "error sending request" for every transport failure there is, so the
    // published string could not separate a DNS failure from a refused
    // connection from a TLS fault -- all of which want different responses, and
    // none of which this module can distinguish for an operator otherwise.
    //
    // Measured 2026-09-19 against a live resolver:
    //
    //   today  error sending request
    //   chain  error sending request: client error (Connect): dns error: failed
    //          to lookup address information: nodename nor servname provided
    //   chain  error sending request: client error (Connect): tcp connect error:
    //          Connection refused (os error 61)
    //
    // SAFE BECAUSE THE URL IS NOT IN THE CHAIN, verified rather than assumed: a
    // request carrying a `?k=SECRET` query parameter produced neither the URL nor
    // the parameter at any depth. `without_url` removes it from the reqwest error
    // itself, and the sources beneath are transport-level errors that never held
    // the URL string. A hostname can appear at this depth and is not a secret --
    // every endpoint host this module dials is enumerated in
    // `scripts/endpoint-hosts.py`.
    //
    // Depth-bounded independently of `FetchError`'s 1 KiB Display cap, because a
    // cap truncates at the END and a pathological chain would push the useful
    // first cause out through the front.
    let mut parts = vec![stripped.to_string()];
    let mut source = std::error::Error::source(&stripped);
    while let Some(cause) = source {
        if parts.len() >= TRANSPORT_CAUSE_DEPTH {
            break;
        }
        parts.push(cause.to_string());
        source = cause.source();
    }
    FetchError::Unreachable(parts.join(": "))
}

/// How far to walk a transport error's source chain.
///
/// Four covers the observed shapes with one to spare: reqwest's own message, the
/// client-error layer, the connect layer, and the OS or resolver cause that is
/// the one worth reading.
const TRANSPORT_CAUSE_DEPTH: usize = 4;

fn body_too_large() -> FetchError {
    FetchError::Decode(format!(
        "HTTP response body exceeds {MAX_RESPONSE_BODY_BYTES}-byte safety limit"
    ))
}

async fn read_success_body(mut response: reqwest::Response) -> Result<Vec<u8>, FetchError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BODY_BYTES as u64)
    {
        return Err(body_too_large());
    }

    let capacity = response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
        .min(MAX_RESPONSE_BODY_BYTES);
    let mut body = Vec::with_capacity(capacity);
    while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
        if chunk.len() > MAX_RESPONSE_BODY_BYTES - body.len() {
            return Err(body_too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// How a non-2xx status reads, body or no body.
fn status_detail(status: u16, excerpt: &str) -> String {
    if excerpt.is_empty() {
        format!("HTTP {status} (no response body)")
    } else {
        format!("HTTP {status}: {excerpt}")
    }
}

/// Classify a rejected HTTP response using the same policy as `JsonRequest::send`.
/// Status-first callers can apply this after making their provider-specific retry
/// decision, without duplicating authentication classification or excerpt wording.
pub(crate) fn status_error(status: u16, body: &[u8]) -> FetchError {
    status_error_from_excerpt(status, &refusal_excerpt(body))
}

fn status_error_from_excerpt(status: u16, excerpt: &str) -> FetchError {
    let detail = status_detail(status, excerpt);
    match status {
        401 | 403 => FetchError::Unauthorized(detail),
        429 => FetchError::known(detail, crate::causes::KnownCause::ProviderAsksToWait(None)),
        _ => FetchError::Upstream(detail),
    }
}

pub(crate) fn refusal_excerpt(body: &[u8]) -> String {
    scrubbed_refusal_excerpt(body, [])
}

pub(crate) fn scrubbed_refusal_excerpt<'a>(
    body: &[u8],
    secrets: impl IntoIterator<Item = &'a str>,
) -> String {
    scrub_refusal(body, secrets)
        .trim()
        .chars()
        .take(ERROR_EXCERPT_CHARS)
        .collect()
}

/// Remove credentials before truncating, so the excerpt cannot end in a
/// partial token. Preserve surrounding punctuation and the provider's words.
fn scrub_refusal<'a>(body: &[u8], secrets: impl IntoIterator<Item = &'a str>) -> String {
    const REDACTED: &str = "[redacted]";
    let mut text = String::from_utf8_lossy(body).into_owned();
    for secret in secrets.into_iter().filter(|secret| !secret.is_empty()) {
        text = text.replace(secret, REDACTED);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    let mut after_bearer = false;
    while !rest.is_empty() {
        if after_bearer {
            let token = rest.trim_start_matches(char::is_whitespace);
            let len = token
                .find(|c: char| !c.is_ascii_alphanumeric() && !"-_.~+/=".contains(c))
                .unwrap_or(token.len());
            let word = token[..len].trim_end_matches('.');
            if token.len() != rest.len() && !word.is_empty() {
                out.push_str(&rest[..rest.len() - token.len()]);
                out.push_str(REDACTED);
                rest = &token[word.len()..];
                after_bearer = false;
                continue;
            }
        }
        let start = rest
            .find(|c: char| c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        let (prefix, tail) = rest.split_at(start);
        out.push_str(prefix);
        if tail.is_empty() {
            break;
        }
        let len = tail
            .find(|c: char| !c.is_ascii_alphanumeric() && !"-_.".contains(c))
            .unwrap_or(tail.len());
        let word = tail[..len].trim_end_matches('.');
        let key_len = word
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .unwrap_or(word.len());
        let key = ["sk-", "sess-"]
            .iter()
            .any(|prefix| key_len > prefix.len() && word.starts_with(prefix));
        if jwt_shaped(word) {
            out.push_str(REDACTED);
            rest = &tail[word.len()..];
        } else if key {
            out.push_str(REDACTED);
            rest = &tail[key_len..];
        } else {
            out.push_str(&tail[..len]);
            rest = &tail[len..];
        }
        after_bearer = word.eq_ignore_ascii_case("bearer") && word.len() == len;
    }
    out
}

fn jwt_shaped(word: &str) -> bool {
    let mut parts = word.split('.');
    // JWTs begin with a base64url JSON header, not just any dotted name.
    let Some(header) = parts.next().filter(|header| header.starts_with("eyJ")) else {
        return false;
    };
    fn base64url(part: &str) -> bool {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }
    base64url(header) && matches!(parts.clone().count(), 2 | 4) && parts.all(base64url)
}

/// Characters of an upstream refusal published for diagnosis.
///
/// Deliberately far below the 8 KiB drain: the drain exists for connection reuse,
/// this exists for a human reading one line. Sizing the wire field to the drain
/// would put kilobytes of someone else's markup into a status message.
const ERROR_EXCERPT_CHARS: usize = 200;

async fn read_error_body_prefix(mut response: reqwest::Response) -> Result<Vec<u8>, FetchError> {
    let capacity = response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
        .min(ERROR_BODY_PREFIX_BYTES);
    let mut body = Vec::with_capacity(capacity);
    while body.len() < ERROR_BODY_PREFIX_BYTES {
        let Some(chunk) = response.chunk().await.map_err(transport_error)? else {
            break;
        };
        let remaining = ERROR_BODY_PREFIX_BYTES - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        if chunk.len() > remaining {
            break;
        }
    }
    Ok(body)
}

/// Percent-encode form pairs into an `application/x-www-form-urlencoded` body.
fn encode_form(pairs: &[(&str, &str)]) -> String {
    fn enc(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char);
                }
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    }
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A header to attach to the request.
pub struct Header {
    pub name: &'static str,
    pub value: String,
}

/// A response exposing its status + headers alongside the body, for the few
/// providers whose window signal lives in RESPONSE HEADERS (e.g. `x-ratelimit-reset-*`)
/// rather than the JSON body. Most providers use [`JsonRequest::send`] (body only).
pub struct HttpResponse {
    pub status: u16,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The URL that finally answered, after any redirects.
    ///
    /// CARRIED BECAUSE REDIRECTS ARE FOLLOWED SILENTLY, and for a page-scraping
    /// provider that turns a moved login into a parse failure. A dead browser
    /// session gets 303'd to an auth host, the client follows it, and a perfectly
    /// valid sign-in page arrives with a 200 -- so the body is well-formed, the
    /// labels are missing, and the honest-looking verdict is `decode_failed`,
    /// which accuses this repository of a parser bug when the remedy is for a
    /// human to sign in again.
    ///
    /// That is not hypothetical: ollama moved its sign-in to `signin.ollama.com`
    /// and this module published `decode error: no usage windows in settings
    /// HTML` on a host whose only problem was an expired cookie (2026-09-05).
    ///
    /// IN-BAND, which is what makes it worth a field rather than a heuristic. The
    /// destination rides the same response as the body, so the two cannot
    /// disagree, and no markup grammar can be fooled by a page that happens to
    /// mention signing in. Every cookie-scrape provider has this hazard.
    pub final_url: String,
}

impl HttpResponse {
    /// Case-insensitive lookup of a response header value.
    pub fn header(&self, name: &str) -> Option<&str> {
        find_header(&self.headers, name)
    }

    /// The body, refusing a success response that carries nothing.
    ///
    /// Call this instead of reading [`Self::body`] directly wherever the body is
    /// about to be parsed. An empty body reaches a normalizer as unparseable and
    /// becomes [`FetchError::Decode`], which is non-transient -- so a flapping
    /// edge that answers `200` with nothing would replace a healthy cached
    /// window with a degraded entry, and the provider reads as dead rather than
    /// briefly unreachable. Reported as [`FetchError::Upstream`] instead, which
    /// keeps serving the last good window.
    ///
    /// [`JsonRequest::send`] applies this rule already. It cannot be applied
    /// inside [`JsonRequest::send_raw`], because that exists for callers whose
    /// status and body policy is their own -- one of them reads rate-limit
    /// headers off a `429` and never looks at the body, and would break if an
    /// empty one were refused. Hence a helper the body-reading callers opt into.
    pub fn body_for_parsing(&self) -> Result<&[u8], FetchError> {
        if (200..300).contains(&self.status) && self.body.is_empty() {
            return Err(FetchError::Upstream(format!(
                "HTTP {}: {EMPTY_BODY_MARKER}",
                self.status
            )));
        }
        Ok(&self.body)
    }
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Every response header as `(name, value)`, read before the body consumes the
/// response. A value that is not visible ASCII reads as empty.
fn response_headers(response: &reqwest::Response) -> Vec<(String, String)> {
    response
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

/// A failed status-first request, with the headers of the response that
/// refused it.
///
/// Exists because a refusal's headers can say when to ask again -- `retry-after`
/// on a 429 -- and the plain status-first helper drops them. `error` is exactly
/// what [`JsonRequest::send_provider_status_first`] would have returned, so a
/// caller that ignores the headers classifies the failure identically.
pub(crate) struct Refusal {
    pub error: FetchError,
    /// Response headers of a non-2xx answer. Empty when no response arrived
    /// (a transport failure) or when a 2xx failed the body checks.
    pub headers: Vec<(String, String)>,
}

impl Refusal {
    /// Case-insensitive lookup of a refusal's response header value.
    pub fn header(&self, name: &str) -> Option<&str> {
        find_header(&self.headers, name)
    }
}

/// Read a `retry-after` header value as seconds from `now`.
///
/// The header has two legal forms (RFC 9110 section 10.2.3): delta-seconds, or an
/// HTTP-date. A date converts to its distance from `now` in whole seconds,
/// truncated toward zero: negative once the date is a second or more in the past. A signed number is accepted here even though the RFC
/// allows only digits, so a negative value reaches the caller as negative and can
/// be rejected there as absurd, rather than vanishing as if the header were
/// absent. `None` for anything else.
///
/// Dates are read in the RFC 2822 shape, which covers the IMF-fixdate form every
/// current server sends (`Sun, 06 Nov 1994 08:49:37 GMT`); the two obsolete date
/// forms the RFC still lets a recipient accept are read as absent.
pub(crate) fn retry_after_seconds(value: &str, now: chrono::DateTime<chrono::Utc>) -> Option<i64> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<i64>() {
        return Some(seconds);
    }
    let at = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    Some(
        at.with_timezone(&chrono::Utc)
            .signed_duration_since(now)
            .num_seconds(),
    )
}

/// The wording [`Response::body_for_parsing`] uses for an empty success body.
///
/// Shared so a provider that must tell this case apart from other transport
/// failures can match on it rather than restating the phrase. One upstream
/// answers a dead credential with an empty 200 and is otherwise unable to
/// distinguish that from a flap, so it re-attributes this specific error when
/// the credential is independently known to be expired.
pub const EMPTY_BODY_MARKER: &str = "empty response body";

impl Header {
    pub fn new(name: &'static str, value: impl Into<String>) -> Self {
        Self {
            name,
            value: value.into(),
        }
    }

    /// `Authorization: Bearer <token>`.
    pub fn bearer(token: &str) -> Self {
        Self::new("Authorization", format!("Bearer {token}"))
    }
}

/// How long an idle connection may stay in the pool.
///
/// Must be BELOW `refresh::BASE_INTERVAL`, so a connection is never handed back
/// out across ticks. See [`provider_client`]. Fenced by test, because the two
/// numbers live in different modules and neither knows the other exists.
pub const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The HTTP client every provider should use.
///
/// WHY THIS EXISTS RATHER THAN `reqwest::Client::new()` AT EACH PROVIDER.
/// reqwest keeps an idle connection in its pool for 90 seconds by default
/// (verified at source, reqwest 0.12.28 `async_impl/client.rs`), and this module
/// re-fetches every unit every `BASE_INTERVAL` -- 60 seconds. SIXTY IS LESS THAN
/// NINETY, so a pooled connection is handed out again before it can ever age
/// out. It is never idle long enough to be evicted.
///
/// That is harmless until a connection DIES WITHOUT SAYING SO. Measured
/// 2026-08-19: the host entered sleep at 11:07:58 and the first fetch failure
/// landed at 11:08:14, sixteen seconds later. Every provider failed at once --
/// not because they share a client, but because every pool held sockets opened
/// before that sleep. The refresher then reused those dead sockets every 60
/// seconds for TEN HOURS, each attempt refreshing the very idle timer that
/// needed to expire for them to be discarded. A fresh process on the same host
/// fetched all 37 providers in twenty seconds; a restart cured it.
///
/// So the pool idle timeout must sit BELOW the refresh cadence. That trades
/// cross-tick connection reuse -- one TLS handshake per provider per minute,
/// which is nothing for a poller -- for the removal of a whole failure class.
/// Reuse WITHIN a tick is preserved, which is the reuse that matters: providers
/// making several calls per fetch make them seconds apart.
// The last resort below is a default client, allowed only here (see clippy.toml).
#[allow(clippy::disallowed_methods)]
pub fn provider_client() -> reqwest::Client {
    client_builder()
        .build()
        // A builder failure means the TLS backend could not initialise, which no
        // provider can do anything about. Falling back keeps the process serving
        // rather than turning every lane into a startup panic -- a bounded outage
        // that heals on restart beats a module that will not start.
        //
        // BUT THE FALLBACK IS NOT EQUIVALENT AND SAYS SO ON THE WAY PAST. It
        // drops the pool bound above, and that bound is not a tuning nicety: it
        // is the fix for a measured 10-hour blackout where host sleep severed
        // every socket, the 90s default idle timeout exceeded the 60s poll
        // interval, and each tick reused a dead connection before it could age
        // out. Silently degrading to that configuration would reintroduce the
        // outage with nothing on any surface naming the cause.
        //
        // This is the substituted-value class where the value is a BEHAVIOUR
        // rather than a datum: it does not travel on the wire, and it changes
        // what every later request does. So the line is the only evidence, and
        // it is worth more than the ceremony of returning a Result nobody can
        // act on -- every caller of this is a provider fetch that would have to
        // fail closed on a condition that heals only by restart.
        .unwrap_or_else(|error| {
            eprintln!(
                "{LOG_TAG} warning: the pooled HTTP client could not be built \
                     ({error}); falling back to an UNPOOLED client, which drops the \
                     {POOL_IDLE_TIMEOUT:?} idle bound that keeps sockets from \
                     outliving a host sleep. Restart to recover."
            );
            reqwest::Client::new()
        })
}

/// Configured proxy origins must never redirect a credential to another origin.
/// Fail closed if this policy cannot be installed, rather than using a default client.
pub(crate) fn provider_client_without_redirects() -> Result<reqwest::Client, FetchError> {
    client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(transport_error)
}

/// The settings every client that talks to a provider starts from: the pool bound
/// explained at [`provider_client`], a certificate check that also knows the
/// computer's own list, and the proxy that this computer uses.
///
/// Some antivirus programs and company networks open encrypted connections and sign
/// them again with a certificate that only the computer's list has. The built-in list
/// alone would refuse every provider there. It still decides first; the computer's list
/// is read only for an issuer it doesn't know (see the `cortexkit-tls` crate).
///
/// Other networks reach the internet only through a proxy. The variables come first,
/// then macOS's or Windows's settings; this computer and private addresses are always
/// reached directly. A proxy that fails is never gone around: the request fails.
// The one place that builds these settings, so the lint that sends every other site
// here is allowed here (see clippy.toml).
#[allow(clippy::disallowed_methods)]
pub(crate) fn client_builder() -> reqwest::ClientBuilder {
    static TLS: std::sync::OnceLock<Option<rustls::ClientConfig>> = std::sync::OnceLock::new();
    let tls = TLS.get_or_init(|| {
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        match cortexkit_tls::client_config(provider) {
            Ok(mut config) => {
                // What reqwest announces by itself in a build without HTTP/2.
                config.alpn_protocols = vec![b"http/1.1".to_vec()];
                Some(config)
            }
            Err(error) => {
                eprintln!(
                    "{} the computer's certificate list can't be used, so only the built-in \
                     one counts: {error}",
                    crate::LOG_TAG
                );
                None
            }
        }
    });
    let builder = reqwest::Client::builder()
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        // A peer that dies without sending a FIN is exactly what host sleep
        // leaves behind. Keepalive gives the kernel a way to notice, rather than
        // leaving detection entirely to the idle timeout.
        .tcp_keepalive(POOL_IDLE_TIMEOUT)
        // Asked for each new connection, so a change needs no restart. Setting it also
        // keeps reqwest from reading the variables by rules of its own.
        .proxy(reqwest::Proxy::custom(|url| {
            let (host, port) = (url.host_str()?, url.port_or_known_default()?);
            let proxy = cortexkit_tls::proxy::for_target(url.scheme(), host, port)?;
            Some(proxy.url())
        }));
    match tls {
        Some(config) => builder.use_preconfigured_tls(config.clone()),
        None => builder,
    }
}

/// Whether a provider's certificate was accepted only because of the computer's own
/// list: something on this computer or its network inspects encrypted connections.
pub fn connections_are_inspected() -> bool {
    cortexkit_tls::used_computer_list()
}

/// A small request spec the helper executes and maps to [`FetchError`].
pub struct JsonRequest {
    method: Method,
    url: String,
    headers: Vec<Header>,
    refusal_secrets: Vec<String>,
    timeout: Duration,
}

enum Method {
    Get,
    Post(Vec<u8>),
}

impl JsonRequest {
    /// A GET that accepts JSON.
    pub fn get(url: impl Into<String>) -> Self {
        Self::get_accepting(url, "application/json")
    }

    /// A GET with one explicit `Accept` header for a non-JSON endpoint.
    pub(crate) fn get_accepting(url: impl Into<String>, accept: &'static str) -> Self {
        Self {
            method: Method::Get,
            url: url.into(),
            headers: vec![Header::new("Accept", accept)],
            refusal_secrets: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// A POST with a JSON body.
    pub fn post_json(url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method: Method::Post(body),
            url: url.into(),
            headers: vec![
                Header::new("Accept", "application/json"),
                Header::new("Content-Type", "application/json"),
            ],
            refusal_secrets: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// A POST with NO default `Accept`/`Content-Type` headers, for non-JSON wire
    /// protocols (e.g. grok's gRPC-web, where the caller sets
    /// `application/grpc-web+proto` itself and a JSON `Accept` changes the server's
    /// response framing). The caller supplies all content headers via `.header(..)`.
    pub fn post(url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method: Method::Post(body),
            url: url.into(),
            headers: vec![],
            refusal_secrets: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// A POST with an `application/x-www-form-urlencoded` body (e.g. an OAuth2
    /// token refresh). `pairs` are percent-encoded into `k=v&k=v` form.
    pub fn post_form(url: impl Into<String>, pairs: &[(&str, &str)]) -> Self {
        let body = encode_form(pairs).into_bytes();
        Self {
            method: Method::Post(body),
            url: url.into(),
            headers: vec![
                Header::new("Accept", "application/json"),
                Header::new("Content-Type", "application/x-www-form-urlencoded"),
            ],
            refusal_secrets: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Attach `Authorization: Bearer <token>`.
    pub fn bearer(self, token: &str) -> Self {
        self.header(Header::bearer(token))
    }

    /// Attach an arbitrary header.
    pub fn header(mut self, header: Header) -> Self {
        self.headers.push(header);
        self
    }

    /// Keep provider-private values from the request body out of refusal text.
    pub(crate) fn redact_in_refusals(mut self, value: &str) -> Self {
        self.refusal_secrets.push(value.to_owned());
        self
    }

    fn refusal_secrets(&self) -> Vec<&str> {
        let mut secrets: Vec<_> = self.refusal_secrets.iter().map(String::as_str).collect();
        for header in &self.headers {
            let name = header.name.to_ascii_lowercase();
            let value = header.value.trim();
            match name.as_str() {
                "authorization" | "proxy-authorization" => {
                    secrets.push(
                        value
                            .split_once(' ')
                            .map_or(value, |(_, token)| token.trim()),
                    );
                }
                "cookie" => secrets.extend(
                    value
                        .split(';')
                        .filter_map(|pair| pair.split_once('=').map(|(_, value)| value.trim())),
                ),
                name if name.ends_with("api-key")
                    || name.ends_with("-token")
                    || name == "x-msh-session-id" =>
                {
                    secrets.push(value)
                }
                _ => {}
            }
        }
        secrets
    }

    /// Override the default 30s timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Execute the request and return the response body bytes on 2xx.
    ///
    /// Error mapping (uniform silent-degrade contract):
    /// - 401/403 → [`FetchError::Unauthorized`]
    /// - 429 → [`FetchError::Known`] with the old upstream error class
    /// - other non-2xx → [`FetchError::Upstream`] (with a short body excerpt)
    /// - transport/timeout → [`FetchError::Unreachable`]
    /// - 2xx with an empty body → [`FetchError::Upstream`] (see below)
    pub async fn send(self, client: &reqwest::Client) -> Result<Vec<u8>, FetchError> {
        // The empty-body rule is applied by `send_full`, which every classifying
        // helper routes through.
        Ok(self.send_full(client).await?.body)
    }

    /// Like [`send`](Self::send) but also returns the response status + headers
    /// (2xx only), for providers whose window lives in a header (e.g.
    /// `x-ratelimit-reset-*`). Same uniform error mapping as [`send`](Self::send).
    pub async fn send_full(self, client: &reqwest::Client) -> Result<HttpResponse, FetchError> {
        let raw = self.send_raw(client).await?;
        if raw.status == 429 {
            let now = chrono::Utc::now();
            let until = raw
                .header("retry-after")
                .and_then(|value| retry_after_seconds(value, now))
                .filter(|&seconds| {
                    u64::try_from(seconds).is_ok_and(|seconds| {
                        Duration::from_secs(seconds) <= crate::refresh::RETRY_AFTER_SANITY_LIMIT
                    })
                })
                .and_then(chrono::Duration::try_seconds)
                .and_then(|delay| now.checked_add_signed(delay))
                .and_then(crate::causes::unix_millis);
            return Err(FetchError::known(
                status_detail(429, &refusal_excerpt(&raw.body)),
                crate::causes::KnownCause::ProviderAsksToWait(until),
            ));
        }
        if !(200..300).contains(&raw.status) {
            return Err(status_error(raw.status, &raw.body));
        }
        raw.body_for_parsing()?;
        Ok(raw)
    }

    /// Vault requests retain the HTTP status even when a rejected response body is
    /// truncated. Successful bodies remain mandatory; rejected bodies are
    /// diagnostic-only and are consumed on a best-effort basis.
    pub(crate) async fn send_provider_status_first(
        self,
        client: &reqwest::Client,
        provider: &'static str,
    ) -> Result<HttpResponse, FetchError> {
        self.send_provider_status_first_keeping_headers(client, provider)
            .await
            .map_err(|refusal| refusal.error)
    }

    /// [`send_provider_status_first`](Self::send_provider_status_first), with the
    /// refusing response's headers kept beside the error. Same classification,
    /// same excerpt bound; only the headers are added.
    pub(crate) async fn send_provider_status_first_keeping_headers(
        self,
        client: &reqwest::Client,
        provider: &'static str,
    ) -> Result<HttpResponse, Refusal> {
        let refused = |error: FetchError| Refusal {
            error,
            headers: Vec::new(),
        };
        let mut builder = match &self.method {
            Method::Get => client.get(&self.url),
            Method::Post(body) => client.post(&self.url).body(body.clone()),
        }
        .timeout(self.timeout);
        for header in &self.headers {
            builder = builder.header(header.name, &header.value);
        }

        let response = builder
            .send()
            .await
            .map_err(|error| refused(transport_error(error)))?;
        let status = response.status().as_u16();
        let final_url = response.url().to_string();
        let headers = response_headers(&response);
        if !(200..300).contains(&status) {
            let body = match read_error_body_prefix(response).await {
                Ok(body) => scrubbed_refusal_excerpt(&body, self.refusal_secrets()),
                Err(_) => {
                    eprintln!(
                        "{LOG_TAG} warning: {provider} rejected-response body was incomplete status={status}"
                    );
                    String::new()
                }
            };
            return Err(Refusal {
                error: FetchError::ProviderStatus(status, body),
                headers,
            });
        }
        let body = read_success_body(response).await.map_err(refused)?;
        let response = HttpResponse {
            status,
            headers,
            body,
            final_url,
        };
        // Applied here as well as in `send_full`: this helper builds its own
        // response rather than routing through that one, so a rule added there
        // does not reach these callers. Every caller of this method parses the
        // body, so none of them wants an empty one.
        response.body_for_parsing().map_err(refused)?;
        Ok(response)
    }

    /// Execute the request and return the raw status + headers + body with NO
    /// status-based error mapping (only transport/timeout → `Upstream`). For the
    /// rare provider whose status semantics are bespoke — e.g. doubao must read
    /// rate-limit headers off BOTH 200 AND 429 — so it owns the status policy while
    /// still riding this shared transport instead of hand-rolling `reqwest`.
    /// Refusal bodies are scrubbed before callers can publish them.
    ///
    /// The empty-body rule that [`send`](Self::send) applies is **deliberately
    /// absent here**, because a caller reading rate-limit headers off a `429`
    /// never looks at the body and would break if an empty one were refused. A
    /// caller that does parse the body should ask for the check explicitly via
    /// [`HttpResponse::body_for_parsing`], which carries the full reasoning.
    /// Skipping it silently is how a flapping endpoint comes to read as dead.
    pub async fn send_raw(self, client: &reqwest::Client) -> Result<HttpResponse, FetchError> {
        self.send_raw_selecting_body(client, |_| true).await
    }

    /// Like `send_raw`, but skip the body on statuses the caller does not parse.
    /// A missing or truncated body then cannot hide the response status or headers.
    pub(crate) async fn send_raw_selecting_body(
        self,
        client: &reqwest::Client,
        read_body: impl FnOnce(u16) -> bool,
    ) -> Result<HttpResponse, FetchError> {
        let mut builder = match &self.method {
            Method::Get => client.get(&self.url),
            Method::Post(body) => client.post(&self.url).body(body.clone()),
        }
        .timeout(self.timeout);
        for header in &self.headers {
            builder = builder.header(header.name, &header.value);
        }

        let response = builder.send().await.map_err(transport_error)?;
        let status = response.status().as_u16();
        let final_url = response.url().to_string();
        let headers = response_headers(&response);
        let body = if !read_body(status) {
            Vec::new()
        } else if (200..300).contains(&status) {
            read_success_body(response).await?
        } else {
            let body = read_error_body_prefix(response).await?;
            scrub_refusal(&body, self.refusal_secrets()).into_bytes()
        };

        Ok(HttpResponse {
            status,
            headers,
            body,
            final_url,
        })
    }
}

#[cfg(test)]
mod tests {
    // Test clients live for one test, so the pool bound in clippy.toml's
    // client rule does not apply to them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn read_request(stream: &mut tokio::net::TcpStream) {
        let mut request = Vec::new();
        loop {
            let mut chunk = [0; 1024];
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "client closed before completing its request");
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                return;
            }
        }
    }

    async fn serve_fixed(status: u16, body: Vec<u8>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            let headers = format!(
                "HTTP/1.1 {status} Test\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(headers.as_bytes()).await.unwrap();
            let _ = stream.write_all(&body).await;
        });
        (format!("http://{address}/response"), server)
    }

    #[tokio::test]
    async fn normal_success_body_is_returned_byte_for_byte() {
        let expected = vec![0, 1, b'{', b'}', b'\n', 0xff];
        let (url, server) = serve_fixed(200, expected.clone()).await;

        let actual = JsonRequest::get(url)
            .send(&reqwest::Client::new())
            .await
            .unwrap();

        assert_eq!(actual, expected);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn empty_success_body_is_transient_so_a_flap_keeps_the_cached_window() {
        // An edge that returns 200 with nothing is flapping, not answering. Every
        // normalizer would fail to parse an empty body and report Decode, which
        // `refresh::classify` treats as non-transient and which therefore replaces
        // the last healthy window with a degraded entry. Classifying it Upstream
        // here is what keeps a flapping provider readable instead of dead.
        let (url, server) = serve_fixed(200, Vec::new()).await;

        let error = JsonRequest::get(url)
            .send(&reqwest::Client::new())
            .await
            .expect_err("an empty success body must not be handed to a normalizer");

        assert!(
            matches!(error, FetchError::Upstream(_)),
            "an empty 2xx must be Upstream, got {error:?}"
        );
        assert_eq!(
            crate::refresh::classify(&error),
            crate::refresh::FetchClass::Transient,
            "an empty 2xx must be transient so the refresher keeps serving the last healthy window"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn raw_send_returns_an_empty_success_body_unclassified() {
        // `send_raw` is the escape hatch for callers whose status/body policy is
        // bespoke, so it must not apply the empty-body rule: a caller reading a
        // header off a body-less response is entitled to that response.
        let (url, server) = serve_fixed(200, Vec::new()).await;

        let response = JsonRequest::get(url)
            .send_raw(&reqwest::Client::new())
            .await
            .expect("send_raw must not classify an empty body");

        assert_eq!(response.status, 200);
        assert!(response.body.is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn declared_oversized_success_is_rejected_before_body_read() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let declared_length = MAX_RESPONSE_BODY_BYTES + 1;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            let headers = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {declared_length}\r\nconnection: close\r\n\r\n"
            );
            stream.write_all(headers.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });

        let result = JsonRequest::get(format!("http://{address}/oversized"))
            .timeout(Duration::from_millis(200))
            .send(&reqwest::Client::new())
            .await;
        server.abort();

        match result {
            Err(FetchError::Decode(message)) => assert_eq!(
                message,
                format!("HTTP response body exceeds {MAX_RESPONSE_BODY_BYTES}-byte safety limit")
            ),
            Err(other) => panic!("expected Decode, got {other:?}"),
            Ok(_) => panic!("oversized declared body unexpectedly succeeded"),
        }
    }

    #[tokio::test]
    async fn chunked_oversized_success_is_rejected_while_streaming() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                )
                .await
                .unwrap();

            let chunk = vec![b'x'; 64 * 1024];
            let mut remaining = MAX_RESPONSE_BODY_BYTES + 1;
            while remaining > 0 {
                let length = remaining.min(chunk.len());
                let frame = format!("{length:X}\r\n");
                if stream.write_all(frame.as_bytes()).await.is_err()
                    || stream.write_all(&chunk[..length]).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
                remaining -= length;
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        });

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            JsonRequest::get(format!("http://{address}/chunked")).send(&reqwest::Client::new()),
        )
        .await
        .expect("oversized chunked response should be rejected promptly");

        assert!(
            matches!(result, Err(FetchError::Decode(_))),
            "expected Decode, got {result:?}"
        );
        server.await.unwrap();
    }

    /// A refusal carries the upstream's own words, not just its number.
    ///
    /// 401/403 used to be the ONE non-2xx class stripped of its body, which was
    /// exactly backwards: every status whose remedy is "wait" carried 200
    /// characters of explanation, and the status whose remedy is an OPERATOR
    /// ACTION carried `HTTP 403`.
    ///
    /// A 403 is not reliably an auth verdict, and both known counterexamples cost
    /// someone real time. The former `gemini` provider got 403 because Google sunset
    /// Code Assist for individual accounts -- re-authenticating cannot fix it --
    /// and upstream CodexBar found claude.ai answering 403 for a Cloudflare
    /// challenge, where the remedy is a network change. Neither is distinguishable
    /// from an expired session by the status alone, and the wire published nothing
    /// else.
    ///
    /// The class deliberately stays `Unauthorized`: a challenge-versus-expiry
    /// predicate would be a guess about pages nobody here has observed, and
    /// carrying the evidence lets a reader decide without one.
    #[tokio::test]
    async fn an_auth_refusal_carries_its_body_so_a_challenge_is_distinguishable() {
        let body = b"<html><title>Just a moment...</title>cf-challenge</html>".to_vec();
        let (url, server) = serve_fixed(403, body).await;

        let error = JsonRequest::get(url)
            .send(&reqwest::Client::new())
            .await
            .unwrap_err();

        match error {
            FetchError::Unauthorized(message) => {
                assert!(
                    message.contains("cf-challenge"),
                    "the upstream's own words are what separate a challenge from an \
                     expired session; got {message:?}"
                );
                assert!(
                    message.contains("HTTP 403"),
                    "the status is still stated: got {message:?}"
                );
            }
            other => panic!("a 403 must stay an auth refusal, not become {other:?}"),
        }
        server.await.unwrap();
    }

    /// An empty refusal body says so rather than reading as unexamined.
    ///
    /// The pair to the test above, and the reason the message is not just a bare
    /// status: "the upstream sent nothing" and "nobody looked" are different facts,
    /// and a reader who has learned that a 403 usually explains itself needs to see
    /// which one this was.
    #[tokio::test]
    async fn an_empty_auth_refusal_states_that_the_body_was_empty() {
        let (url, server) = serve_fixed(401, Vec::new()).await;

        let error = JsonRequest::get(url)
            .send(&reqwest::Client::new())
            .await
            .unwrap_err();

        assert!(
            matches!(&error, FetchError::Unauthorized(m) if m == "HTTP 401 (no response body)"),
            "an absent body is a stated fact, not a blank: got {error:?}"
        );
        server.await.unwrap();
    }

    /// An empty non-auth body says so, exactly as an empty auth body does.
    ///
    /// The two non-2xx branches rendered this differently: the auth branch said
    /// "no response body" and its sibling said `HTTP 503: ` — a trailing colon
    /// introducing nothing, which reads as a truncated excerpt rather than as an
    /// upstream that sent nothing.
    ///
    /// WITNESSED RATHER THAN REVIEWED. No provider on this host answers non-2xx
    /// with an empty body, so the live wire had never produced the string; it took
    /// a loopback harness returning a bare 503 to show it. Both branches are
    /// A transport failure names its cause, and does not name the URL.
    ///
    /// `reqwest::Error`'s own Display is "error sending request" for EVERY
    /// transport failure, so a published entry could not separate a DNS failure
    /// from a refused connection. Both arms matter and they fail differently: no
    /// chain leaves an operator with nothing to act on, and a chain that carried
    /// the request URL would publish any credential in its query string.
    ///
    /// Uses a real client against an unroutable address rather than a constructed
    /// error, because `reqwest::Error` cannot be built by hand -- which is the
    /// same reason this path had no test before.
    #[tokio::test]
    async fn a_transport_failure_names_its_cause_without_the_url() {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .expect("client");
        // Port 9 is discard; nothing listens on loopback there.
        let error = client
            .get("http://127.0.0.1:9/v1?token=SHOULD_NOT_APPEAR")
            .send()
            .await
            .expect_err("a connection to a closed port must fail");

        let FetchError::Unreachable(message) = transport_error(error) else {
            panic!("a transport failure is transient, not a verdict on the credential");
        };

        assert!(
            message.contains("tcp connect error") || message.contains("Connection refused"),
            "the cause lives in the source chain and must reach the wire: {message:?}"
        );
        assert!(
            !message.contains("SHOULD_NOT_APPEAR"),
            "a query-string credential must never be published: {message:?}"
        );
        assert!(
            !message.contains("127.0.0.1:9"),
            "the request URL is stripped, and the chain must not reintroduce it: \
             {message:?}"
        );
    }

    /// asserted here so the next edit to either cannot re-split them.
    #[test]
    fn an_empty_body_reads_the_same_on_both_non_2xx_branches() {
        assert_eq!(
            status_detail(503, ""),
            "HTTP 503 (no response body)",
            "an upstream that sent nothing must say so, not trail a colon"
        );
        assert_eq!(
            status_detail(401, ""),
            "HTTP 401 (no response body)",
            "the auth branch's wording is the one being shared, unchanged"
        );
        assert_eq!(
            status_detail(503, "upstream is draining"),
            "HTTP 503: upstream is draining",
            "a body that exists is still echoed for diagnosis"
        );
    }

    #[test]
    fn refusal_excerpts_remove_credentials_before_bounding_the_text() {
        let body = b"Denied: opaque-test-value; Bearer _other-token; key=sk-example, sess-example; jwt=eyJhbGciOiJIUzI1NiJ9.e30.c2ln. Please sign in.";
        assert_eq!(
            scrubbed_refusal_excerpt(body, ["opaque-test-value"]),
            "Denied: [redacted]; Bearer [redacted]; key=[redacted], [redacted]; jwt=[redacted]. Please sign in."
        );
        let body = format!("{}opaque-test-value", "x".repeat(195));
        assert_eq!(
            scrubbed_refusal_excerpt(body.as_bytes(), ["opaque-test-value"]),
            format!("{}[reda", "x".repeat(195))
        );
    }

    #[tokio::test]
    async fn non_success_excerpt_is_unchanged_when_drain_is_bounded() {
        let mut body = "é".repeat(250).into_bytes();
        body.resize(ERROR_BODY_PREFIX_BYTES * 2, b'x');
        let (url, server) = serve_fixed(500, body).await;

        let result = JsonRequest::get(url).send(&reqwest::Client::new()).await;

        match result {
            Err(FetchError::Upstream(message)) => {
                assert_eq!(message, format!("HTTP 500: {}", "é".repeat(200)));
            }
            Err(other) => panic!("expected Upstream, got {other:?}"),
            Ok(_) => panic!("non-success response unexpectedly succeeded"),
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn small_error_body_is_drained_for_connection_reuse() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 500 Error\r\ncontent-length: 4\r\n\r\noops")
                .await
                .unwrap();
            read_request(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await
                .unwrap();
        });

        let client = reqwest::Client::new();
        let first = JsonRequest::get(format!("http://{address}/first"))
            .send(&client)
            .await;
        assert!(matches!(first, Err(FetchError::Upstream(_))));

        let second = tokio::time::timeout(
            Duration::from_secs(1),
            JsonRequest::get(format!("http://{address}/second")).send(&client),
        )
        .await
        .expect("fully drained error body should leave the connection reusable")
        .unwrap();
        assert_eq!(second, b"ok");
        server.await.unwrap();
    }

    /// A refusal carries the upstream's own words, and says so when it has none.
    ///
    /// THE CODE ALONE IS NOT A VERDICT: a 403 is a challenge, an entitlement
    /// withdrawal, an account suspension or an expired session, and only the
    /// body separates them. This path already read the body to drain the
    /// connection and then discarded it, so the diagnosis was thrown away at the
    /// one point it existed -- a `claude` account went dark on `provider
    /// returned HTTP 403` while its credential record was active with hours of
    /// access left, and nothing on the wire could say why.
    ///
    /// The empty case is asserted beside it because the two must stay
    /// distinguishable: an upstream that said nothing reads as `(no response
    /// body)`, never as a missing field that could equally mean nobody looked.
    #[tokio::test]
    async fn a_refusal_carries_the_upstream_words_and_names_their_absence() {
        let (url, server) = serve_fixed(403, b"{\"error\":\"account suspended\"}".to_vec()).await;
        let spoken = JsonRequest::get(url)
            .send_provider_status_first(&reqwest::Client::new(), "test")
            .await;
        match spoken {
            Err(error @ FetchError::ProviderStatus(403, _)) => {
                let rendered = error.to_string();
                assert!(
                    rendered.contains("account suspended"),
                    "the refusal must publish what the upstream said: {rendered}"
                );
            }
            Err(other) => panic!("expected ProviderStatus(403, ..), got {other:?}"),
            Ok(_) => panic!("a 403 must not be reported as success"),
        }
        server.await.unwrap();

        // Bounded to the same 200 characters as every other non-2xx path.
        // The drain reads up to 8 KiB, so without an excerpt here the same
        // class of data would ship under two different bounds -- and the
        // later backstops would have hidden the divergence rather than
        // preventing it. The 429 row is longer than the drain itself, so the
        // status mapping must also survive a body the drain cuts short.
        for (status, length) in [
            (403, ERROR_BODY_PREFIX_BYTES),
            (429, ERROR_BODY_PREFIX_BYTES * 2),
        ] {
            let (url, server) = serve_fixed(status, vec![b'x'; length]).await;
            let long = JsonRequest::get(url)
                .send_provider_status_first(&reqwest::Client::new(), "test")
                .await;
            match long {
                Err(FetchError::ProviderStatus(code, body)) if code == status => {
                    assert_eq!(
                        body.chars().count(),
                        200,
                        "the excerpt must match the bound every other refusal uses"
                    );
                }
                Err(other) => panic!("expected ProviderStatus({status}, ..), got {other:?}"),
                Ok(_) => panic!("a {status} must not be reported as success"),
            }
            server.await.unwrap();
        }

        let (url, server) = serve_fixed(403, Vec::new()).await;
        let silent = JsonRequest::get(url)
            .send_provider_status_first(&reqwest::Client::new(), "test")
            .await;
        match silent {
            Err(error @ FetchError::ProviderStatus(403, _)) => {
                assert_eq!(
                    error.to_string(),
                    "provider returned HTTP 403 (no response body)",
                    "an upstream that said nothing must say so, not go quiet"
                );
            }
            Err(other) => panic!("expected ProviderStatus(403, ..), got {other:?}"),
            Ok(_) => panic!("a 403 must not be reported as success"),
        }
        server.await.unwrap();
    }

    /// One excerpt rule, and the order within it is load-bearing.
    ///
    /// There were three copies before this helper existed, and they had already
    /// drifted: two took 200 characters and then asked whether the result was
    /// blank, the third trimmed first. On a body with leading whitespace those
    /// answer differently -- take-then-trim spends the budget on the padding and
    /// can report a real message as absent, which is the direction that costs a
    /// reader the diagnosis.
    ///
    /// Nothing was broken enough to notice. That is what a drifted copy looks like
    /// before it starts mattering.
    #[test]
    fn one_excerpt_rule_trims_before_it_counts() {
        let padded = format!("{}{}", " ".repeat(220), r#"{"error":"suspended"}"#);
        let excerpt = refusal_excerpt(padded.as_bytes());
        assert!(
            excerpt.starts_with(r#"{"error""#),
            "padding must not consume the budget: {excerpt:?}"
        );

        // The bound still applies to the content itself.
        let long = refusal_excerpt(&vec![b'x'; 8 * 1024]);
        assert_eq!(long.chars().count(), ERROR_EXCERPT_CHARS);

        // A body that is only whitespace is empty, so callers render it as
        // "no response body" -- the upstream said nothing of substance.
        assert!(refusal_excerpt(b"   \n\t ").is_empty());
    }

    /// A refusal keeps the response headers that say when to ask again, beside
    /// the same error the plain status-first helper returns.
    #[tokio::test]
    async fn a_refusal_keeps_its_response_headers_beside_the_unchanged_error() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            let body = "slow down";
            let response = format!(
                "HTTP/1.1 429 Too Many Requests\r\nretry-after: 600\r\n\
                 Anthropic-RateLimit-Unified-Status: rejected\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });

        let Err(refusal) = JsonRequest::get(format!("http://{address}/response"))
            .send_provider_status_first_keeping_headers(&reqwest::Client::new(), "test")
            .await
        else {
            panic!("a 429 must be a refusal");
        };
        assert!(
            matches!(&refusal.error, FetchError::ProviderStatus(429, body) if body == "slow down"),
            "{:?}",
            refusal.error
        );
        assert_eq!(refusal.header("Retry-After"), Some("600"));
        assert_eq!(
            refusal.header("anthropic-ratelimit-unified-status"),
            Some("rejected")
        );
        server.await.unwrap();
    }

    #[test]
    fn retry_after_reads_delta_seconds_and_http_dates() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-10-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(retry_after_seconds("600", now), Some(600));
        assert_eq!(retry_after_seconds(" 0 ", now), Some(0));
        // Passed through signed, so the scheduler can reject it as absurd.
        assert_eq!(retry_after_seconds("-5", now), Some(-5));
        assert_eq!(
            retry_after_seconds("Thu, 01 Oct 2026 12:10:00 GMT", now),
            Some(600)
        );
        // A date already in the past reads as negative, not as zero.
        assert_eq!(
            retry_after_seconds("Thu, 01 Oct 2026 11:59:00 GMT", now),
            Some(-60)
        );
        assert_eq!(retry_after_seconds("soon", now), None);
        assert_eq!(retry_after_seconds("", now), None);
    }

    /// The `error` text of a degraded entry is published to consumers, so a
    /// transport failure must not carry the request URL into it: a credential
    /// in a query parameter prints verbatim there.
    ///
    /// The request here cannot connect, which is the failure that produces a
    /// transport error with a URL attached. The userinfo assertion is a
    /// belt-and-braces check -- reqwest strips userinfo from the URL it keeps,
    /// so that half is already unreachable today.
    /// A success response carrying no body is a flap, not a parse failure.
    ///
    /// `send_raw` deliberately classifies nothing, so its callers each decide
    /// what a status and body mean. Left alone, an empty body reaches a
    /// normalizer, fails to parse, and becomes `Decode` -- non-transient, which
    /// discards a healthy cached window and reports the provider as dead. The
    /// classification here is the whole point of the helper, so it is asserted
    /// rather than just the error.
    #[test]
    fn an_empty_success_body_is_transient_when_it_is_about_to_be_parsed() {
        let response = HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
            final_url: String::new(),
        };

        let error = response
            .body_for_parsing()
            .expect_err("an empty success body must not reach a parser");
        assert!(matches!(error, FetchError::Upstream(_)), "{error:?}");
        assert_eq!(
            crate::refresh::classify(&error),
            crate::refresh::FetchClass::Transient,
            "an empty body must keep the cached window, not degrade the slot"
        );

        // Not vacuous: a body that is present is returned untouched, so the
        // helper cannot pass by refusing everything.
        let ok = HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: b"{}".to_vec(),
            final_url: String::new(),
        };
        assert_eq!(ok.body_for_parsing().unwrap(), b"{}");
    }

    /// The refusal is scoped to success responses.
    ///
    /// A caller reaches this only after its own status mapping has run, so an
    /// empty body on a non-success status has already been accounted for -- and
    /// refusing it here would overwrite that caller's more specific error with a
    /// generic transport one.
    #[test]
    fn an_empty_body_on_a_non_success_status_is_left_to_the_caller() {
        let response = HttpResponse {
            status: 503,
            headers: Vec::new(),
            body: Vec::new(),
            final_url: String::new(),
        };

        assert_eq!(response.body_for_parsing().unwrap(), b"");
    }

    /// Every send helper is either fenced by the agreement test above or named
    /// here as deliberately exempt.
    ///
    /// The agreement test drives a HARDCODED pair. That is the weakest kind of
    /// population guard -- it stays correct only while nobody adds a fifth helper,
    /// and a helper added without joining the list is invisible in a green suite.
    /// Derived from the source instead, so a new one must be classified on purpose.
    ///
    /// THE SCAN IS VISIBILITY-AGNOSTIC ON PURPOSE. A hand grep for `pub async fn
    /// send` missed `send_provider_status_first` entirely, because it is
    /// `pub(crate)` -- the enumeration under-reported by one and looked complete,
    /// which is the exact failure this test exists to prevent one level up.
    #[test]
    fn every_send_helper_is_fenced_or_deliberately_exempt() {
        // Through the shared boundary rule rather than a cut at the first
        // `#[cfg(test)]`, which can sit on a production item and hide every
        // helper defined after it.
        let production = crate::tests::production_body(include_str!("http.rs"));
        let production = production.as_str();

        let mut found: Vec<String> = Vec::new();
        for (index, _) in production.match_indices("async fn send") {
            let rest = &production[index + "async fn ".len()..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !found.contains(&name) {
                found.push(name);
            }
        }
        found.sort();

        // `send` delegates to `send_full`, so it inherits every rule rather than
        // restating one. `send_raw` applies NO classification by design -- it is
        // the escape hatch for providers whose status policy is bespoke (doubao
        // reads rate-limit headers off a 429). Its body-selecting variant also
        // allows callers to use only headers, even on success. Neither applies
        // the empty-body rule, so both are exempt from that agreement test.
        let exempt = ["send", "send_raw", "send_raw_selecting_body"];
        // Driven together by `every_classifying_helper_treats_an_empty_success_body_alike`.
        let fenced = [
            "send_full",
            "send_provider_status_first",
            "send_provider_status_first_keeping_headers",
        ];

        let unclassified: Vec<&String> = found
            .iter()
            .filter(|name| !exempt.contains(&name.as_str()) && !fenced.contains(&name.as_str()))
            .collect();
        assert!(
            unclassified.is_empty(),
            "send helper(s) {unclassified:?} are neither fenced by the agreement \
             test nor named exempt -- decide which, rather than leaving a rule that \
             applies to some callers and not others"
        );
        assert_eq!(
            found.len(),
            exempt.len() + fenced.len(),
            "the helper population changed: found {found:?}"
        );
    }

    /// Every helper that classifies a response applies the empty-body rule.
    ///
    /// Two of them build a response themselves rather than routing through one
    /// point, so a rule added to either does not reach the other's callers. This
    /// drives both against the same server and asserts the same classification,
    /// so the pair cannot drift apart.
    ///
    /// The pairing matters concretely: the banked-reset credit request chooses
    /// its helper by whether a vault credential is in play, so without this the
    /// same request would treat an empty body as a transient flap on one lane
    /// and as a degrading parse failure on the other.
    #[tokio::test]
    async fn every_classifying_helper_treats_an_empty_success_body_alike() {
        for label in [
            "send_full",
            "send_provider_status_first",
            "send_provider_status_first_keeping_headers",
        ] {
            let (url, server) = serve_fixed(200, Vec::new()).await;
            let request = JsonRequest::get(url);
            let client = reqwest::Client::new();

            let outcome = match label {
                "send_full" => request.send_full(&client).await.err(),
                "send_provider_status_first" => request
                    .send_provider_status_first(&client, "test")
                    .await
                    .err(),
                _ => request
                    .send_provider_status_first_keeping_headers(&client, "test")
                    .await
                    .err()
                    .map(|refusal| refusal.error),
            };
            let Some(error) = outcome else {
                panic!("{label} accepted an empty success body");
            };

            assert!(
                matches!(error, FetchError::Upstream(_)),
                "{label}: {error:?}"
            );
            assert_eq!(
                crate::refresh::classify(&error),
                crate::refresh::FetchClass::Transient,
                "{label} would degrade the slot instead of keeping the cached window"
            );
            server.await.unwrap();
        }
    }

    /// A body that is present still reaches the caller through both helpers, so
    /// the rule above cannot pass by refusing everything.
    #[tokio::test]
    async fn every_classifying_helper_returns_a_present_body() {
        for label in [
            "send_full",
            "send_provider_status_first",
            "send_provider_status_first_keeping_headers",
        ] {
            let (url, server) = serve_fixed(200, b"{}".to_vec()).await;
            let request = JsonRequest::get(url);
            let client = reqwest::Client::new();

            let response = match label {
                "send_full" => request.send_full(&client).await,
                "send_provider_status_first" => {
                    request.send_provider_status_first(&client, "test").await
                }
                _ => request
                    .send_provider_status_first_keeping_headers(&client, "test")
                    .await
                    .map_err(|refusal| refusal.error),
            };
            let response =
                response.unwrap_or_else(|error| panic!("{label} rejected a real body: {error:?}"));

            assert_eq!(response.body, b"{}");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_transport_failure_does_not_publish_the_request_url() {
        // Port 1 on loopback refuses immediately, so this fails in `send`
        // rather than anywhere that would bypass the mapping under test.
        let url = "http://user:tok_secret_value@127.0.0.1:1/usage?api_key=key_secret_value";

        let error = JsonRequest::get(url)
            .send(&reqwest::Client::new())
            .await
            .expect_err("connecting to a closed port must fail");

        let text = error.to_string();
        assert!(
            !text.contains("tok_secret_value"),
            "userinfo leaked: {text}"
        );
        assert!(!text.contains("key_secret_value"), "query leaked: {text}");
        assert!(!text.contains("127.0.0.1"), "host leaked: {text}");
        // Not vacuous: the error still describes the failure, so this cannot
        // pass by producing an empty string.
        assert!(matches!(error, FetchError::Unreachable(_)));
        assert!(!text.is_empty());
        assert!(text.contains("error sending request"), "unexpected: {text}");
    }
}
