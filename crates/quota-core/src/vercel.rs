//! Vercel AI Gateway — the team's credit balance and its Token Pass, read with
//! an AI Gateway key.
//!
//! - Endpoint: `GET https://ai-gateway.vercel.sh/v1/credits`, bearer AI Gateway
//!   API key. The answer carries `balance` (the team's remaining USD credit) and
//!   `total_used` (lifetime USD spend), both as decimal strings. A team with a
//!   Token Pass also gets `token_pass`: the month's `remaining` credit and
//!   `resets_at`, for some teams the credit `granted` for the month, which Vercel
//!   doesn't document (CodexBar v0.88.3), and an optional 5-hour `window` with
//!   `limit`, `used` and `resets_at`.
//! - Reference: CodexBar v0.88.0 `Sources/CodexBarCore/Resources/Plugins/vercel.js`,
//!   `Tests/CodexBarTests/VercelTokenPassPluginTests.swift` and `docs/vercel.md`,
//!   which cite Vercel's REST credit API and Token Pass documentation.
//!   Tested against fixtures shaped from those sources only; no Vercel account
//!   was available when this was written.
//!
//! The balance is published as one pool with `basis: reported`, because the
//! endpoint states the remainder directly. Its funding is `unknown`: one figure
//! covers whatever credit the team holds, and the endpoint does not say whether
//! it was bought or given. A zero or negative balance is published as stated.
//! `total_used` is validated, as upstream does, but not published: a lifetime
//! spend figure is neither a remainder nor a pool size.
//!
//! The Token Pass is a monthly subscription for a team. Its 5-hour window is a
//! rate window and its monthly credit a second pool. When less credit is left in
//! the month than in the window, upstream shows the monthly limit in the
//! window's place. Here both are always published as Vercel states them, and
//! the consumer compares them. The window's amounts are dollars, not a count of
//! things, so they are published only as the percentage they make.
//!
//! An unreadable Token Pass never costs the team balance beside it, which is
//! still true. It is not hidden either: the monthly pool is published without
//! the figure that could not be read, a window without a readable share is left
//! out, and one stderr line names the fields.
//!
//! WHY TWO PROVIDERS. Vercel offers a second reading, a user's personal budget
//! inside one team, which needs a different credential (an access token plus a
//! team id) sent to a different host. That lane is the `vercel-budget` provider
//! in `vercel_budget.rs`. Both cannot be handles of one provider: the credits
//! answer carries no account identity, and one identity-less handle collapses a
//! provider's entries into a single unlabelled one, so one lane's reading would
//! hide the other's.
//!
//! Credential: a vault deposit under `apikey:vercel` or `apikey:vercel-ai-gateway`, otherwise
//! `AI_GATEWAY_API_KEY`, the variable upstream and models.dev both document.

use async_trait::async_trait;
use serde_json::value::RawValue;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::credential_source::CredentialSource;
use crate::http::JsonRequest;
use crate::model::{Amount, Pool, PoolBasis, PoolFunding, RateWindow, Usage};
use crate::money::parse_amount;
use crate::provider::{CredentialHandle, FetchAttempt, FetchError, HandlesError, UsageProvider};
use crate::vault_handles::VaultHandleLoader;
use crate::LOG_TAG;

pub const PROVIDER_NAME: &str = "vercel";
/// The AI Gateway origin. Only the gateway key is ever sent here.
pub(crate) const GATEWAY_BASE: &str = "https://ai-gateway.vercel.sh";
/// The Vercel REST API origin. Only the budget access token is ever sent here.
pub(crate) const API_BASE: &str = "https://api.vercel.com";
const CREDITS_PATH: &str = "/v1/credits";
const KEY_ENV: &str = "AI_GATEWAY_API_KEY";
/// Upstream bounds every Vercel request to 15 seconds.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const USD: &str = "USD";
/// Vercel documents the Token Pass window as a fixed 5-hour one. The reply
/// carries no length of its own.
const TOKEN_PASS_WINDOW_MINUTES: i64 = 5 * 60;
/// How many objects deep a field that is read can lie: `token_pass.window.limit`.
const FIELD_DEPTH: u8 = 3;

/// Reads one environment variable as `env::first_env` does.
///
/// Injected rather than read from the process so tests never see a developer's
/// real Vercel credentials.
pub(crate) type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

#[cfg(not(test))]
pub(crate) fn default_env() -> EnvLookup {
    Arc::new(|key| crate::env::first_env(&[key]))
}

/// Registry tests build production providers too; they get an empty
/// environment.
#[cfg(test)]
pub(crate) fn default_env() -> EnvLookup {
    Arc::new(|_| None)
}

/// The two Vercel origins, held together by both Vercel providers.
///
/// Each provider sends its credential to exactly one of them. They travel
/// together so a test can point each origin at its own loopback server and
/// check, from what each server received, that neither credential ever
/// reaches the other's host.
#[derive(Clone, Debug)]
pub(crate) struct VercelHosts {
    pub(crate) gateway: String,
    pub(crate) api: String,
}

impl VercelHosts {
    pub(crate) fn production() -> Self {
        Self {
            gateway: GATEWAY_BASE.to_string(),
            api: API_BASE.to_string(),
        }
    }
}

/// A decimal-string amount, held to upstream's exact shape.
///
/// Upstream accepts only `^-?\d+(?:\.\d+)?$`. The shared money parser is a
/// little wider (it takes a leading `+`, `.5` and `5.`), so the stricter shape
/// is checked first: a value upstream refuses is refused here too.
fn decimal(value: &Value) -> Option<Amount> {
    let text = value.as_str()?;
    let digits = text.strip_prefix('-').unwrap_or(text);
    let (whole, fraction) = match digits.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (digits, None),
    };
    let all_digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if !all_digits(whole) || fraction.is_some_and(|fraction| !all_digits(fraction)) {
        return None;
    }
    parse_amount(text, USD)
}

fn decimal_amount(value: Option<&Value>, field: &str) -> Result<Amount, FetchError> {
    value.and_then(decimal).ok_or_else(|| {
        FetchError::Decode(format!("vercel credits: {field} is not a decimal string"))
    })
}

/// A Token Pass amount: a decimal string that is not negative.
fn token_pass_amount(value: Option<&Value>) -> Option<Amount> {
    value.and_then(decimal).filter(|amount| amount.minor >= 0)
}

/// The credit granted for the month, from the reply's own text.
///
/// The outer `None` means it is not stated, the inner one that it can't be read. A JSON
/// number is taken from the text too: through `f64` a long one would be rounded.
fn token_pass_granted(body: &[u8]) -> Option<Option<Amount>> {
    let raw = |json: &str, field: &str| -> Option<String> {
        let fields: HashMap<String, &RawValue> = serde_json::from_str(json).ok()?;
        Some(fields.get(field)?.get().to_string()).filter(|text| text != "null")
    };
    let pass = raw(std::str::from_utf8(body).ok()?, "token_pass")?;
    let granted = raw(&pass, "granted")?;
    let text = if granted.starts_with('"') {
        serde_json::from_str(&granted).unwrap_or_default()
    } else {
        granted
    };
    Some(token_pass_amount(Some(&Value::String(text))))
}

/// Whether `total` can be the size of a pool with `remaining` left in it.
fn holds(total: &Amount, remaining: Option<&Amount>) -> bool {
    let scaled = |amount: &Amount, other: &Amount| {
        i128::from(amount.minor) * 10_i128.pow(u32::from(other.exponent))
    };
    total.minor > 0 && remaining.is_none_or(|left| scaled(total, left) >= scaled(left, total))
}

/// A stated reset time, in UTC. A date that does not exist, such as February
/// 30, is refused rather than rolled into the next month.
fn token_pass_reset(value: Option<&Value>) -> Option<String> {
    let at = chrono::DateTime::parse_from_rfc3339(value?.as_str()?).ok()?;
    Some(
        at.with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
    )
}

/// `used` as a percentage of `limit`, capped at 100; `None` for a zero limit.
///
/// The amounts are compared as integers at one common scale, so "0.3" of "0.30"
/// is exactly 100 and never a hair under it.
fn used_percent(used: &Amount, limit: &Amount) -> Option<f64> {
    let scaled = |amount: &Amount, other: &Amount| {
        i128::from(amount.minor) * 10_i128.pow(u32::from(other.exponent))
    };
    let (used, limit) = (scaled(used, limit), scaled(limit, used));
    (limit > 0).then(|| ((used * 100) as f64 / limit as f64).min(100.0))
}

/// Whether a field is stated at all: Vercel sends null for "not known".
fn stated<'a>(object: &'a Value, field: &str) -> Option<&'a Value> {
    object.get(field).filter(|value| !value.is_null())
}

/// What one `/v1/credits` answer publishes.
#[derive(Debug)]
pub(crate) struct Credits {
    pub(crate) usage: Usage,
    pub(crate) pools: Vec<Pool>,
    /// Token Pass fields that were present but could not be read, by name.
    unreadable: Vec<&'static str>,
}

/// The Token Pass monthly credit, as far as it can be read.
///
/// Published even when nothing in it is readable, because a team that has a
/// pass must not look like one that has none.
///
/// The size of the month's credit completes the pool only when it fits what is left: a
/// pool can't hold more than its size, so a smaller figure describes something else.
fn token_pass_pool(
    pass: &Value,
    granted: Option<Option<Amount>>,
    unreadable: &mut Vec<&'static str>,
) -> Pool {
    let mut remaining = None;
    let mut resets_at = None;
    if pass.is_object() {
        // Vercel sends null when it cannot say how much is left. That is an
        // unknown amount, not an unreadable one and not zero.
        if let Some(value) = stated(pass, "remaining") {
            remaining = token_pass_amount(Some(value));
            if remaining.is_none() {
                unreadable.push("token_pass.remaining");
            }
        }
        resets_at = token_pass_reset(pass.get("resets_at"));
        if resets_at.is_none() {
            unreadable.push("token_pass.resets_at");
        }
    } else {
        unreadable.push("token_pass");
    }
    if matches!(granted, Some(None)) {
        unreadable.push("token_pass.granted");
    }
    let total = granted
        .flatten()
        .filter(|total| holds(total, remaining.as_ref()));
    Pool {
        id: "token_pass".to_string(),
        label: "Token Pass monthly credit".to_string(),
        // Vercel sells the pass as a monthly subscription that includes this
        // credit, so using it adds nothing to the bill.
        funding: PoolFunding::Subscription,
        basis: if remaining.is_some() {
            PoolBasis::Reported
        } else {
            PoolBasis::Unstated
        },
        remaining,
        total,
        spendable: None,
        resets_at,
        expires_at: None,
        unlimited: None,
    }
}

/// The Token Pass 5-hour window, or `None` when the pass has none or its share
/// used cannot be read.
fn token_pass_window(pass: &Value, unreadable: &mut Vec<&'static str>) -> Option<RateWindow> {
    // Only one tier of the pass is paced by a window; the others send null.
    let window = stated(pass, "window")?;
    if !window.is_object() {
        unreadable.push("token_pass.window");
        return None;
    }
    let limit = token_pass_amount(window.get("limit"));
    if limit.is_none() {
        unreadable.push("token_pass.window.limit");
    }
    let used = token_pass_amount(window.get("used"));
    if used.is_none() {
        unreadable.push("token_pass.window.used");
    }
    // An idle window states no reset, because it starts on the next request.
    let resets_at = stated(window, "resets_at").and_then(|value| {
        let reset = token_pass_reset(Some(value));
        if reset.is_none() {
            unreadable.push("token_pass.window.resets_at");
        }
        reset
    });
    // A share of a zero limit is no figure at all, so that window is left out,
    // as upstream does.
    let used_percent = used_percent(&used?, &limit?)?;
    Some(RateWindow {
        used_percent,
        raw_used_percent: None,
        resets_at,
        window_minutes: Some(TOKEN_PASS_WINDOW_MINUTES),
        window_kind: Some(cortexkit_provider_usage::window_kind::FIVE_HOUR.to_string()),
        // Dollars, not a count of things, so neither count field applies.
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        // The pass covers Vercel's featured models only, but the reply does not
        // say so, and the wire field carries only what the reply states.
        model_scope: None,
    })
}

/// Parse JSON in which a number may be too large for `f64`, such as `1e999`.
///
/// `serde_json` refuses the whole text for one such number, and a field that can't be
/// read must not cost the balance beside it. The number is kept as its own text, which no
/// field here accepts as an amount.
///
/// Every field read here lies at most `depth` objects deep. What is deeper is kept as
/// text: following a reply that nests without end would exhaust the stack.
fn read_json(text: &str, depth: u8) -> Option<Value> {
    if let Ok(value) = serde_json::from_str(text) {
        return Some(value);
    }
    let depth = depth.checked_sub(1)?;
    let fields: HashMap<String, &RawValue> = serde_json::from_str(text).ok()?;
    let fields = fields.into_iter().map(|(name, raw)| {
        let value =
            read_json(raw.get(), depth).unwrap_or_else(|| Value::String(raw.get().to_string()));
        (name, value)
    });
    Some(Value::Object(fields.collect()))
}

/// Turn a `/v1/credits` answer into the pools and window to publish.
///
/// A missing or malformed balance fails the reading rather than becoming zero:
/// a zero balance is a reason to stop routing here, a parse failure is not.
pub(crate) fn normalize_credits(body: &[u8]) -> Result<Credits, FetchError> {
    // The parse error is replaced rather than quoted, so nothing from an
    // unexpected body reaches the published error.
    let value = std::str::from_utf8(body)
        .ok()
        .and_then(|text| read_json(text, FIELD_DEPTH))
        .ok_or_else(|| FetchError::Decode("vercel credits: the answer is not JSON".to_string()))?;
    let balance = decimal_amount(value.get("balance"), "balance")?;
    let spent = decimal_amount(value.get("total_used"), "total_used")?;
    if spent.minor < 0 {
        return Err(FetchError::Decode(
            "vercel credits: total_used is negative".to_string(),
        ));
    }
    let mut credits = Credits {
        // Without a Token Pass there is no window, and an empty `Usage` beside
        // a pool is the shape the wire contract gives a balance-only entry.
        usage: Usage::default(),
        pools: vec![Pool {
            id: "balance".to_string(),
            label: "Team credit balance".to_string(),
            // One figure for whatever credit the team holds; the endpoint does
            // not say whether it was bought or given.
            funding: PoolFunding::Unknown,
            remaining: Some(balance),
            // `total_used` is lifetime spend, not the pool's size.
            total: None,
            basis: PoolBasis::Reported,
            // The endpoint states no enable flag, and a positive balance is not
            // one.
            spendable: None,
            resets_at: None,
            expires_at: None,
            unlimited: None,
        }],
        unreadable: Vec::new(),
    };
    if let Some(pass) = stated(&value, "token_pass") {
        let pool = token_pass_pool(pass, token_pass_granted(body), &mut credits.unreadable);
        credits.pools.push(pool);
        credits.usage.primary = token_pass_window(pass, &mut credits.unreadable);
    }
    Ok(credits)
}

pub struct VercelProvider {
    hosts: VercelHosts,
    http: reqwest::Client,
    credential_source: Option<Arc<dyn CredentialSource>>,
    handle_loader: Arc<VaultHandleLoader>,
    env: EnvLookup,
    /// The unreadable Token Pass fields last logged for each handle, so the
    /// same problem is logged once and not on every poll.
    unreadable: Mutex<HashMap<String, Vec<&'static str>>>,
}

impl VercelProvider {
    pub(crate) fn new_with_handle_loader(
        credential_source: Option<Arc<dyn CredentialSource>>,
        handle_loader: Arc<VaultHandleLoader>,
    ) -> Self {
        Self {
            hosts: VercelHosts::production(),
            http: crate::http::provider_client(),
            credential_source,
            handle_loader,
            env: default_env(),
            unreadable: Mutex::new(HashMap::new()),
        }
    }

    /// Log the Token Pass fields this reading could not use, when they differ
    /// from the last reading's. Returns the line logged.
    ///
    /// The line names fields and never quotes a reply value or a record suffix.
    fn note_unreadable(&self, handle_id: &str, fields: Vec<&'static str>) -> Option<String> {
        let mut last = self
            .unreadable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if fields.is_empty() {
            last.remove(handle_id);
            return None;
        }
        if last.get(handle_id) == Some(&fields) {
            return None;
        }
        let label = handle_id
            .splitn(3, ':')
            .take(2)
            .collect::<Vec<_>>()
            .join(":");
        let line = format!(
            "{LOG_TAG} warning: vercel Token Pass partly unreadable ({label}): {}",
            fields.join(", ")
        );
        eprintln!("{line}");
        last.insert(handle_id.to_string(), fields);
        Some(line)
    }

    fn attempt_from(
        &self,
        handle: &CredentialHandle,
        result: Result<Credits, FetchError>,
        source: &str,
    ) -> FetchAttempt {
        match result {
            Ok(credits) => {
                self.note_unreadable(handle.stable_id(), credits.unreadable);
                let mut attempt = FetchAttempt::success(None, source, credits.usage);
                attempt.pools = Some(credits.pools);
                attempt
            }
            Err(error) => FetchAttempt::failure(None, Some(source.to_string()), error),
        }
    }

    fn credits_url(&self) -> String {
        format!("{}{CREDITS_PATH}", self.hosts.gateway)
    }

    /// Point both origins at test servers, for the budget provider's tests that
    /// run the two Vercel providers side by side.
    #[cfg(test)]
    pub(crate) fn set_hosts_for_test(&mut self, hosts: VercelHosts) {
        self.hosts = hosts;
    }

    async fn fetch_vault(&self, handle: &CredentialHandle) -> FetchAttempt {
        let Some(credential_source) = self.credential_source.as_ref() else {
            return FetchAttempt::unverified_vault_failure(
                crate::credential_source::VaultGetError::Permanent,
            );
        };
        let mut credential = match crate::credential_source::get_vault_credential(
            credential_source,
            handle,
            crate::credential_source::VAULT_READ_MIN_TTL_MS,
        )
        .await
        {
            Ok(credential) => credential,
            Err(error) => return FetchAttempt::unverified_vault_failure(error),
        };
        let record_version = credential.record_version;
        let key = match crate::credential_source::take_utf8_payload(&mut credential.payload) {
            Ok(key) => key.trim().to_string(),
            Err(error) => return FetchAttempt::failure(None, Some("vault".to_string()), error),
        };
        if key.is_empty() {
            return FetchAttempt::failure(
                None,
                Some("vault".to_string()),
                FetchError::CredentialUnusable(
                    "the vault deposit holds no AI Gateway key".to_string(),
                ),
            );
        }
        // The status-first send keeps the numeric status, which the shared gate
        // needs: only a 401 on this served key is reported to the vault.
        let result = JsonRequest::get(self.credits_url())
            .bearer(&key)
            .timeout(REQUEST_TIMEOUT)
            .send_provider_status_first(&self.http, PROVIDER_NAME)
            .await
            .map_err(|error| match error {
                FetchError::ProviderStatus(status, _) => {
                    FetchError::ProviderStatus(status, String::new())
                }
                other => other,
            })
            .and_then(|response| normalize_credits(&response.body));
        if let Err(error) = &result {
            crate::credential_source::report_vault_auth_failure(
                Some(credential_source),
                handle,
                record_version,
                error,
            );
        }
        self.attempt_from(handle, result, "vault")
    }

    async fn fetch_env(&self, handle: &CredentialHandle) -> FetchAttempt {
        let Some(key) = (self.env)(KEY_ENV) else {
            return FetchAttempt::failure(
                None,
                None,
                FetchError::NoSession(format!(
                    "no {KEY_ENV} and no apikey:vercel or apikey:vercel-ai-gateway vault deposit"
                )),
            );
        };
        let result = JsonRequest::get(self.credits_url())
            .bearer(&key)
            .timeout(REQUEST_TIMEOUT)
            .send(&self.http)
            .await
            .and_then(|body| normalize_credits(&body));
        self.attempt_from(handle, result, "api")
    }
}

#[async_trait]
impl UsageProvider for VercelProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if self.credential_source.is_some() {
            let vault = self.handle_loader.vercel_handles()?;
            if !vault.is_empty() {
                // Vault-only custody once a deposit exists. The key carries no
                // account identity, so an environment lane beside it would be a
                // second identity-less row that the read path collapses into one
                // with an arbitrary winner.
                return Ok(vault);
            }
        }
        Ok(vec![CredentialHandle::implicit()])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.is_vault() {
            return self.fetch_vault(handle).await;
        }
        self.fetch_env(handle).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vercel::testkit::{credential, routes, MockSource, Served};

    /// Shaped from upstream's own fixture in `APIBalancePluginTests.swift`.
    const CREDITS: &str = r#"{"balance":"95.50","total_used":"4.50"}"#;

    fn credits_body(balance: &str) -> String {
        format!(r#"{{"balance":"{balance}","total_used":"4.50"}}"#)
    }

    fn provider(
        source: Option<Arc<dyn CredentialSource>>,
        loader: Arc<VaultHandleLoader>,
        gateway: &str,
        env: &[(&str, &str)],
    ) -> VercelProvider {
        let mut provider = VercelProvider::new_with_handle_loader(source, loader);
        provider.hosts = VercelHosts {
            gateway: gateway.to_string(),
            api: "http://127.0.0.1:9".to_string(),
        };
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        provider.env = Arc::new(move |key| {
            env.iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        });
        provider
    }

    fn vault_handle() -> CredentialHandle {
        CredentialHandle::scoped("apikey:vercel", "apikey")
    }

    #[test]
    fn the_documented_balance_is_one_reported_usd_pool_of_unknown_funding() {
        let pools = normalize_credits(CREDITS.as_bytes()).unwrap().pools;
        assert_eq!(pools.len(), 1, "{pools:?}");
        let pool = &pools[0];
        assert_eq!(pool.id, "balance");
        assert_eq!(pool.basis, PoolBasis::Reported);
        assert_eq!(pool.funding, PoolFunding::Unknown);
        assert_eq!(
            pool.remaining,
            Some(Amount {
                minor: 9550,
                exponent: 2,
                unit: "USD".to_string()
            })
        );
        // Lifetime spend is not the pool's size, and nothing says it is open.
        assert_eq!(pool.total, None);
        assert_eq!(pool.spendable, None);
        assert_eq!(pool.resets_at, None);
    }

    /// Upstream preserves zero and negative balances; so does this.
    #[test]
    fn zero_and_negative_balances_are_published_as_stated() {
        let zero = normalize_credits(credits_body("0.00").as_bytes())
            .unwrap()
            .pools;
        assert_eq!(zero[0].remaining.as_ref().unwrap().minor, 0);
        let negative = normalize_credits(credits_body("-1.250000").as_bytes())
            .unwrap()
            .pools;
        let amount = negative[0].remaining.as_ref().unwrap();
        assert_eq!((amount.minor, amount.exponent), (-1_250_000, 6));
    }

    /// Every body upstream's tests refuse is a decode failure here, and none of
    /// them is echoed into the error.
    #[test]
    fn malformed_balances_are_decode_failures_without_echoing_the_body() {
        let mut bodies: Vec<String> = ["", " ", "NaN", "1e999", "0x10", "private-response"]
            .iter()
            .map(|value| credits_body(value))
            .collect();
        bodies.extend(
            [
                "private-response",
                "{}",
                "null",
                r#"{"balance":12,"total_used":"0"}"#,
                r#"{"balance":"1.00","total_used":"-1.00"}"#,
                r#"{"balance":"1.00"}"#,
                // Shapes the shared money parser alone would accept.
                r#"{"balance":"+1.00","total_used":"0"}"#,
                r#"{"balance":".5","total_used":"0"}"#,
                r#"{"balance":"5.","total_used":"0"}"#,
            ]
            .iter()
            .map(|body| body.to_string()),
        );
        for body in bodies {
            match normalize_credits(body.as_bytes()) {
                Err(FetchError::Decode(message)) => {
                    assert!(!message.contains("private-response"), "{message}")
                }
                other => panic!("{body} must be a decode failure, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_vault_deposit_routes_to_vercel_and_replaces_the_environment_lane() {
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[("apikey:vercel", "apikey")]);
        let (source, _) = MockSource::serving(&[]);
        let with_vault = provider(
            Some(source),
            Arc::clone(&loader),
            "http://127.0.0.1:9",
            &[(KEY_ENV, "env-gateway-key")],
        );
        assert_eq!(with_vault.handles().unwrap(), vec![vault_handle()]);

        // The control: the same environment with no deposit enumerates the
        // environment lane, so the line above is the vault replacing it.
        let (source, _) = MockSource::serving(&[]);
        let without_vault = provider(
            Some(source),
            Arc::new(VaultHandleLoader::default()),
            "http://127.0.0.1:9",
            &[(KEY_ENV, "env-gateway-key")],
        );
        assert_eq!(
            without_vault.handles().unwrap(),
            vec![CredentialHandle::implicit()]
        );
    }

    /// The budget family is a different family: a budget deposit is never
    /// enumerated as a gateway-key lane.
    #[test]
    fn a_budget_deposit_is_not_a_gateway_key_lane() {
        let loader = VaultHandleLoader::default();
        loader.install_rows_for_test(&[("apikey:vercel-budget", "apikey")]);
        assert!(loader.vercel_handles().unwrap().is_empty());
        assert_eq!(loader.vercel_budget_handles().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_vault_key_reads_the_balance() {
        let (base, served) = routes(|_, _| (200, CREDITS.as_bytes().to_vec())).await;
        let (source, reports) = MockSource::serving(&[("apikey:vercel", credential("gw-key", 3))]);
        let provider = provider(
            Some(source),
            Arc::new(VaultHandleLoader::default()),
            &base,
            &[],
        );
        let attempt = provider.fetch_handle(&vault_handle()).await;
        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        assert_eq!(attempt.pools.as_ref().unwrap().len(), 1);
        let requests = served.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/v1/credits");
        assert_eq!(requests[0].authorization.as_deref(), Some("Bearer gw-key"));
        assert!(reports.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_catalogue_gateway_key_reads_credits_unless_the_existing_key_is_listed() {
        let id = "apikey:vercel-ai-gateway:fixture";
        let (base, served) = routes(|_, _| (200, CREDITS.as_bytes().to_vec())).await;
        let loader = Arc::new(VaultHandleLoader::default());
        loader.install_rows_for_test(&[(id, "apikey")]);
        let (source, _) = MockSource::serving(&[(id, credential("stored-gateway-key", 4))]);
        let provider = provider(
            Some(source),
            Arc::clone(&loader),
            &base,
            &[(KEY_ENV, "env-gateway-key")],
        );
        let handles = provider.handles().unwrap();
        assert_eq!(handles, [CredentialHandle::scoped(id, "apikey")]);
        let attempt = provider.fetch_handle(&handles[0]).await;
        assert!(attempt.usage.is_ok());
        assert_eq!(attempt.source.as_deref(), Some("vault"));
        {
            let requests = served.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].path, "/v1/credits");
            assert_eq!(
                requests[0].authorization.as_deref(),
                Some("Bearer stored-gateway-key")
            );
        }

        let second = "apikey:vercel-ai-gateway:second";
        loader.install_rows_for_test(&[(id, "apikey"), (second, "apikey")]);
        assert!(loader.refused_deposits(PROVIDER_NAME).is_some());
        loader.install_rows_for_test(&[
            (id, "apikey"),
            (second, "apikey"),
            ("apikey:vercel", "apikey"),
        ]);
        assert_eq!(provider.handles().unwrap(), [vault_handle()]);
        assert!(loader.refused_deposits(PROVIDER_NAME).is_none());
        let warning = loader.warning().unwrap();
        assert!(warning.contains("skipped 2 `apikey:vercel-ai-gateway` deposits"));
        assert!(!warning.contains(id) && !warning.contains(second));
    }

    #[tokio::test]
    async fn the_environment_key_reads_the_balance_without_a_vault() {
        let (base, served) = routes(|_, _| (200, CREDITS.as_bytes().to_vec())).await;
        let provider = provider(
            None,
            Arc::new(VaultHandleLoader::default()),
            &base,
            &[(KEY_ENV, "env-gateway-key")],
        );
        let attempt = provider.fetch_handle(&CredentialHandle::implicit()).await;
        assert!(attempt.usage.is_ok(), "{:?}", attempt.usage);
        assert_eq!(attempt.source.as_deref(), Some("api"));
        let requests: Vec<Served> = served.lock().unwrap().clone();
        assert_eq!(
            requests[0].authorization.as_deref(),
            Some("Bearer env-gateway-key")
        );
    }

    #[tokio::test]
    async fn no_key_anywhere_is_credential_absent_and_sends_nothing() {
        let (base, served) = routes(|_, _| (200, CREDITS.as_bytes().to_vec())).await;
        let provider = provider(None, Arc::new(VaultHandleLoader::default()), &base, &[]);
        let attempt = provider.fetch_handle(&CredentialHandle::implicit()).await;
        let error = attempt.usage.unwrap_err();
        assert_eq!(error.error_class(), "credential_absent", "{error:?}");
        assert!(served.lock().unwrap().is_empty());
    }

    /// Each refusal lands in its class, and only the 401 on a served vault key
    /// is reported to the vault.
    #[tokio::test]
    async fn each_status_maps_to_its_class_and_only_a_401_is_reported() {
        for (status, class, reported) in [
            (401, "credential_rejected", true),
            (403, "credential_rejected", false),
            (429, "upstream_failed", false),
            (503, "upstream_failed", false),
        ] {
            let (base, _) = routes(move |_, _| (status, b"private-response".to_vec())).await;
            let (source, reports) =
                MockSource::serving(&[("apikey:vercel", credential("gw-key", 11))]);
            let provider = provider(
                Some(source),
                Arc::new(VaultHandleLoader::default()),
                &base,
                &[],
            );
            let attempt = provider.fetch_handle(&vault_handle()).await;
            let error = attempt.usage.unwrap_err();
            assert!(!error.to_string().contains("private-response"));
            assert_eq!(error.error_class(), class, "HTTP {status}: {error:?}");
            // 429 and 5xx keep the last reading served while they last.
            assert_eq!(
                crate::refresh::classify(&error) == crate::refresh::FetchClass::Transient,
                status == 429 || status >= 500,
                "HTTP {status}"
            );
            for _ in 0..20 {
                if !reports.lock().unwrap().is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let expected = if reported {
                vec![("apikey:vercel".to_string(), 401, 11)]
            } else {
                Vec::new()
            };
            assert_eq!(*reports.lock().unwrap(), expected, "HTTP {status}");
        }
    }

    #[tokio::test]
    async fn a_bad_payload_is_decode_failed() {
        let (base, _) = routes(|_, _| (200, br#"{"balance":12}"#.to_vec())).await;
        let (source, reports) = MockSource::serving(&[("apikey:vercel", credential("gw-key", 1))]);
        let provider = provider(
            Some(source),
            Arc::new(VaultHandleLoader::default()),
            &base,
            &[],
        );
        let error = provider
            .fetch_handle(&vault_handle())
            .await
            .usage
            .unwrap_err();
        assert_eq!(error.error_class(), "decode_failed", "{error:?}");
        assert!(reports.lock().unwrap().is_empty());
    }

    /// The `token_pass` example in upstream's `VercelTokenPassPluginTests.swift`.
    const PASS: &str = r#"{"remaining":"12.34","resets_at":"2026-12-01T00:00:00.000Z",
        "window":{"limit":"4.00","used":"1.25","started_at":"2026-11-15T12:00:00.000Z",
                  "resets_at":"2026-11-15T17:00:00.000Z"}}"#;

    fn with_pass(pass: &str) -> String {
        format!(r#"{{"balance":"95.50","total_used":"4.50","token_pass":{pass}}}"#)
    }

    /// The Token Pass example with one piece of its text replaced.
    fn pass_with(from: &str, to: &str) -> Credits {
        assert_eq!(PASS.matches(from).count(), 1, "{from}");
        normalize_credits(with_pass(&PASS.replace(from, to)).as_bytes()).unwrap()
    }

    fn usd(minor: i64, exponent: u8) -> Option<Amount> {
        Some(Amount {
            minor,
            exponent,
            unit: "USD".to_string(),
        })
    }

    /// Serve one credits body to the provider and render what it publishes.
    async fn published(body: String) -> String {
        let (base, served) = routes(move |_, _| (200, body.clone().into_bytes())).await;
        let provider = provider(
            None,
            Arc::new(VaultHandleLoader::default()),
            &base,
            &[(KEY_ENV, "env-gateway-key")],
        );
        let attempt = provider.fetch_handle(&CredentialHandle::implicit()).await;
        assert_eq!(served.lock().unwrap().len(), 1, "one request per reading");
        let mut entry = crate::model::ProviderUsage::healthy(
            PROVIDER_NAME,
            None,
            attempt.source.as_deref().unwrap(),
            attempt.usage.unwrap(),
        );
        entry.spend = attempt.pools;
        entry.fetched_at = None;
        serde_json::to_string(&entry).unwrap()
    }

    /// The literal is what this provider published before it read `token_pass`.
    #[tokio::test]
    async fn a_team_without_a_token_pass_publishes_the_same_bytes_as_before() {
        const BEFORE: &str = concat!(
            r#"{"provider":"vercel","source":"api","usage":{},"spend":[{"id":"balance","#,
            r#""label":"Team credit balance","funding":"unknown","#,
            r#""remaining":{"minor":9550,"exponent":2,"unit":"USD"},"basis":"reported"}]}"#,
        );
        assert_eq!(published(CREDITS.to_string()).await, BEFORE);
        assert_eq!(published(with_pass("null")).await, BEFORE);
    }

    #[tokio::test]
    async fn a_token_pass_adds_its_window_and_pool_and_leaves_the_balance_alone() {
        assert_eq!(
            published(with_pass(PASS)).await,
            concat!(
                r#"{"provider":"vercel","source":"api","usage":{"primary":{"usedPercent":31.25,"#,
                r#""resetsAt":"2026-11-15T17:00:00Z","windowMinutes":300,"#,
                r#""windowKind":"five_hour"}},"spend":[{"id":"balance","#,
                r#""label":"Team credit balance","funding":"unknown","#,
                r#""remaining":{"minor":9550,"exponent":2,"unit":"USD"},"basis":"reported"},"#,
                r#"{"id":"token_pass","label":"Token Pass monthly credit","#,
                r#""funding":"subscription","#,
                r#""remaining":{"minor":1234,"exponent":2,"unit":"USD"},"basis":"reported","#,
                r#""resetsAt":"2026-12-01T00:00:00Z"}]}"#,
            )
        );
    }

    /// With $1, or nothing, left for the month, upstream shows the monthly
    /// limit in the window's place. The window here stays the window.
    #[test]
    fn a_nearly_spent_month_does_not_rewrite_the_five_hour_window() {
        for (left, remaining) in [("1.00", usd(100, 2)), ("0", usd(0, 0))] {
            let credits = pass_with("12.34", left);
            let window = credits.usage.primary.unwrap();
            assert_eq!(window.used_percent, 31.25, "{left}");
            assert_eq!(window.resets_at.as_deref(), Some("2026-11-15T17:00:00Z"));
            assert_eq!(credits.pools[1].remaining, remaining);
            assert_eq!(credits.pools[1].basis, PoolBasis::Reported);
        }
    }

    /// The share is exact at any stated precision and never passes 100, and a
    /// zero limit gives no window rather than a guessed share.
    #[test]
    fn the_window_share_is_exact_capped_and_absent_for_a_zero_limit() {
        for (used, limit, percent) in [
            ("0", "4.00", Some(0.0)),
            ("0.3", "0.30", Some(100.0)),
            ("0.07", "1", Some(7.0)),
            ("0.000000001", "1.0", Some(0.000_000_1)),
            ("4.01", "4.00", Some(100.0)),
            ("0", "0.00", None),
            ("1.25", "0", None),
        ] {
            let body = with_pass(&format!(
                r#"{{"remaining":"1","resets_at":"2026-12-01T00:00:00Z",
                     "window":{{"limit":"{limit}","used":"{used}"}}}}"#
            ));
            let credits = normalize_credits(body.as_bytes()).unwrap();
            assert_eq!(
                credits.usage.primary.map(|window| window.used_percent),
                percent,
                "{used} of {limit}"
            );
            assert!(credits.unreadable.is_empty(), "{:?}", credits.unreadable);
        }
    }

    /// A null amount or reset is Vercel saying "not known". It is published as
    /// absent, and is not reported as a malformed reply.
    #[test]
    fn unknown_credit_and_an_idle_window_stay_unknown_and_are_not_zero() {
        let body = with_pass(
            r#"{"remaining":null,"resets_at":"2026-12-01T00:00:00Z",
                "window":{"limit":"4.00","used":"0","started_at":null,"resets_at":null}}"#,
        );
        let credits = normalize_credits(body.as_bytes()).unwrap();
        let pool = &credits.pools[1];
        assert_eq!((&pool.remaining, pool.basis), (&None, PoolBasis::Unstated));
        assert_eq!(pool.resets_at.as_deref(), Some("2026-12-01T00:00:00Z"));
        let window = credits.usage.primary.unwrap();
        assert_eq!((window.used_percent, window.resets_at), (0.0, None));
        assert!(credits.unreadable.is_empty(), "{:?}", credits.unreadable);
    }

    #[test]
    fn a_pass_without_a_window_publishes_only_its_monthly_credit() {
        for window in ["", r#","window":null"#] {
            let body = with_pass(&format!(
                r#"{{"remaining":"7.00","resets_at":"2026-12-01T00:00:00Z"{window}}}"#
            ));
            let credits = normalize_credits(body.as_bytes()).unwrap();
            assert!(credits.usage.primary.is_none());
            assert_eq!(credits.pools[1].remaining, usd(700, 2));
            assert!(credits.unreadable.is_empty(), "{:?}", credits.unreadable);
        }
    }

    /// The team balance is still true when the pass beside it cannot be read,
    /// and a pass that is there must not look like a team that has none.
    #[test]
    fn an_unreadable_pass_keeps_the_balance_and_shows_a_pool_with_no_amount() {
        for (pass, named) in [
            ("[]", "token_pass"),
            (r#""private-response""#, "token_pass"),
            ("{}", "token_pass.resets_at"),
        ] {
            let credits = normalize_credits(with_pass(pass).as_bytes()).unwrap();
            assert!(credits.usage.primary.is_none(), "{pass}");
            assert_eq!(credits.pools.len(), 2, "{pass}");
            assert_eq!(credits.pools[0].remaining, usd(9550, 2));
            let pool = &credits.pools[1];
            assert_eq!(pool.id, "token_pass");
            assert_eq!((&pool.remaining, pool.basis), (&None, PoolBasis::Unstated));
            assert_eq!(pool.resets_at, None);
            assert_eq!(credits.unreadable, [named], "{pass}");
        }
    }

    /// `granted` and its unusable values: CodexBar v0.88.3,
    /// Tests/CodexBarTests/VercelTokenPassPluginTests.swift. Upstream reads strings only.
    #[test]
    fn a_stated_month_size_completes_the_pool_and_changes_nothing_else() {
        let without = normalize_credits(with_pass(PASS).as_bytes()).unwrap();
        for (granted, total, named) in [
            (r#""20.00""#, usd(2000, 2), None),
            ("20", usd(20, 0), None),
            ("20.5", usd(205, 1), None),
            // More digits than a floating-point number holds.
            (
                r#""123456789.123456789""#,
                usd(123_456_789_123_456_789, 9),
                None,
            ),
            ("123456789.123456789", usd(123_456_789_123_456_789, 9), None),
            // Nothing used yet, at another precision.
            (r#""12.340""#, usd(12_340, 3), None),
            // Smaller than what is left, or no size at all.
            (r#""12.33""#, None, None),
            (r#""0""#, None, None),
            ("null", None, None),
            (r#""-1""#, None, Some("token_pass.granted")),
            (r#""private-response""#, None, Some("token_pass.granted")),
            (r#"["20.00"]"#, None, Some("token_pass.granted")),
            ("1e999", None, Some("token_pass.granted")),
            (r#""20.0000000001""#, None, Some("token_pass.granted")),
        ] {
            let pass = PASS.replacen('{', &format!(r#"{{"granted":{granted},"#), 1);
            let credits = normalize_credits(with_pass(&pass).as_bytes()).unwrap();
            assert_eq!(credits.pools[1].total, total, "{granted}");
            assert_eq!(credits.unreadable, Vec::from_iter(named), "{granted}");
            let mut pools = credits.pools;
            pools[1].total = None;
            assert_eq!(pools, without.pools, "{granted}");
            assert_eq!(credits.usage, without.usage, "{granted}");
        }
    }

    /// Both numbers lie at the deepest place that is read, and the nested reply is one
    /// that would end the whole module if it were followed to its end.
    #[test]
    fn an_unreadable_number_or_endless_nesting_costs_only_itself() {
        let pass = r#"{"remaining":"5.00","window":{"limit":1e999,"used":"1"}}"#;
        let credits = normalize_credits(with_pass(pass).as_bytes()).unwrap();
        assert_eq!(credits.pools[1].remaining, usd(500, 2));
        assert_eq!(credits.usage.primary, None);

        let nested = format!("{}1{}", r#"{"a":"#.repeat(200_000), "}".repeat(200_000));
        let pass = format!(r#"{{"remaining":"5.00","other":{nested}}}"#);
        let credits = normalize_credits(with_pass(&pass).as_bytes()).unwrap();
        assert_eq!(credits.pools[1].remaining, usd(500, 2));
    }

    /// How much is left can be unknown while the size is stated.
    #[test]
    fn a_month_size_without_a_remainder_is_published_alone() {
        let credits = normalize_credits(
            with_pass(r#"{"granted":"20.00","remaining":null,"resets_at":"2026-12-01T00:00:00Z"}"#)
                .as_bytes(),
        )
        .unwrap();
        let pool = &credits.pools[1];
        assert_eq!((&pool.remaining, &pool.total), (&None, &usd(2000, 2)));
        assert_eq!(pool.basis, PoolBasis::Unstated);
        assert!(credits.unreadable.is_empty());
    }

    /// Each unreadable monthly field costs only itself; the window is untouched.
    #[test]
    fn an_unreadable_monthly_field_leaves_the_window_and_the_other_field() {
        for bad in [r#""-1""#, r#""private-response""#, r#""+1""#, "12"] {
            let credits = pass_with(r#""12.34""#, bad);
            let pool = &credits.pools[1];
            assert_eq!((&pool.remaining, pool.basis), (&None, PoolBasis::Unstated));
            assert_eq!(pool.resets_at.as_deref(), Some("2026-12-01T00:00:00Z"));
            assert_eq!(credits.usage.primary.unwrap().used_percent, 31.25);
            assert_eq!(credits.unreadable, ["token_pass.remaining"], "{bad}");
        }
        // February 30 is refused, not read as March 2.
        let credits = pass_with("2026-12-01", "2026-02-30");
        assert_eq!(credits.pools[1].remaining, usd(1234, 2));
        assert_eq!(credits.pools[1].basis, PoolBasis::Reported);
        assert_eq!(credits.pools[1].resets_at, None);
        assert_eq!(credits.usage.primary.unwrap().used_percent, 31.25);
        assert_eq!(credits.unreadable, ["token_pass.resets_at"]);
    }

    /// Without both amounts there is no share, so no window: never 0% or 100%.
    /// An unreadable reset costs only the reset. The monthly credit stays.
    #[test]
    fn an_unreadable_window_field_leaves_the_monthly_credit() {
        for (from, to, named) in [
            ("4.00", "private-response", "token_pass.window.limit"),
            ("4.00", "-4.00", "token_pass.window.limit"),
            ("1.25", "private-response", "token_pass.window.used"),
            ("1.25", "-1.25", "token_pass.window.used"),
        ] {
            let credits = pass_with(from, to);
            assert!(credits.usage.primary.is_none(), "{from} -> {to}");
            assert_eq!(credits.pools[1].remaining, usd(1234, 2));
            assert_eq!(credits.unreadable, [named], "{from} -> {to}");
        }
        let body =
            with_pass(r#"{"remaining":"12.34","resets_at":"2026-12-01T00:00:00Z","window":[]}"#);
        let credits = normalize_credits(body.as_bytes()).unwrap();
        assert!(credits.usage.primary.is_none());
        assert_eq!(credits.pools[1].remaining, usd(1234, 2));
        assert_eq!(credits.unreadable, ["token_pass.window"]);

        let credits = pass_with("2026-11-15T17", "2026-11-31T17");
        let window = credits.usage.primary.unwrap();
        assert_eq!((window.used_percent, window.resets_at), (31.25, None));
        assert_eq!(credits.unreadable, ["token_pass.window.resets_at"]);
    }

    /// One line names the fields and no value, and it is not repeated on every
    /// poll. It returns after the pass has been readable in between.
    #[tokio::test]
    async fn unreadable_fields_are_logged_by_name_once_until_they_change() {
        let bad = with_pass(&PASS.replace("12.34", "private-response"));
        let (base, _) = routes(move |_, _| (200, bad.clone().into_bytes())).await;
        let polled = provider(
            None,
            Arc::new(VaultHandleLoader::default()),
            &base,
            &[(KEY_ENV, "env-gateway-key")],
        );
        let handle = CredentialHandle::implicit();
        assert!(polled.fetch_handle(&handle).await.usage.is_ok());
        let fields = vec!["token_pass.remaining"];
        // The poll above already logged this handle's problem.
        assert_eq!(
            polled.note_unreadable(handle.stable_id(), fields.clone()),
            None
        );

        let line = polled
            .note_unreadable(
                "apikey:vercel",
                vec!["token_pass.remaining", "token_pass.window"],
            )
            .unwrap();
        assert!(line.contains("apikey:vercel"), "{line}");
        assert!(
            line.ends_with("token_pass.remaining, token_pass.window"),
            "{line}"
        );
        assert!(!line.contains("private-response"), "{line}");

        assert_eq!(polled.note_unreadable(handle.stable_id(), Vec::new()), None);
        assert!(polled.note_unreadable(handle.stable_id(), fields).is_some());
    }
}

/// Loopback servers and a scripted vault, shared by both Vercel providers'
/// tests. Placed after the test module so the source scanners that stop at a
/// file's `mod tests` never read it as production code.
#[cfg(test)]
pub(crate) mod testkit {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use crate::credential_source::{CredentialSource, VaultCredential, VaultGetError};

    /// One request a loopback server answered.
    #[derive(Clone, Debug)]
    pub(crate) struct Served {
        pub(crate) path: String,
        /// The decoded query parameters, in the order sent.
        pub(crate) query: Vec<(String, String)>,
        /// The `Authorization` header exactly as received, if any.
        pub(crate) authorization: Option<String>,
    }

    pub(crate) type Log = Arc<Mutex<Vec<Served>>>;

    /// Serve every request on a loopback port from `answer(path, query)`, and
    /// record what each request carried.
    pub(crate) async fn routes<F>(answer: F) -> (String, Log)
    where
        F: Fn(&str, &[(String, String)]) -> (u16, Vec<u8>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let served = Arc::clone(&log);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let request = crate::loopback::read_request(&mut stream).await;
                let target = request
                    .lines()
                    .next()
                    .and_then(|line| line.split(' ').nth(1))
                    .unwrap_or("/")
                    .to_string();
                let parsed = url::Url::parse(&format!("http://loopback{target}")).unwrap();
                let query: Vec<(String, String)> = parsed
                    .query_pairs()
                    .map(|(key, value)| (key.into_owned(), value.into_owned()))
                    .collect();
                let authorization = request.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("authorization")
                        .then(|| value.trim().to_string())
                });
                let (status, body) = answer(parsed.path(), &query);
                served.lock().unwrap().push(Served {
                    path: parsed.path().to_string(),
                    query,
                    authorization,
                });
                let head = format!(
                    "HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            }
        });
        (format!("http://{address}"), log)
    }

    pub(crate) type Reports = Arc<Mutex<Vec<(String, u16, u64)>>>;

    /// A vault that serves fixed credentials by scoped id and records every
    /// auth-failure report.
    pub(crate) struct MockSource {
        credentials: HashMap<String, VaultCredential>,
        reports: Reports,
    }

    impl MockSource {
        pub(crate) fn serving(
            credentials: &[(&str, VaultCredential)],
        ) -> (Arc<dyn CredentialSource>, Reports) {
            let reports: Reports = Arc::new(Mutex::new(Vec::new()));
            let source = Self {
                credentials: credentials
                    .iter()
                    .map(|(id, credential)| (id.to_string(), credential.clone()))
                    .collect(),
                reports: Arc::clone(&reports),
            };
            (Arc::new(source), reports)
        }
    }

    pub(crate) fn credential(payload: &str, record_version: u64) -> VaultCredential {
        VaultCredential {
            person_id: None,
            payload: payload.as_bytes().to_vec(),
            expires_at_ms: None,
            record_version,
            account_id: None,
            email: None,
            org_name: None,
            project_id: None,
        }
    }

    #[async_trait]
    impl CredentialSource for MockSource {
        async fn get_scoped(
            &self,
            credential_id: &str,
            _min_ttl_ms: u64,
        ) -> Result<VaultCredential, VaultGetError> {
            self.credentials
                .get(credential_id)
                .cloned()
                .ok_or(VaultGetError::NotFound)
        }

        async fn report_auth_failure_scoped(
            &self,
            credential_id: &str,
            provider_status: u16,
            record_version: u64,
        ) {
            self.reports.lock().unwrap().push((
                credential_id.to_string(),
                provider_status,
                record_version,
            ));
        }
    }
}
