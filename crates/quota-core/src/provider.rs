//! The provider fetcher abstraction.
//!
//! Each provider exposes credential handles as independent fetch units. The
//! background refresher owns labeling and serving entries, while providers only
//! resolve a credential, observe its account identity, and normalize its usage.

use async_trait::async_trait;

use crate::causes::{CredentialKind, Known, KnownCause, Legacy, LoginLegacy};
use crate::credential_source::VaultGetError;
use crate::model::{AccountInfo, Pool, ProviderUsage, SavedResets, Usage};

/// Stable identity for one credential fetch unit.
///
/// Vault handles are keyed by the vault's stable credential id and type.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum CredentialHandle {
    ImplicitLocal,
    Named(String),
    Vault {
        credential_id: String,
        credential_type: String,
    },
}

impl CredentialHandle {
    /// Build a provider-defined stable local handle.
    pub fn new(id: impl Into<String>) -> Self {
        let id = id.into();
        if id.is_empty() || id == "implicit-local" {
            Self::ImplicitLocal
        } else {
            Self::Named(id)
        }
    }

    pub fn implicit() -> Self {
        Self::ImplicitLocal
    }

    /// Build a scoped handle discovered through the caller's installed grant snapshot.
    pub fn scoped(credential_id: impl Into<String>, credential_type: impl Into<String>) -> Self {
        Self::Vault {
            credential_id: credential_id.into(),
            credential_type: credential_type.into(),
        }
    }

    pub fn stable_id(&self) -> &str {
        match self {
            Self::ImplicitLocal => "implicit-local",
            Self::Named(id) => id,
            Self::Vault { credential_id, .. } => credential_id,
        }
    }

    pub fn is_vault(&self) -> bool {
        matches!(self, Self::Vault { .. })
    }

    pub fn is_local(&self) -> bool {
        !self.is_vault()
    }

    /// The vault credential id this handle addresses, if any.
    ///
    /// The id carries the vault grammar `<method>:<provider>[:<account>]`, so it
    /// remains the routing identity independently of the credential's payload.
    pub fn vault_credential_id(&self) -> Option<&str> {
        match self {
            Self::Vault { credential_id, .. } => Some(credential_id.as_str()),
            _ => None,
        }
    }

    /// The type carried by a scoped enumeration row.
    pub fn vault_credential_type(&self) -> Option<&str> {
        match self {
            Self::Vault {
                credential_type, ..
            } => Some(credential_type.as_str()),
            Self::ImplicitLocal | Self::Named(_) => None,
        }
    }

    pub fn sort_cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.stable_id().cmp(other.stable_id())
    }
}

impl std::fmt::Debug for CredentialHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ImplicitLocal => formatter.write_str("CredentialHandle::ImplicitLocal"),
            Self::Named(id) => formatter
                .debug_tuple("CredentialHandle::Named")
                .field(id)
                .finish(),
            Self::Vault {
                credential_id,
                credential_type,
            } => formatter
                .debug_struct("CredentialHandle::Vault")
                .field("credential_id", credential_id)
                .field("credential_type", credential_type)
                .finish(),
        }
    }
}

impl std::fmt::Display for CredentialHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.stable_id())
    }
}

/// A failed local handle-set read or parse.
///
/// This is distinct from an authoritative empty set so a transient config error
/// cannot accidentally reap every account for a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandlesError {
    message: String,
    known: Vec<CredentialHandle>,
}

impl HandlesError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            known: Vec::new(),
        }
    }

    /// An enumeration that failed for part of the account set but still knows
    /// some handles exist, for example a provider with a working vault
    /// credential whose second source (a local file) couldn't be read.
    ///
    /// The refresher creates slots for `known` handles that don't have one yet,
    /// so a source that is readable keeps serving after a restart. It reaps
    /// nothing and the enumeration still counts as failed, so the provider never
    /// claims a complete account set on the strength of half a reading.
    pub fn with_known(message: impl Into<String>, known: Vec<CredentialHandle>) -> Self {
        Self {
            message: message.into(),
            known,
        }
    }

    pub fn known(&self) -> &[CredentialHandle] {
        &self.known
    }
}

impl std::fmt::Display for HandlesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HandlesError {}

/// Account identity observed while resolving one credential.
///
/// `record_version` is reserved for versioned credential stores. Local sources
/// leave it absent and re-resolve the observation on every fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountObservation {
    pub account_id: Option<String>,
    /// The person confirmed for a named Codex seat at fetch time. A merged
    /// workspace has no seat label, even if its credential names a person.
    pub person_id: Option<String>,
    pub record_version: Option<u64>,
}

impl AccountObservation {
    pub fn new(account_id: Option<String>, record_version: Option<u64>) -> Self {
        Self {
            account_id,
            person_id: None,
            record_version,
        }
    }
}

/// Whether this tick verified the identity behind the credential handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialResolution {
    Verified,
    Unverified,
}

/// One handle-scoped fetch result.
///
/// The credential observation is independent of `usage`, so an account swap is
/// still visible when the upstream usage request fails.
#[derive(Debug)]
pub struct FetchAttempt {
    pub observed: Option<AccountObservation>,
    pub source: Option<String>,
    pub usage: Result<Usage, FetchError>,
    /// Wall time when the returned value was read from its authoritative source.
    ///
    /// Normally absent because the refresher records completion time itself. A
    /// provider serving an upstream-owned cache sets this so published
    /// `fetchedAt` does not pretend the cached value was observed during this
    /// fetch attempt.
    pub value_observed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Until when the value may be shown. Normally absent: a reading is kept
    /// through failures without a limit. Set for a copy that another program
    /// stops updating without a sign.
    pub value_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Optional provider/account labels attached to a successful usage fetch.
    pub account_info: Option<AccountInfo>,
    /// Optional read-only reset inventory attached to a successful usage fetch.
    pub saved_resets: Option<SavedResets>,
    /// Prepaid balances and credit pools observed on this account, if the
    /// provider reports any.
    ///
    /// Kept beside `usage` rather than inside it because the two are different
    /// facts: a window is a share of a period, a pool is an amount with no
    /// period, and over-spending them fails in opposite directions -- one
    /// throttles and recovers by waiting, the other bills and recovers by
    /// paying.
    ///
    /// `None` means this provider has nothing to say about pools, which differs
    /// from an empty list. An empty list is a finding on the wire, since it says
    /// the provider was asked and reports none while the entry states nothing
    /// else.
    pub pools: Option<Vec<Pool>>,
    /// The slot may relax raw percentages only while this success remains fresh.
    pub relax_eligible: bool,
    pub credential_resolution: CredentialResolution,
    pub(crate) vault_failure: Option<VaultGetError>,
    /// Origin when the lane can use more than one kind of credential.
    pub(crate) credential_kind: Option<CredentialKind>,
    /// Set when the upstream refused this fetch as rate limited (HTTP 429), so
    /// the scheduler can use the upstream's requested wait, within its own
    /// bounds, rather than retrying on the generic transient ladder. `None` for every other outcome.
    ///
    /// Carried beside the error rather than inside `FetchError`, because the
    /// error's variant decides stale-serving and auth reporting for every
    /// provider, and this only informs WHEN the next attempt is made.
    pub rate_limited: Option<RateLimited>,
    /// Delay set by the source itself, rather than a provider's HTTP header.
    pub(crate) retry_after: Option<std::time::Duration>,
    /// What this poll says about the account's limits and saved resets, for the
    /// rule that uses saved resets. Only ChatGPT and Claude state it.
    pub limit_reading: Option<crate::saved_resets::LimitReading>,
    /// The provider answered 401, or the vault says that the account has to
    /// sign in again: it can't take work until somebody does. A 403 isn't
    /// enough, because it can also refuse just this request.
    pub sign_in_rejected: bool,
    /// Which of the account's allowances was read, for a provider whose
    /// credential or settings can select another one, such as another team's
    /// budget. Never published. Readings of two allowances are never compared,
    /// and one never stands in for the other.
    pub(crate) allowance: Option<String>,
    /// This failed attempt shows that the figures held so far say nothing any
    /// more, so they go, although the failure is one that passes.
    pub(crate) withdraws_held: bool,
}

/// What an upstream said about its rate limit when it answered HTTP 429.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimited {
    /// The `retry-after` response header as seconds from when the refusal
    /// arrived, exactly as the upstream stated it: an HTTP-date a second or more
    /// in the past reads as negative, and nothing is clamped here. `None` when the header
    /// was absent or unparseable. Whether a value is believable is the
    /// scheduler's decision, so an absurd one can fall back to a default there.
    pub retry_after_secs: Option<i64>,
}

impl FetchAttempt {
    pub fn success(
        observed: Option<AccountObservation>,
        source: impl Into<String>,
        usage: Usage,
    ) -> Self {
        Self {
            observed,
            source: Some(source.into()),
            usage: Ok(usage),
            value_observed_at: None,
            value_expires_at: None,
            account_info: None,
            saved_resets: None,
            pools: None,
            relax_eligible: false,
            credential_resolution: CredentialResolution::Verified,
            vault_failure: None,
            credential_kind: None,
            rate_limited: None,
            retry_after: None,
            limit_reading: None,
            sign_in_rejected: false,
            allowance: None,
            withdraws_held: false,
        }
    }

    pub fn failure(
        observed: Option<AccountObservation>,
        source: Option<String>,
        error: FetchError,
    ) -> Self {
        let sign_in_rejected = error.is_unauthorized_status();
        Self {
            observed,
            source,
            usage: Err(error),
            value_observed_at: None,
            value_expires_at: None,
            account_info: None,
            saved_resets: None,
            pools: None,
            relax_eligible: false,
            credential_resolution: CredentialResolution::Verified,
            vault_failure: None,
            credential_kind: None,
            rate_limited: None,
            retry_after: None,
            limit_reading: None,
            sign_in_rejected,
            allowance: None,
            withdraws_held: false,
        }
    }

    pub fn unverified_vault_failure(error: VaultGetError) -> Self {
        let sign_in_rejected = matches!(error, VaultGetError::AuthRequired);
        let fetch_error = match error {
            VaultGetError::Transient => {
                FetchError::Upstream("credential vault temporarily unavailable".to_string())
            }
            VaultGetError::Unreachable => {
                FetchError::Upstream("credential vault did not answer".to_string())
            }
            VaultGetError::Locked => FetchError::Upstream(
                "Run `ck auth unlock`. The Credential Vault is locked.".to_string(),
            ),
            // A record exists for this handle in both cases -- it was minted
            // deliberately -- so neither is an absent credential. One needs a
            // login, the other cannot be served at all. The case where NO
            // record exists is `NotFound` below, and it was carved out of
            // `Permanent` for exactly that reason: this comment used to cover
            // it and was wrong about it.
            VaultGetError::AuthRequired => FetchError::CredentialUnusable(
                "Sign in again with `ck auth login`. This sign-in has ended.".to_string(),
            ),
            VaultGetError::Permanent => {
                FetchError::CredentialUnusable("vault credential is unavailable".to_string())
            }
            // The handle names nothing: no credential exists for it, which is
            // what a handle becomes when its credential is removed and the
            // handle is left configured. Reported as ABSENT rather than
            // unusable, because there is nothing here to fix -- no login
            // restores an account that was deleted, and calling it unusable
            // sends an operator looking for a broken credential that no longer
            // exists.
            VaultGetError::NotFound => FetchError::NoSession(
                "no credential exists for this handle; it names a removed record".to_string(),
            ),
            // A credential that exists and is empty. Reported as unusable
            // rather than as a malformed reply, because the reply was not
            // malformed -- the record is. It names its own cause, since an
            // absent credential is closed by logging in while this one means
            // something wrote a value that should never have been writable.
            VaultGetError::EmptyPayload => FetchError::CredentialUnusable(
                "vault served an empty credential for this handle".to_string(),
            ),
            // A record the vault will not serve. Unusable rather than absent:
            // the credential exists, so the remedy is not to create one.
            VaultGetError::Corrupt => FetchError::CredentialUnusable(
                "vault holds a corrupt or quarantined record for this handle".to_string(),
            ),
            VaultGetError::FailClosed => {
                FetchError::Decode("credential vault rejected the request".to_string())
            }
            // The credential module is not registered on the daemon. For a
            // per-credential fetch that is retried like an outage: while a vault
            // is away (restarted, briefly removed from the config), the scheduler
            // keeps the last reading as stale if the last good listing shows the
            // same sign-in.
            VaultGetError::Unavailable => FetchError::Upstream(
                "credential vault is not registered on this daemon".to_string(),
            ),
        };
        Self {
            observed: None,
            source: None,
            usage: Err(fetch_error),
            value_observed_at: None,
            value_expires_at: None,
            account_info: None,
            saved_resets: None,
            pools: None,
            relax_eligible: false,
            credential_resolution: CredentialResolution::Unverified,
            vault_failure: Some(error),
            credential_kind: None,
            rate_limited: None,
            retry_after: None,
            limit_reading: None,
            sign_in_rejected,
            allowance: None,
            withdraws_held: false,
        }
    }

    /// The vault lists every refused credential as an ended sign-in, but a key or
    /// a web session that a person stored isn't renewed by `ck auth login`, so
    /// name the step that replaces it. `handle` is what was fetched.
    pub(crate) fn name_ended_deposit(&mut self, handle: &CredentialHandle) {
        let ended_in_vault =
            self.sign_in_rejected && self.credential_resolution == CredentialResolution::Unverified;
        if !ended_in_vault || !handle.is_vault() {
            return;
        }
        self.usage = Err(match CredentialKind::of_vault_record(handle) {
            CredentialKind::Web => FetchError::known(
                "Store a new web sign-in with `ck auth put`. This one has ended.".to_string(),
                KnownCause::WebLoginEnded(LoginLegacy::Unusable),
            ),
            CredentialKind::Key => FetchError::CredentialUnusable(
                "Store a new key with `ck auth put`. The provider refused this one.".to_string(),
            ),
            CredentialKind::SignIn | CredentialKind::Local(_) => return,
        });
    }

    /// Record that the upstream refused this fetch as rate limited.
    pub fn with_rate_limited(mut self, rate_limited: Option<RateLimited>) -> Self {
        self.rate_limited = rate_limited;
        self
    }

    pub(crate) fn with_retry_after(mut self, delay: std::time::Duration) -> Self {
        self.retry_after = Some(delay);
        self
    }

    /// Attach what this poll says about the account's limits and saved resets.
    pub fn with_limit_reading(mut self, reading: crate::saved_resets::LimitReading) -> Self {
        self.limit_reading = Some(reading);
        self
    }

    /// Say which allowance of the account this attempt was for.
    pub(crate) fn with_allowance(mut self, allowance: Option<String>) -> Self {
        self.allowance = allowance;
        self
    }

    /// Say whether the figures held so far go; see the field.
    pub(crate) fn withdrawing_held(mut self, withdraws: bool) -> Self {
        self.withdraws_held = withdraws;
        self
    }

    /// Preserve the source's wall timestamp when serving its cached value.
    pub fn with_value_observed_at(mut self, observed_at: chrono::DateTime<chrono::Utc>) -> Self {
        self.value_observed_at = Some(observed_at);
        self
    }

    /// Withhold the value once this time has passed, also when no later poll
    /// brings another one.
    pub fn with_value_expires_at(mut self, expires_at: chrono::DateTime<chrono::Utc>) -> Self {
        self.value_expires_at = Some(expires_at);
        self
    }

    /// Attach account labels discovered while resolving the credential.
    pub fn with_account_info(mut self, account_info: Option<AccountInfo>) -> Self {
        self.account_info = account_info.filter(|info| !info.is_empty());
        self
    }

    /// Attach a successful read-only reset inventory without changing mutation policy.
    pub fn with_saved_resets(mut self, saved_resets: Option<SavedResets>) -> Self {
        self.saved_resets = saved_resets;
        self
    }

    /// Record that a banked-reset tick found this account eligible for read-time
    /// relaxation.
    ///
    /// **This is not a general-purpose flag, and a provider should not reach for
    /// it.** Setting it true makes the read path publish `usedPercent: 0` for an
    /// account whose real usage is higher, moving the reported figure to
    /// `rawUsedPercent`. Consumers pace on the zero, so an unearned true tells a
    /// router that an exhausted account is idle.
    ///
    /// The only thing entitled to set it is a reset tick that established every
    /// condition in `codex_resets::reporting_eligible` — armed, below the wall,
    /// no consume attempted this tick, nothing pending in the journal, and the
    /// journal writable. Passing a bare `true` from anywhere else asserts all
    /// five without having checked any.
    ///
    /// The type cannot enforce that, which is why it is said here: the value
    /// arrives as a `bool` and every caller looks identical at this boundary.
    pub fn with_relax_eligible(mut self, relax_eligible: bool) -> Self {
        self.relax_eligible = relax_eligible;
        self
    }

    /// Adapt an existing single-credential provider body while preserving its
    /// normalization and error mapping. The refresher still rebuilds the served
    /// entry from this envelope.
    pub fn from_provider_usage(result: Result<ProviderUsage, FetchError>) -> Self {
        match result {
            Ok(entry) => {
                // `Some(AccountObservation { account_id: None, .. })` means the
                // credential was resolved and explicitly exposes no account label.
                // Outer `None` is reserved for an unavailable observation.
                let observed = Some(AccountObservation::new(entry.account, None));
                let source = entry.source;
                let account_info = entry.account_info;
                let saved_resets = entry.saved_resets;
                let usage = entry.usage.ok_or_else(|| {
                    FetchError::Decode("provider returned a healthy entry without usage".into())
                });
                Self {
                    observed,
                    source,
                    usage,
                    value_observed_at: None,
                    value_expires_at: None,
                    account_info,
                    saved_resets,
                    pools: entry.spend,
                    relax_eligible: false,
                    credential_resolution: CredentialResolution::Verified,
                    vault_failure: None,
                    credential_kind: None,
                    rate_limited: None,
                    retry_after: None,
                    limit_reading: None,
                    sign_in_rejected: false,
                    allowance: None,
                    withdraws_held: false,
                }
            }
            Err(error) => Self::failure(None, None, error),
        }
    }
}

/// A provider's handle enumeration and handle-scoped usage fetch.
#[async_trait]
pub trait UsageProvider: Send + Sync {
    /// Stable provider name (for example, `codex`).
    fn name(&self) -> &str;

    /// Read the provider's known credential handles from local configuration.
    /// This must never perform network I/O. Providers with one existing local
    /// credential source use the default implicit handle.
    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![CredentialHandle::implicit()])
    }

    /// Resolve and fetch one credential handle.
    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt;

    /// Redeem only through the selected account's credential lane. Providers
    /// without saved resets never perform a mutation through this hook.
    /// `kind` is the caller's requested saved-reset kind, for a provider that
    /// has more than one. `person_id` is the person within the account, for
    /// a Codex workspace split into seats; `None` for every other account.
    async fn use_saved_reset(
        &self,
        _handle: &CredentialHandle,
        _account_id: &str,
        _person_id: Option<&str>,
        _request_id: &str,
        _kind: Option<&str>,
    ) -> crate::codex_resets::SavedResetResult {
        crate::codex_resets::SavedResetResult::before_post(
            crate::codex_resets::SavedResetError::UnsupportedProvider,
        )
    }

    /// Accounts for which this provider sent an automatic saved-reset request
    /// since the last call. The scheduler polls them at once: the held reading
    /// is from before the reset, and reply readings can't replace it.
    fn take_redeemed_accounts(&self) -> Vec<String> {
        Vec::new()
    }

    /// The journal that every use of this provider's saved resets goes through,
    /// opened when it's first needed. `None` for a provider without saved
    /// resets, or when the journal can't be used.
    fn reset_journal(&self) -> Option<std::sync::Arc<crate::codex_resets::ResetCoordinator>> {
        None
    }

    /// Send a use of a saved reset that the shared rule decided. The provider
    /// only sends: it names exactly the reset in `order` and decides nothing.
    async fn send_saved_reset(
        &self,
        _order: crate::saved_resets::SavedResetOrder,
    ) -> crate::saved_resets::OrderResult {
        crate::saved_resets::OrderResult::Failed
    }

    /// The saved resets that this provider's older settings used since the last
    /// call, for the notice to the person.
    fn take_automatic_uses(&self) -> Vec<crate::saved_resets::AutomaticUse> {
        Vec::new()
    }

    /// Whether this provider authenticates with a web session cookie, which it
    /// reads from a `cookie:<domain>` vault deposit.
    fn is_cookie_based(&self) -> bool {
        false
    }
}

/// Why a provider could not produce usage. Always foldable into a degraded
/// entry; never aborts the response array.
///
/// The variants divide on a question a consumer needs answered and cannot ask
/// any other way: **was a credential found?** A provider nobody configured on
/// this host is a permanent, correct state with nothing to fix, while a
/// provider whose credential was found and then failed is the only kind that
/// can indicate something broke. Both used to be [`Self::NoSession`], so both
/// rendered as "not connected" and the second was invisible.
///
/// Keep the distinction honest at each construction site: choose the variant by
/// what was actually established there, not by which message reads best.
#[derive(Debug, Clone)]
pub enum FetchError {
    /// No credential was found at all: the environment variable is unset, the
    /// file is absent, the browser holds no cookie. Nothing is broken and
    /// nothing is actionable.
    NoSession(String),
    /// A credential was found but cannot be used as it stands -- incomplete,
    /// empty, malformed, or refused by the credential store. Distinct from
    /// [`Self::NoSession`] because someone configured this and it needs
    /// fixing, and from [`Self::Unauthorized`] because no upstream rejected it:
    /// the problem is visible locally.
    CredentialUnusable(String),
    /// The credential works and the account genuinely has no quota to report
    /// (no plan, or a plan that publishes no windows). Not a failure: there is
    /// nothing to fix and nothing to alert on.
    NoQuotaReported(String),
    /// A local program this provider reads its usage from is not running.
    ///
    /// Distinct from [`Self::NoSession`] on the axis that matters to anything
    /// keying on the class: NoSession is a stable fact about the host, and a
    /// consumer may reasonably treat it as "this provider does not exist here"
    /// and discard what it knows. This one changes when a person opens or
    /// closes an application, so a provider reported that way would appear and
    /// disappear on a cadence driven by desktop activity no consumer can see.
    ///
    /// Distinct from [`Self::Upstream`] because nothing upstream failed and
    /// nothing was contacted. Reporting it that way would work -- both are
    /// transient -- but it spends the meaning of a class someone relies on when
    /// debugging a genuine network or endpoint failure.
    ///
    /// Transient by classification: the program may be running again at any
    /// moment, and a cached window stays served meanwhile.
    LocalSourceUnavailable(String),
    /// The session exists but is expired or rejected (401/403).
    Unauthorized(String),
    /// Numeric provider HTTP status retained for auth-failure reporting, beside
    /// whatever the refusal said for itself.
    ///
    /// THE CODE ALONE IS NOT A VERDICT, which is the whole reason this variant
    /// keeps the number: a 403 is a challenge, an entitlement withdrawal, an
    /// account suspension or an expired session, and only the upstream's own words
    /// separate them. The body was already being read here to drain the connection
    /// and then discarded, so the diagnosis was thrown away at the one point it
    /// existed. Measured live: a `claude` account dark on `provider returned HTTP
    /// 403` while the credential store reported that record active with hours of
    /// access remaining -- a refusal of a healthy credential, with nothing on the
    /// wire to say why.
    ///
    /// The excerpt is empty when the upstream sent no body, rendered as
    /// `(no response body)` to match the `Unauthorized` phrasing, so "said nothing"
    /// and "we did not look" stay distinguishable.
    ProviderStatus(u16, String),
    /// An error reaching the service, with the old upstream class and detail.
    Unreachable(String),
    /// The provider answered but the fetch failed.
    Upstream(String),
    /// The origin knows a specific cause in addition to the old error shape.
    Known(Known),
    /// An upstream failure with a fixed, user-facing instruction, not reply text.
    UpstreamAction(&'static str),
    /// The response was not the shape we expected.
    Decode(String),
    /// This module failed, not the provider.
    ///
    /// Distinct from [`Self::Decode`] because the two name different culprits
    /// and different actions. A decode failure says the upstream changed its
    /// payload and someone should watch for their fix; this says the defect is
    /// here and should be reported against this module. Folding a crash of ours
    /// into a decode failure sends the reader to the wrong codebase.
    ///
    /// Currently reached from one place: when a provider's fetch panics, the
    /// background refresh loop catches it and reports it as this. Use it for any
    /// other failure whose cause is this module's own state rather than anything
    /// the upstream sent -- but choose it because that is what happened, not to
    /// avoid naming a provider: a defect filed against the wrong codebase costs
    /// more than an unhelpful class name.
    Internal(String),
}

impl FetchError {
    pub(crate) fn known(detail: String, cause: KnownCause) -> Self {
        Self::Known(Known { cause, detail })
    }

    pub(crate) fn is_legacy(&self, legacy: Legacy) -> bool {
        match self {
            Self::CredentialUnusable(_) => legacy == Legacy::Unusable,
            Self::Unauthorized(_) => legacy == Legacy::Unauthorized,
            Self::LocalSourceUnavailable(_) => legacy == Legacy::LocalUnavailable,
            Self::Upstream(_) | Self::Unreachable(_) => legacy == Legacy::Upstream,
            Self::Known(known) => known.cause.legacy() == legacy,
            _ => false,
        }
    }

    /// Name the stage that produced this error, preserving its variant.
    ///
    /// For providers making several calls per fetch, where every call can fail
    /// the same way and the published error names none of them. An unnamed
    /// failure is compatible with every explanation, so the cheapest one wins by
    /// default -- an opencode HTTP 500 read as a site outage for weeks when it
    /// was one of three server functions, the other two answering on the same
    /// cookie.
    ///
    /// The variant is deliberately preserved rather than rebuilt: it decides
    /// transient versus non-transient, so a helper that "helpfully" normalised it
    /// would silently change whether a cached window survives the failure.
    ///
    /// `ProviderStatus` used to be returned untouched, justified here by its
    /// carrying "a bare code with no message to prefix". That reason was true of
    /// the alternative considered -- replacing the code WITH a string, which would
    /// have lost the number auth-failure reporting reads -- and false of the one
    /// that was not: adding a field beside it, which loses nothing. It now carries
    /// the refusal body and takes a stage prefix like every other variant.
    pub fn stage(self, stage: &str) -> Self {
        match self {
            Self::NoSession(m) => Self::NoSession(format!("{stage}: {m}")),
            Self::CredentialUnusable(m) => Self::CredentialUnusable(format!("{stage}: {m}")),
            Self::NoQuotaReported(m) => Self::NoQuotaReported(format!("{stage}: {m}")),
            Self::LocalSourceUnavailable(m) => {
                Self::LocalSourceUnavailable(format!("{stage}: {m}"))
            }
            Self::Unauthorized(m) => Self::Unauthorized(format!("{stage}: {m}")),
            Self::Upstream(m) => Self::Upstream(format!("{stage}: {m}")),
            Self::Unreachable(m) => Self::Unreachable(format!("{stage}: {m}")),
            Self::Known(known) => Self::known(format!("{stage}: {}", known.detail), known.cause),
            Self::UpstreamAction(_) => self,
            Self::Decode(m) => Self::Decode(format!("{stage}: {m}")),
            Self::Internal(m) => Self::Internal(format!("{stage}: {m}")),
            Self::ProviderStatus(code, body) => {
                Self::ProviderStatus(code, format!("{stage}: {body}"))
            }
        }
    }
}

impl FetchError {
    /// Whether the upstream answered 401. A local sign-in's 401 and 403 share
    /// one variant, whose text begins with the status.
    fn is_unauthorized_status(&self) -> bool {
        match self {
            Self::ProviderStatus(status, _) => *status == 401,
            Self::Unauthorized(detail) => detail.starts_with("HTTP 401"),
            Self::Known(known) if known.cause.legacy() == Legacy::Unauthorized => {
                known.detail.starts_with("HTTP 401")
            }
            _ => false,
        }
    }

    /// A stable, machine-readable name for this failure, published beside the
    /// human-readable message.
    ///
    /// The message itself is prose with no stability promise -- consumers are
    /// told not to branch on it -- so without this there is no way to ask "is
    /// this provider unconfigured, or did it break?" and a provider that failed
    /// today is indistinguishable from one nobody ever set up.
    ///
    /// Derived from the variant rather than from the text, so it cannot drift
    /// from the taxonomy it names. New classes may be added: a consumer must
    /// render an unrecognised class as a degraded entry with an unknown reason
    /// rather than dropping it or folding it into any existing bucket.
    pub fn error_class(&self) -> &'static str {
        match self {
            Self::NoSession(_) => "credential_absent",
            Self::CredentialUnusable(_) => "credential_unusable",
            Self::NoQuotaReported(_) => "no_quota_reported",
            Self::LocalSourceUnavailable(_) => "local_source_unavailable",
            Self::Unauthorized(_) | Self::ProviderStatus(401 | 403, _) => "credential_rejected",
            Self::ProviderStatus(..)
            | Self::Upstream(_)
            | Self::Unreachable(_)
            | Self::UpstreamAction(_) => "upstream_failed",
            Self::Known(known) => known.cause.legacy().class(),
            Self::Decode(_) => "decode_failed",
            Self::Internal(_) => "internal_error",
        }
    }
}

/// Cap on the detail carried by a published error message.
///
/// Generous enough for any message this codebase writes, and for the 200-char
/// response excerpt that non-2xx failures deliberately carry, so bounding here
/// costs no diagnostic detail in practice. It exists for the messages this
/// codebase does *not* write: a decode failure quotes the offending value
/// verbatim, and that value comes from the upstream.
const MAX_ERROR_DETAIL_BYTES: usize = 1024;

/// Whether a failure class means a stored credential that used to work has
/// stopped working.
///
/// Answers a narrower question than "did this fail": the caller wants the
/// failures a person can act on by signing in again. A provider nobody
/// configured, an upstream having an outage, an account with no plan, and a
/// defect in this module are all failures that no amount of re-authenticating
/// would fix.
///
/// Unrecognised classes are **not** counted. That direction is deliberate: this
/// feeds a number whose whole value is that it stays near zero until something
/// needs attention, and a class that defaults to counting would inflate it for
/// reasons the reader cannot see. The fence against silently dropping a class
/// that *should* count is
/// `every_error_class_is_classified_for_credential_staleness`, which fails when
/// a new class appears here unjudged.
/// Whether a failure class means "nothing is configured here" rather than
/// "something is wrong here".
///
/// The distinction is what an operator should do: nothing, or investigate. On a
/// typical host most providers have no credential at all -- a machine that uses
/// four services still has adapters for thirty-five -- so folding those in with
/// real failures makes any count of them a permanent alarm, where one genuine
/// failure moves the number by one against a baseline nobody reads.
///
/// Asked as "which classes are expected" rather than "which are problems", so a
/// class added to the taxonomy later is treated as actionable until someone
/// decides otherwise. The exhaustive test over the taxonomy makes that decision
/// explicit rather than defaulted.
pub fn class_is_expected_absence(class: &str) -> bool {
    match class {
        // No credential was ever found. The correct and permanent state on a
        // host that does not use the service.
        "credential_absent" => true,
        // The credential worked and the account has no quota to report -- a
        // plan without metered windows, say. Nothing to fix.
        "no_quota_reported" => true,
        // A credential exists and something about this host stops it working.
        "credential_unusable" => false,
        // The upstream saw the credential and refused it.
        "credential_rejected" => false,
        // The upstream could not be reached or errored.
        "upstream_failed" => false,
        // The response arrived and could not be read.
        "decode_failed" => false,
        // A local program this provider reads from is not running. Expected in
        // the moment, but it is a state the operator can change, and the entry
        // is served stale rather than degraded while it lasts.
        "local_source_unavailable" => false,
        // Our own defect.
        "internal_error" => false,
        _ => false,
    }
}

pub fn class_means_credential_stopped_working(class: &str) -> bool {
    match class {
        // The upstream saw the credential and refused it.
        "credential_rejected" => true,
        // A credential was found and cannot be used as it stands.
        "credential_unusable" => true,
        // NOT decode_failed, and this used to be. The reason it was here -- that
        // several cookie providers have no explicit signed-out detection, so an
        // expired session reaches us as an unparseable page -- was true when
        // written and is not now: every one of the nine either constructs
        // Unauthorized itself or reaches it through the 401 mapping.
        //
        // Measured the day it was removed. qwen-cloud reported decode_failed
        // from a LIVE session (HTTP 200 on the real URL, no redirect, valid
        // ticket cookie, authenticated console block present) because the
        // upstream moved its CSRF token. Counting that as a stale login told the
        // operator to re-authenticate a working session -- the fail-open
        // direction on an observability surface, since it sends someone to do a
        // thing that cannot help and looks like it should have.
        //
        // A parse failure is a statement about a PAYLOAD. Reading it as a
        // statement about a CREDENTIAL is what made an upstream change look like
        // a user problem.
        "decode_failed" => false,
        // No credential was ever found: not logged in, which is the correct and
        // permanent state on a host that does not use the service.
        "credential_absent" => false,
        // The credential worked; the account simply has no quota to report.
        "no_quota_reported" => false,
        // The upstream could not be reached or errored. A site outage is not an
        // expired login, and signing in again would change nothing.
        "upstream_failed" => false,
        // Our own defect. Reporting it as a credential problem would send the
        // reader to re-authenticate a working account.
        "internal_error" => false,
        _ => false,
    }
}

impl std::fmt::Display for FetchError {
    /// This text is published: it becomes the `error` field of a degraded entry,
    /// which consumers read and at least one stores. So the detail is bounded
    /// here, at the single point where any variant becomes wire text, rather
    /// than at each of the sites that construct one.
    ///
    /// Slot diagnostics shorten this text further for health and stderr.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let detail = |m: &String| crate::text::truncate_for_wire(m, MAX_ERROR_DETAIL_BYTES);
        match self {
            Self::NoSession(m) => write!(f, "no session: {}", detail(m)),
            Self::CredentialUnusable(m) => write!(f, "credential unusable: {}", detail(m)),
            Self::NoQuotaReported(m) => write!(f, "no quota reported: {}", detail(m)),
            // Says what is missing rather than that something failed, because
            // nothing did: the program this reads from is simply not running.
            Self::LocalSourceUnavailable(m) => write!(f, "local source unavailable: {}", detail(m)),
            Self::Unauthorized(m) => write!(f, "unauthorized: {}", detail(m)),
            Self::ProviderStatus(status, body) => {
                let body = body.trim();
                if body.is_empty() {
                    write!(f, "provider returned HTTP {status} (no response body)")
                } else {
                    write!(
                        f,
                        "provider returned HTTP {status}: {}",
                        detail(&body.to_string())
                    )
                }
            }
            Self::Upstream(m) | Self::Unreachable(m) => write!(f, "upstream error: {}", detail(m)),
            Self::Known(known) => write!(
                f,
                "{}: {}",
                known.cause.legacy().prefix(),
                detail(&known.detail)
            ),
            Self::UpstreamAction(message) => f.write_str(message),
            Self::Decode(m) => write!(f, "decode error: {}", detail(m)),
            Self::Internal(m) => write!(f, "internal error: {}", detail(m)),
        }
    }
}

impl std::error::Error for FetchError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The message a decode failure carries is written by `serde_json`, not by
    /// this codebase: it quotes the value it choked on verbatim and does not
    /// bound it. Since that value comes from the upstream, the published string
    /// inherits whatever size the upstream chose.
    #[test]
    fn a_decode_failure_over_upstream_text_publishes_a_bounded_string() {
        #[derive(serde::Deserialize, Debug)]
        struct Window {
            #[allow(dead_code)]
            window_minutes: u64,
        }

        // A number was expected and a very long string arrived.
        let body = format!(r#"{{"window_minutes":"{}"}}"#, "A".repeat(200_000));
        let parse_error = serde_json::from_str::<Window>(&body)
            .expect_err("a string where a number belongs must fail to parse");

        // Pin the premise rather than assuming it: the error really does carry
        // the upstream's text, so this test would be meaningless if serde ever
        // stopped echoing it.
        let raw = parse_error.to_string();
        assert!(
            raw.len() > 100_000,
            "premise: serde echoes the value: {}",
            raw.len()
        );

        let published = FetchError::Decode(raw).to_string();

        assert!(
            published.len() < 2_000,
            "published {} bytes: the wire string is unbounded",
            published.len()
        );
        // Not vacuous: bounding must not empty the message. The classification
        // and the start of the detail survive, and the cut is announced.
        assert!(published.starts_with("decode error: invalid type"));
        assert!(published.contains("more bytes]"), "truncation is named");
    }

    /// Every variant must name a class, and the mapping is what a consumer
    /// branches on once it reaches the wire.
    ///
    /// Written as a match on a constructed value of each variant rather than a
    /// list of expected strings: adding a variant to `FetchError` fails to
    /// compile here, so a new failure kind cannot reach consumers unclassified.
    #[test]
    fn every_failure_kind_names_a_class() {
        let cases = [
            FetchError::NoSession("x".into()),
            FetchError::CredentialUnusable("x".into()),
            FetchError::NoQuotaReported("x".into()),
            FetchError::LocalSourceUnavailable("x".into()),
            FetchError::Internal("x".into()),
            FetchError::Unauthorized("x".into()),
            FetchError::ProviderStatus(401, String::new()),
            FetchError::ProviderStatus(500, String::new()),
            FetchError::Upstream("x".into()),
            FetchError::Unreachable("x".into()),
            FetchError::known("x".into(), KnownCause::NeedsOwner),
            FetchError::UpstreamAction("Try again later."),
            FetchError::Decode("x".into()),
        ];

        for case in &cases {
            // The exhaustiveness fence: a new variant breaks this match, and the
            // author has to decide its class rather than inherit one.
            let expected = match case {
                FetchError::NoSession(_) => "credential_absent",
                FetchError::CredentialUnusable(_) => "credential_unusable",
                FetchError::NoQuotaReported(_) => "no_quota_reported",
                FetchError::LocalSourceUnavailable(_) => "local_source_unavailable",
                FetchError::Unauthorized(_) | FetchError::ProviderStatus(401 | 403, _) => {
                    "credential_rejected"
                }
                FetchError::ProviderStatus(..)
                | FetchError::Upstream(_)
                | FetchError::Unreachable(_)
                | FetchError::UpstreamAction(_) => "upstream_failed",
                FetchError::Known(_) => "credential_unusable",
                FetchError::Decode(_) => "decode_failed",
                FetchError::Internal(_) => "internal_error",
            };
            assert_eq!(case.error_class(), expected, "{case:?}");
        }

        // Not vacuous: the classes genuinely divide the population, so this
        // cannot pass by mapping everything to one string.
        let distinct: std::collections::BTreeSet<_> =
            cases.iter().map(FetchError::error_class).collect();
        assert_eq!(distinct.len(), 8);

        // The load-bearing split: an absent credential and a broken one must
        // never share a class, since only the second is worth acting on.
        assert_ne!(
            FetchError::NoSession("x".into()).error_class(),
            FetchError::CredentialUnusable("x".into()).error_class(),
        );

        // A crash of ours and a malformed upstream payload name different
        // culprits, so a reader is sent to the right codebase.
        assert_ne!(
            FetchError::Internal("x".into()).error_class(),
            FetchError::Decode("x".into()).error_class(),
        );
    }

    /// Every class must be judged explicitly for whether it means a stored
    /// credential stopped working.
    ///
    /// `class_means_credential_stopped_working` ends in a catch-all returning
    /// false, which is the safe default for an unknown value arriving from
    /// elsewhere but would silently swallow a class added *here* -- so a new
    /// failure kind could belong in that count and be omitted with nothing
    /// failing. This lists the judged classes separately: the exhaustive match
    /// below stops compiling when a variant is added, and the assertion fails
    /// when its class is missing from the list.
    #[test]
    fn every_error_class_is_classified_for_credential_staleness() {
        // Maintained by hand, deliberately: an author adding a class has to
        // decide which side it falls on and record it here.
        let judged = [
            "credential_absent",
            "credential_unusable",
            "credential_rejected",
            "no_quota_reported",
            // Judged as NOT a stale credential: the credential is untouched and
            // the program that reads it is simply not running.
            "local_source_unavailable",
            "upstream_failed",
            "decode_failed",
            "internal_error",
        ];

        let all = [
            FetchError::NoSession("x".into()),
            FetchError::CredentialUnusable("x".into()),
            FetchError::NoQuotaReported("x".into()),
            FetchError::LocalSourceUnavailable("x".into()),
            FetchError::Unauthorized("x".into()),
            FetchError::ProviderStatus(401, String::new()),
            FetchError::ProviderStatus(500, String::new()),
            FetchError::Upstream("x".into()),
            FetchError::Unreachable("x".into()),
            FetchError::known("x".into(), KnownCause::NeedsOwner),
            FetchError::UpstreamAction("Try again later."),
            FetchError::Decode("x".into()),
            FetchError::Internal("x".into()),
        ];

        for case in &all {
            // Fails to compile when a variant is added, so the list above cannot
            // fall behind the enum without someone noticing.
            match case {
                FetchError::NoSession(_)
                | FetchError::CredentialUnusable(_)
                | FetchError::NoQuotaReported(_)
                | FetchError::LocalSourceUnavailable(_)
                | FetchError::Unauthorized(_)
                | FetchError::ProviderStatus(..)
                | FetchError::Upstream(_)
                | FetchError::Unreachable(_)
                | FetchError::Known(_)
                | FetchError::UpstreamAction(_)
                | FetchError::Decode(_)
                | FetchError::Internal(_) => {}
            }

            let class = case.error_class();
            assert!(
                judged.contains(&class),
                "{class:?} reaches the wire but no one decided whether it means \
                 a credential stopped working; it would default to 'no'"
            );
        }

        // Not vacuous: the predicate genuinely separates the classes rather than
        // answering the same way for all of them.
        assert!(class_means_credential_stopped_working(
            "credential_rejected"
        ));
        assert!(!class_means_credential_stopped_working("credential_absent"));

        // An unknown class from anywhere else stays out of the count.
        assert!(!class_means_credential_stopped_working(
            "a_class_from_a_newer_build"
        ));
    }

    /// Every class must be judged explicitly for whether it means "nothing is
    /// configured here" rather than "something is wrong here".
    ///
    /// Same shape as the staleness judgement above and for the same reason:
    /// `class_is_expected_absence` ends in a catch-all, which is the right
    /// default for a value arriving from a newer build but would silently
    /// swallow a class added here. A new failure kind defaulting to "actionable"
    /// is the safe direction -- it shows up in a count somebody reads -- but it
    /// should be a decision rather than an accident.
    #[test]
    fn every_error_class_is_judged_for_expected_absence() {
        // Maintained by hand, deliberately: an author adding a class has to
        // decide which side it falls on and record it here.
        let judged = [
            // Expected: nothing is set up, and nothing is broken.
            "credential_absent",
            "no_quota_reported",
            // Actionable: a credential exists, or the upstream or this module
            // misbehaved.
            "credential_unusable",
            "credential_rejected",
            "local_source_unavailable",
            "upstream_failed",
            "decode_failed",
            "internal_error",
        ];

        let all = [
            FetchError::NoSession("x".into()),
            FetchError::CredentialUnusable("x".into()),
            FetchError::NoQuotaReported("x".into()),
            FetchError::LocalSourceUnavailable("x".into()),
            FetchError::Unauthorized("x".into()),
            FetchError::ProviderStatus(401, String::new()),
            FetchError::ProviderStatus(500, String::new()),
            FetchError::Upstream("x".into()),
            FetchError::Unreachable("x".into()),
            FetchError::known("x".into(), KnownCause::NeedsOwner),
            FetchError::UpstreamAction("Try again later."),
            FetchError::Decode("x".into()),
            FetchError::Internal("x".into()),
        ];

        for case in &all {
            // Fails to compile when a variant is added, so the list above cannot
            // fall behind the enum without someone noticing.
            match case {
                FetchError::NoSession(_)
                | FetchError::CredentialUnusable(_)
                | FetchError::NoQuotaReported(_)
                | FetchError::LocalSourceUnavailable(_)
                | FetchError::Unauthorized(_)
                | FetchError::ProviderStatus(..)
                | FetchError::Upstream(_)
                | FetchError::Unreachable(_)
                | FetchError::Known(_)
                | FetchError::UpstreamAction(_)
                | FetchError::Decode(_)
                | FetchError::Internal(_) => {}
            }

            let class = case.error_class();
            assert!(
                judged.contains(&class),
                "{class:?} reaches the wire but no one decided whether it means \
                 nothing is configured; it would default to 'actionable'"
            );
        }

        // The two that mean nothing needs doing.
        assert!(class_is_expected_absence("credential_absent"));
        assert!(class_is_expected_absence("no_quota_reported"));

        // And the one most easily confused with absence: a credential that
        // exists and cannot be used is a host somebody must fix, not a host
        // where nobody signed in. Getting this wrong hides exactly the failure
        // the split was built to surface.
        assert!(
            !class_is_expected_absence("credential_unusable"),
            "a broken credential must stay in the count an operator watches"
        );
        assert!(!class_is_expected_absence("credential_rejected"));
        assert!(!class_is_expected_absence("upstream_failed"));
        assert!(!class_is_expected_absence("decode_failed"));
        assert!(!class_is_expected_absence("internal_error"));
        assert!(!class_is_expected_absence("local_source_unavailable"));

        // An unknown class from a newer build is treated as actionable.
        assert!(!class_is_expected_absence("a_class_from_a_newer_build"));
    }

    /// Each vault outcome reaches the wire as its own statement.
    ///
    /// These four describe different situations with different remedies, and the
    /// published message is all an operator gets: a credential that is missing
    /// is closed by logging in, one that is present but empty means something
    /// wrote a value that should never have been writable, and a reply that
    /// could not be understood is a fault in the transport rather than in the
    /// record. Collapsing any pair sends whoever investigates to the wrong
    /// remedy while the entry still looks accounted for.
    #[test]
    fn each_vault_outcome_is_distinguishable_on_the_wire() {
        let published = |error: VaultGetError| {
            FetchAttempt::unverified_vault_failure(error)
                .usage
                .expect_err("a vault failure produces no usage")
                .to_string()
        };

        let all = [
            VaultGetError::Transient,
            VaultGetError::Unreachable,
            VaultGetError::Locked,
            VaultGetError::AuthRequired,
            VaultGetError::Permanent,
            VaultGetError::NotFound,
            VaultGetError::EmptyPayload,
            VaultGetError::Corrupt,
            VaultGetError::FailClosed,
            VaultGetError::Unavailable,
        ];

        // Fails to compile when a variant is added, so this cannot fall behind
        // the enum silently.
        for case in &all {
            match case {
                VaultGetError::Transient
                | VaultGetError::Unreachable
                | VaultGetError::Locked
                | VaultGetError::AuthRequired
                | VaultGetError::Permanent
                | VaultGetError::NotFound
                | VaultGetError::EmptyPayload
                | VaultGetError::Corrupt
                | VaultGetError::FailClosed
                | VaultGetError::Unavailable => {}
            }
        }

        let messages: Vec<String> = all.into_iter().map(published).collect();
        let mut unique = messages.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(
            unique.len(),
            messages.len(),
            "two vault outcomes publish the same text: {messages:?}"
        );

        // The distinction that prompted this: an empty credential is not an
        // absent one, and says so in words rather than only in a variant.
        let empty = published(VaultGetError::EmptyPayload);
        assert!(empty.contains("empty"), "{empty:?}");

        // Only the vault being briefly unreachable keeps the last good window;
        // an empty credential is a fault in the record, so retrying at speed
        // buys nothing.
        assert_eq!(
            crate::refresh::classify(
                &FetchAttempt::unverified_vault_failure(VaultGetError::Transient)
                    .usage
                    .unwrap_err()
            ),
            crate::refresh::FetchClass::Transient,
        );
        // A vault that stops being registered mid-life is an outage for a
        // per-credential fetch, so the lane keeps its last window and retries.
        assert_eq!(
            crate::refresh::classify(
                &FetchAttempt::unverified_vault_failure(VaultGetError::Unavailable)
                    .usage
                    .unwrap_err()
            ),
            crate::refresh::FetchClass::Transient,
        );
        assert_eq!(
            crate::refresh::classify(
                &FetchAttempt::unverified_vault_failure(VaultGetError::EmptyPayload)
                    .usage
                    .unwrap_err()
            ),
            crate::refresh::FetchClass::NonTransient,
        );
    }

    #[test]
    fn an_ordinary_error_message_is_published_verbatim() {
        // The bound must not disturb the messages this codebase writes, which
        // are the ones a reader normally sees.
        let published = FetchError::NoSession("gemini creds have no refresh_token".into());
        assert_eq!(
            published.to_string(),
            "no session: gemini creds have no refresh_token"
        );
    }
}
