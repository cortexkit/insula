//! Subc-free seam for resolving credentials from the external vault.
//!
//! Credential payloads are bearer secrets. Their formatting is
//! deliberately redacted, and vault errors are fixed classes with no upstream
//! text so provider degradation can never put secret material on the usage wire.

use std::cell::Cell;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;

use crate::model::AccountInfo;
use crate::provider::CredentialHandle;

/// One credential result served by the vault.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultCredential {
    pub payload: Vec<u8>,
    pub expires_at_ms: Option<i64>,
    pub record_version: u64,
    pub account_id: Option<String>,
    /// The person inside `account_id` this credential signs in as, for
    /// providers where one account (a shared ChatGPT workspace) holds several
    /// people. `None` means the vault doesn't know the person yet.
    pub person_id: Option<String>,
    pub project_id: Option<String>,
    pub email: Option<String>,
    pub org_name: Option<String>,
}

impl VaultCredential {
    /// Convert optional vault labels into the public account metadata shape.
    pub fn account_info(&self) -> Option<AccountInfo> {
        let info = AccountInfo {
            email: canonical_label(self.email.clone()),
            org_name: canonical_label(self.org_name.clone()),
            plan_type: None,
            subscription_renews_at: None,
            subscription_ends_at: None,
        };
        (!info.is_empty()).then_some(info)
    }
}

fn canonical_label(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

impl std::fmt::Debug for VaultCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultCredential")
            .field("payload", &"<redacted>")
            .field("expires_at_ms", &self.expires_at_ms)
            .field("record_version", &self.record_version)
            .field("account_id", &self.account_id)
            .field("person_id", &self.person_id)
            .field("project_id", &self.project_id)
            .field("email", &self.email)
            .field("org_name", &self.org_name)
            .finish()
    }
}

impl Drop for VaultCredential {
    fn drop(&mut self) {
        self.payload.fill(0);
    }
}

/// Secret-free behavior classes returned by a credential lookup.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VaultGetError {
    /// The vault answered that it can't serve the credential right now.
    Transient,
    /// The vault itself couldn't be read: no connection, no route or no answer
    /// in time. It says nothing about the credential, so the scheduler asks
    /// again sooner than after [`Self::Transient`].
    Unreachable,
    /// A password protects the vault, and nobody has unlocked it since it
    /// started. A repeat behaves as after [`Self::Transient`], but only a person
    /// can end it.
    Locked,
    AuthRequired,
    Permanent,
    /// No credential exists for this handle at all.
    ///
    /// Distinct from [`Self::Permanent`], which is the general "no retry will
    /// help" answer, because this one says something sharper: the handle names
    /// nothing. It is what a handle becomes when the credential behind it is
    /// removed and the handle is left configured -- a state no login fixes,
    /// because there is no account to log in to.
    ///
    /// The vault produces it only on a clean zero-row lookup; any FAILURE to
    /// read the store maps to a transient class instead, and a vault that is
    /// down answers nothing at all. So this cannot appear during an outage,
    /// which is what makes it safe to act on rather than merely report.
    NotFound,
    /// The lookup succeeded and carried no credential bytes.
    ///
    /// Separate from [`Self::Permanent`], which means no record exists, and from
    /// [`Self::FailClosed`], which means the reply could not be understood. This
    /// reply was understood and reported success while carrying nothing, so the
    /// remedies differ: an absent credential is a configuration gap the operator
    /// closes by logging in, whereas an empty one means something wrote a value
    /// that should never have been writable, and the record itself is evidence
    /// of that. Folding it into either neighbour discards that evidence.
    EmptyPayload,
    /// A record exists and the vault refuses to serve it, having found it
    /// corrupt or quarantined it.
    ///
    /// Retried like [`Self::Permanent`] -- neither clears without someone acting
    /// -- but reported separately, because the actions are opposites: an absent
    /// credential is created by logging in, while this one already exists and
    /// something damaged it. Reporting it as absent would send an operator to
    /// re-authenticate an account whose record is the evidence of a fault.
    Corrupt,
    FailClosed,
    /// The credential module is not registered on this daemon at all.
    ///
    /// A fact about the HOST rather than about any credential: the daemon
    /// answered that no module by that id exists (`unknown_module`) or that it
    /// was removed from the configuration (`module_removed`). This is what every
    /// host without a credential vault receives, which is the ordinary state of
    /// a fresh install -- so on a list it means "there is no vault here, use the
    /// local lanes", not "try again".
    ///
    /// Separate from [`Self::Transient`] because the two lead to opposite
    /// enumeration verdicts. A transient failure says the vault may answer next
    /// turn, so a process that has never heard from it must wait rather than
    /// read the silence as an empty inventory. This one says no vault will
    /// answer, and waiting would keep every local lane dark forever.
    ///
    /// For a per-credential fetch it is still retried like a transient
    /// condition: a vault that disappears mid-life should stale-serve the last
    /// window, not condemn the credential.
    Unavailable,
}

impl std::fmt::Debug for VaultGetError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Transient => "Transient",
            Self::Unreachable => "Unreachable",
            Self::Locked => "Locked",
            Self::AuthRequired => "AuthRequired",
            Self::Permanent => "Permanent",
            Self::NotFound => "NotFound",
            Self::EmptyPayload => "EmptyPayload",
            Self::Corrupt => "Corrupt",
            Self::FailClosed => "FailClosed",
            Self::Unavailable => "Unavailable",
        })
    }
}

impl std::fmt::Display for VaultGetError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Transient => "credential vault temporarily unavailable",
            Self::Unreachable => "credential vault did not answer",
            Self::Locked => "credential vault is locked",
            Self::AuthRequired => "credential requires authentication",
            Self::Permanent => "credential is unavailable",
            Self::NotFound => "no credential exists for this handle",
            Self::EmptyPayload => "credential vault served an empty credential",
            Self::Corrupt => "credential vault holds a corrupt or quarantined record",
            Self::FailClosed => "credential vault rejected the request",
            Self::Unavailable => "credential vault is not registered on this daemon",
        })
    }
}

impl std::error::Error for VaultGetError {}

/// Non-secret health of one vault record. Never carries credential bytes.
///
/// `record_version` is the change cursor: every import, replace, and refresh
/// commit bumps it, monotonically per record. `ready` is whether the record is
/// usable now, and is consulted only when neither side has a version to compare.
/// `stale_pending` is a latency predictor for the next get, not a health signal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialStatus {
    pub ready: bool,
    pub record_version: Option<u64>,
    pub stale_pending: Option<bool>,
}

/// One secret-free credential row visible through the caller's scoped grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedRowState {
    /// Vault-provided equality marker for the same key on different computers.
    pub same_key: Option<String>,
    /// Changes when the record behind the id is removed and stored anew, which
    /// also starts its `record_version` again. `None` from older vaults.
    pub incarnation: Option<String>,
    pub credential_id: String,
    pub credential_type: String,
    pub record_version: u64,
    pub state: String,
    /// The upstream account this row's credential belongs to, when the vault
    /// knows it. `None` means unknown, never "no account".
    pub account_id: Option<String>,
    /// The person inside `account_id` this row signs in as, when the vault
    /// knows it (ChatGPT workspace seats). `None` means not known yet, never
    /// "the same person as another row".
    pub person_id: Option<String>,
}

/// Rows and grant count returned by one scoped enumeration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedSnapshot {
    pub grants: u64,
    pub rows: Vec<ScopedRowState>,
}

/// Whether a vault listing carries the module's declared access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopedInventory {
    Recognised(ScopedSnapshot),
    /// A refusal, or a short listing whose rows may be read but cannot establish completeness.
    Unrecognised(Option<ScopedSnapshot>),
}

/// A GitHub reply read by the vault without releasing the sign-in token.
#[derive(Debug, PartialEq)]
pub struct CopilotUsage {
    pub status: u16,
    pub observed_at_ms: i64,
    pub usage: Option<serde_json::Value>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CopilotUsageError {
    Unsupported,
    RateLimited { retry_after_ms: u64 },
    Vault(VaultGetError),
}

/// Vault access supplied by the subc-aware module crate.
#[async_trait]
pub trait CredentialSource: Send + Sync {
    /// Resolve a credential by id under the caller's scoped grant.
    async fn get_scoped(
        &self,
        _credential_id: &str,
        _min_ttl_ms: u64,
    ) -> Result<VaultCredential, VaultGetError> {
        Err(VaultGetError::FailClosed)
    }

    /// Ask the vault to read Copilot quota for a stored GitHub sign-in.
    async fn copilot_usage(&self, _credential_id: &str) -> Result<CopilotUsage, CopilotUsageError> {
        Err(CopilotUsageError::Unsupported)
    }

    /// Whether Copilot usage is known to be unavailable on this binding.
    /// This does not open a route or probe the vault.
    fn copilot_usage_unsupported(&self) -> bool {
        false
    }

    /// Enumerate the credentials visible through the caller's scoped grants.
    async fn list_scoped(&self) -> Result<ScopedSnapshot, VaultGetError> {
        Err(VaultGetError::FailClosed)
    }

    /// Return a new enumeration only when a notification or fallback poll needs one.
    async fn refresh_scoped(&self) -> Option<Result<ScopedSnapshot, VaultGetError>> {
        Some(self.list_scoped().await)
    }

    /// The same after the computer slept: always ask for the list. A change during
    /// the sleep may have been announced to nobody, and a connection can die then
    /// without a sign, which only a question finds out.
    ///
    /// A source that watches for notices must ask through that watch, so that a
    /// list that fails here is asked for again.
    async fn refresh_scoped_after_sleep(&self) -> Option<Result<ScopedSnapshot, VaultGetError>> {
        Some(self.list_scoped().await)
    }

    /// Refresh the inventory, including whether the listing can establish completeness.
    async fn refresh_inventory(
        &self,
        after_sleep: bool,
    ) -> Option<Result<ScopedInventory, VaultGetError>> {
        let listing = if after_sleep {
            self.refresh_scoped_after_sleep().await
        } else {
            self.refresh_scoped().await
        };
        listing.map(|result| result.map(ScopedInventory::Recognised))
    }

    /// Wake the scheduler when the held inventory subscription receives a frame.
    async fn scoped_changed(&self) {
        std::future::pending::<()>().await;
    }

    /// CAS-guarded report for the exact scoped record version served.
    async fn report_auth_failure_scoped(
        &self,
        _credential_id: &str,
        _provider_status: u16,
        _record_version: u64,
    ) {
    }

    /// Plaintext metadata lookup without decrypting, refreshing, or auditing. An error means only that
    /// the lookup could not answer, not that the credential is invalid.
    async fn status_scoped(&self, _credential_id: &str) -> Result<CredentialStatus, VaultGetError> {
        Err(VaultGetError::FailClosed)
    }
}

/// The minimum remaining lifetime every provider asks for when it reads a
/// vault credential.
///
/// It exists so a token cannot expire in the middle of a fetch: without a
/// floor, a token with seconds left would reach the provider, come back 401,
/// and be reported to the vault as a dead credential. It sits well above the
/// fetch deadline for that reason.
///
/// IT ALSO DRIVES VAULT REFRESHES, which is why it is one named value and is
/// declared in the module manifest (`vault_refresh_on_read`). The vault
/// refreshes a credential whose remaining lifetime is under the caller's
/// floor, so with reads every refresher turn, insula's reads trigger the
/// refresh of each refreshable credential in roughly its last two minutes. The
/// vault's refresh cadence for those credentials is therefore partly this
/// module's schedule, and an analyst measuring it needs to know that.
pub const VAULT_READ_MIN_TTL_MS: u64 = 120_000;

/// The scheduled fetch that runs in the current task.
struct RunningFetch {
    handle: CredentialHandle,
    read: Cell<VaultRead>,
}

/// What the vault reads of a fetch's own credential came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VaultRead {
    /// The version of the record that the vault last served.
    pub(crate) served_version: Option<u64>,
    /// The vault's last verdict, even when an adapter rewords its technical error.
    pub(crate) failure: Option<VaultGetError>,
    /// The last read got no answer about the credential, because the vault
    /// itself couldn't be read.
    pub(crate) unread: bool,
    /// The last read brought no sign-in, for a reason that says nothing against
    /// it: the vault is busy, silent, locked or away.
    pub(crate) withheld: bool,
}

tokio::task_local! {
    static RUNNING_FETCH: RunningFetch;
}

/// Run a fetch of `handle` and return, beside its result, what its vault read
/// came to.
///
/// The scheduler needs the version to see that a credential was replaced, and
/// has to know when the vault couldn't be read at all. Many providers don't put
/// either in their result. Noting it where every vault read passes through means
/// that no provider can forget it.
pub(crate) async fn noting_vault_read<F: Future>(
    handle: CredentialHandle,
    fetch: F,
) -> (F::Output, VaultRead) {
    let running = RunningFetch {
        handle,
        read: Cell::default(),
    };
    RUNNING_FETCH
        .scope(running, async {
            let output = fetch.await;
            let read = RUNNING_FETCH.with(|running| running.read.get());
            (output, read)
        })
        .await
}

/// Note what a question to the vault about `handle` came to. An answer carries
/// the version of the record, where it names one.
pub(crate) fn note_vault_read(
    handle: &CredentialHandle,
    result: Result<Option<u64>, &VaultGetError>,
) {
    // A read outside a scheduled fetch has nowhere to note this, and an extra
    // credential the fetch reads is not the one it reports for.
    let _ = RUNNING_FETCH.try_with(|running| {
        if &running.handle == handle {
            let before = running.read.get();
            running.read.set(VaultRead {
                served_version: result.ok().flatten().or(before.served_version),
                failure: result.err().copied(),
                unread: matches!(
                    result,
                    Err(VaultGetError::Unreachable | VaultGetError::Unavailable)
                ),
                withheld: matches!(
                    result,
                    Err(VaultGetError::Transient
                        | VaultGetError::Unreachable
                        | VaultGetError::Locked
                        | VaultGetError::Unavailable)
                ),
            });
        }
    });
}

/// Fetch through the address actually carried by a vault handle.
pub async fn get_vault_credential(
    source: &Arc<dyn CredentialSource>,
    handle: &CredentialHandle,
    min_ttl_ms: u64,
) -> Result<VaultCredential, VaultGetError> {
    match handle {
        CredentialHandle::Vault { credential_id, .. } => {
            let result = source.get_scoped(credential_id, min_ttl_ms).await;
            note_vault_read(
                handle,
                result.as_ref().map(|served| Some(served.record_version)),
            );
            result
        }
        CredentialHandle::ImplicitLocal | CredentialHandle::Named(_) => {
            Err(VaultGetError::FailClosed)
        }
    }
}
/// Auth failures this process has reported to the vault.
///
/// THE MOST DESTRUCTIVE THING THIS MODULE DOES, and until now the least observed.
/// A report latches the credential record: the vault marks it `needs_reauth`, and
/// nothing clears that but a human logging in. Every other outbound effect here is
/// a read.
///
/// It had no counter while transport niceties had four (connection drops, route
/// warming retries, unmatched drops, stale generation drops). So when an account
/// went dark overnight there was no way to answer the first question an operator
/// asks -- did WE do this, or did the credential die on its own -- and the report
/// is fire-and-forget, so nothing else records it either.
///
/// Deliberately a bare count rather than a per-credential map: a count
/// separates "this module latched something" from "this module has never reported
/// anything", which is the distinction that decides where to look next.
static AUTH_FAILURES_REPORTED: AtomicU64 = AtomicU64::new(0);

/// How many auth failures this process has reported to the vault.
pub fn auth_failures_reported() -> u64 {
    AUTH_FAILURES_REPORTED.load(Ordering::Relaxed)
}

#[cfg(test)]
thread_local! {
    /// The reports made on this thread, for tests only.
    ///
    /// The process-wide counter cannot be read exactly from a test: cargo runs
    /// tests on parallel threads of one process, and every adapter test that
    /// drives a vault 401 moves it too. A lock around one module's readers only
    /// covers that module, so a sibling adapter's 401 still landed between a read
    /// and its assertion (insula#30). The gate counts synchronously on the
    /// caller's thread, so a per-thread count is exact under any parallelism.
    static REPORTED_ON_THIS_THREAD: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn count_auth_failure_reported() {
    AUTH_FAILURES_REPORTED.fetch_add(1, Ordering::Relaxed);
    #[cfg(test)]
    REPORTED_ON_THIS_THREAD.with(|count| count.set(count.get() + 1));
}

/// Report a rejected vault credential to the store that issued it.
///
/// Only a provider 401 is evidence that the served credential itself was
/// rejected. A 403 can describe entitlement instead, so reporting it would
/// invalidate a credential that may still be healthy.
pub fn report_vault_auth_failure(
    source: Option<&Arc<dyn CredentialSource>>,
    target: &CredentialHandle,
    record_version: u64,
    error: &crate::provider::FetchError,
) {
    let crate::provider::FetchError::ProviderStatus(status @ 401, _) = error else {
        return;
    };
    let Some(source) = source else {
        return;
    };
    let Some(credential_id) = target.vault_credential_id() else {
        return;
    };
    let source = Arc::clone(source);
    let credential_id = credential_id.to_owned();
    let status = *status;
    count_auth_failure_reported();
    tokio::spawn(async move {
        source
            .report_auth_failure_scoped(&credential_id, status, record_version)
            .await;
    });
}

/// Take a vault payload as a UTF-8 string, scrubbing it if it is not one.
///
/// The scrub is the reason this is shared. On the error path the bytes are a
/// credential that failed to decode, and `String::from_utf8` hands them back
/// inside the error -- so without an explicit fill they are dropped unzeroed.
/// Four lanes each remembered to do it; a fifth would look correct without it,
/// because the only difference is memory nobody inspects.
///
/// Takes the payload out of its source, so the caller cannot keep using a buffer
/// this may have zeroed.
pub fn take_utf8_payload(payload: &mut Vec<u8>) -> Result<String, crate::provider::FetchError> {
    match String::from_utf8(std::mem::take(payload)) {
        Ok(text) => Ok(text),
        Err(error) => {
            let mut bytes = error.into_bytes();
            bytes.fill(0);
            Err(crate::provider::FetchError::Decode(
                "vault credential payload is not valid UTF-8".to_string(),
            ))
        }
    }
}

#[cfg(test)]
pub(crate) mod testkit {
    use std::sync::Mutex;

    use super::*;

    pub(crate) type Reports = Arc<Mutex<Vec<(u16, u64)>>>;

    struct FixedCredentialSource {
        get_result: Result<VaultCredential, VaultGetError>,
        reports: Reports,
    }

    #[async_trait]
    impl CredentialSource for FixedCredentialSource {
        async fn get_scoped(
            &self,
            _credential_id: &str,
            min_ttl_ms: u64,
        ) -> Result<VaultCredential, VaultGetError> {
            assert_eq!(min_ttl_ms, 120_000);
            self.get_result.clone()
        }

        async fn report_auth_failure_scoped(
            &self,
            _credential_id: &str,
            provider_status: u16,
            record_version: u64,
        ) {
            self.reports
                .lock()
                .unwrap()
                .push((provider_status, record_version));
        }
    }

    pub(crate) fn fixed_read(
        get_result: Result<VaultCredential, VaultGetError>,
    ) -> (Arc<dyn CredentialSource>, Reports) {
        let reports = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(FixedCredentialSource {
                get_result,
                reports: Arc::clone(&reports),
            }),
            reports,
        )
    }

    pub(crate) fn credential(payload: &[u8], record_version: u64) -> VaultCredential {
        VaultCredential {
            person_id: None,
            payload: payload.to_vec(),
            expires_at_ms: None,
            record_version,
            account_id: None,
            email: None,
            org_name: None,
            project_id: None,
        }
    }
}

#[cfg(test)]
mod tests {

    /// The reports counted on this thread so far.
    fn reported_here() -> u64 {
        REPORTED_ON_THIS_THREAD.with(|count| count.get())
    }

    /// The counter moves with the decision, and only with it.
    ///
    /// The report is fire-and-forget, so nothing downstream records that a
    /// credential was latched. This counter is the only trace, and the reading that
    /// matters is the ZERO -- when an account is found dark, it rules this module
    /// out as the cause.
    ///
    /// The 403 arm is the load-bearing half. A refused call is not a dead
    /// credential: an entitlement withdrawal, a suspension and a network challenge
    /// all arrive as 403, and none is fixed by logging in again. A counter that
    /// moved on those would report this module as the cause of latches it never
    /// performed, which is worse than no counter -- it would send an operator to
    /// the wrong repository with evidence in hand.
    ///
    /// Exact counts are read per thread, because other tests move the global
    /// counter concurrently. The global is still checked, but only as "moved by
    /// at least one": a monotonic counter can be read that way under any
    /// parallelism.
    #[tokio::test]
    async fn the_counter_moves_only_when_a_credential_is_actually_latched() {
        let source = RecordingSource::default();
        let source: Arc<dyn CredentialSource> = Arc::new(source);
        let handle = CredentialHandle::scoped("oauth:test:counter", "oauth");

        let before = reported_here();
        let global_before = auth_failures_reported();

        // A 403 must not move it, however many times it arrives.
        for _ in 0..3 {
            report_vault_auth_failure(
                Some(&source),
                &handle,
                1,
                &crate::provider::FetchError::ProviderStatus(403, String::new()),
            );
        }
        // Nor an error that never reaches the gate at all.
        report_vault_auth_failure(
            Some(&source),
            &handle,
            1,
            &crate::provider::FetchError::Upstream("timeout".into()),
        );
        // A 401 reported on ANOTHER thread in the middle of this test, which is
        // exactly what a parallel adapter test does. It must not disturb this
        // test's count: a read of the global here would see it and fail.
        let other_source = Arc::clone(&source);
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(async {
                    report_vault_auth_failure(
                        Some(&other_source),
                        &CredentialHandle::scoped("oauth:test:other-thread", "oauth"),
                        1,
                        &crate::provider::FetchError::ProviderStatus(401, String::new()),
                    );
                });
        })
        .join()
        .unwrap();
        assert_eq!(
            reported_here(),
            before,
            "only a latch may move this counter, and none of those latched anything"
        );

        // A 401 with a served bearer does.
        report_vault_auth_failure(
            Some(&source),
            &handle,
            1,
            &crate::provider::FetchError::ProviderStatus(401, String::new()),
        );
        assert_eq!(
            reported_here(),
            before + 1,
            "a latch must leave a trace, because nothing else in the process does"
        );
        assert!(
            auth_failures_reported() > global_before,
            "the published counter must move with the latch"
        );
    }

    /// A 401 from the usage endpoint is reported: it is the death proxy.
    ///
    /// This is the arm that detected revocation-on-rotation all month, and for a
    /// static API-key record it is the ONLY automatic invalidation trigger in
    /// the system -- nothing else ever marks such a record dead.
    #[tokio::test]
    async fn a_401_is_reported_as_credential_death() {
        let source = RecordingSource::default();
        let reports = source.reports.clone();
        let source: Arc<dyn CredentialSource> = Arc::new(source);

        report_vault_auth_failure(
            Some(&source),
            &CredentialHandle::scoped("oauth:test", "oauth"),
            7,
            &crate::provider::FetchError::ProviderStatus(401, String::new()),
        );
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        assert_eq!(
            reports.lock().unwrap().as_slice(),
            &[(401u16, 7u64)],
            "a 401 with a served bearer must reach the credential store"
        );
    }

    /// A 403 is NOT reported, and this is the arm that costs money to get wrong.
    ///
    /// A report is terminal in the vault: it latches the record and forecloses
    /// any later refresh, for every consumer on the host. So it must mean "this
    /// credential is dead", not "this call was refused".
    ///
    /// MEASURED COUNTEREXAMPLE, this host, 2026-08-21. Gemini's Code Assist quota
    /// endpoint returned 403 to a credential whose refresh had just SUCCEEDED --
    /// Google withdrew the entitlement, not the credential. Reporting that as
    /// death would have destroyed a working Google credential for everyone, and
    /// antigravity's vault lane rides the same API family.
    #[tokio::test]
    async fn a_403_is_not_reported_because_it_can_mean_a_live_credential() {
        let source = RecordingSource::default();
        let reports = source.reports.clone();
        let source: Arc<dyn CredentialSource> = Arc::new(source);

        report_vault_auth_failure(
            Some(&source),
            &CredentialHandle::scoped("oauth:test", "oauth"),
            7,
            &crate::provider::FetchError::ProviderStatus(403, String::new()),
        );
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        assert!(
            reports.lock().unwrap().is_empty(),
            "a 403 can be an entitlement refusal against a live credential; \
             reporting it kills a working record for every consumer"
        );
    }

    /// Anything that is not a refusal at all is left alone.
    ///
    /// The control for both tests above. Without it, a gate that reported
    /// NOTHING would satisfy the 403 case and look correct.
    #[tokio::test]
    async fn an_ordinary_upstream_failure_is_not_a_credential_report() {
        let source = RecordingSource::default();
        let reports = source.reports.clone();
        let source: Arc<dyn CredentialSource> = Arc::new(source);

        report_vault_auth_failure(
            Some(&source),
            &CredentialHandle::scoped("oauth:test", "oauth"),
            7,
            &crate::provider::FetchError::ProviderStatus(500, String::new()),
        );
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        assert!(reports.lock().unwrap().is_empty());
    }

    /// A fetch can read a second credential to enrich its reading. The version it
    /// reports is still that of the record it was scheduled for.
    #[tokio::test]
    async fn a_fetch_notes_the_version_of_its_own_record_only() {
        use crate::vercel::testkit::{credential, MockSource};
        let own = CredentialHandle::scoped("apikey:own", "apikey");
        let extra = CredentialHandle::scoped("cookie:extra", "cookie");
        let (source, _) = MockSource::serving(&[
            ("apikey:own", credential("own", 7)),
            ("cookie:extra", credential("extra", 41)),
        ]);
        let read = |handles: Vec<CredentialHandle>| {
            let source = Arc::clone(&source);
            noting_vault_read(own.clone(), async move {
                for handle in &handles {
                    get_vault_credential(&source, handle, VAULT_READ_MIN_TTL_MS)
                        .await
                        .unwrap();
                }
            })
        };
        let own_first = read(vec![own.clone(), extra.clone()]).await.1;
        assert_eq!(own_first.served_version, Some(7));
        assert_eq!(read(vec![extra.clone()]).await.1.served_version, None);
        // Reading outside a scheduled fetch works as well.
        assert!(get_vault_credential(&source, &extra, VAULT_READ_MIN_TTL_MS)
            .await
            .is_ok());
    }

    /// A credential store that records what it was told.
    #[derive(Default)]
    struct RecordingSource {
        reports: Arc<std::sync::Mutex<Vec<(u16, u64)>>>,
        scoped_reports: Arc<std::sync::Mutex<Vec<(String, u16, u64)>>>,
    }

    #[async_trait::async_trait]
    impl CredentialSource for RecordingSource {
        async fn get_scoped(
            &self,
            _credential_id: &str,
            _min_ttl_ms: u64,
        ) -> Result<VaultCredential, VaultGetError> {
            Err(VaultGetError::Transient)
        }

        async fn report_auth_failure_scoped(
            &self,
            credential_id: &str,
            status: u16,
            record_version: u64,
        ) {
            self.reports.lock().unwrap().push((status, record_version));
            self.scoped_reports.lock().unwrap().push((
                credential_id.to_string(),
                status,
                record_version,
            ));
        }
    }

    #[tokio::test]
    async fn scoped_401_reports_id_and_served_version_but_other_errors_do_not() {
        let source = RecordingSource::default();
        let reports = Arc::clone(&source.scoped_reports);
        let source: Arc<dyn CredentialSource> = Arc::new(source);
        let handle = CredentialHandle::scoped("oauth:anthropic:test", "oauth");
        for error in [
            crate::provider::FetchError::ProviderStatus(401, String::new()),
            crate::provider::FetchError::ProviderStatus(403, String::new()),
            crate::provider::FetchError::Upstream("timeout".to_string()),
        ] {
            report_vault_auth_failure(Some(&source), &handle, 41, &error);
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        assert_eq!(
            reports.lock().unwrap().as_slice(),
            &[("oauth:anthropic:test".to_string(), 401, 41)]
        );
    }

    #[tokio::test]
    async fn a_non_vault_source_defaults_scoped_listing_to_fail_closed() {
        let source = RecordingSource::default();
        assert_eq!(source.list_scoped().await, Err(VaultGetError::FailClosed));
    }

    use super::*;

    /// The payload is the credential itself. It is redacted at this type rather
    /// than at each caller, so this test guards every lane that formats one.
    #[test]
    fn a_credential_payload_never_appears_in_its_own_debug() {
        let credential = VaultCredential {
            payload: b"vault-payload-secret".to_vec(),
            expires_at_ms: Some(1_800_000),
            record_version: 7,
            account_id: Some("acct-1".to_string()),
            person_id: None,
            project_id: None,
            email: None,
            org_name: None,
        };
        let debug = format!("{credential:?}");

        assert!(!debug.contains("vault-payload-secret"));
        // Non-vacuity: the payload is really carried, and the fields that are
        // safe to print still are -- so this cannot pass by printing nothing.
        assert_eq!(credential.payload, b"vault-payload-secret");
        assert!(debug.contains("redacted"));
        assert!(debug.contains("acct-1"));
        assert!(debug.contains('7'));
    }

    /// The error classes are deliberately fixed and secret-free: upstream text
    /// never rides them, so a diagnostic printing an error cannot leak whatever
    /// the vault said.
    #[test]
    fn error_debug_is_a_fixed_class_tag() {
        for (error, expected) in [
            (VaultGetError::Transient, "Transient"),
            (VaultGetError::Unreachable, "Unreachable"),
            (VaultGetError::Locked, "Locked"),
            (VaultGetError::AuthRequired, "AuthRequired"),
            (VaultGetError::Permanent, "Permanent"),
            (VaultGetError::NotFound, "NotFound"),
            (VaultGetError::EmptyPayload, "EmptyPayload"),
            (VaultGetError::Corrupt, "Corrupt"),
            (VaultGetError::FailClosed, "FailClosed"),
            (VaultGetError::Unavailable, "Unavailable"),
        ] {
            assert_eq!(format!("{error:?}"), expected);
        }
    }
}
