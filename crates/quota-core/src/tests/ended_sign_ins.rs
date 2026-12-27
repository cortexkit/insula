//! A sign-in that the vault lists as ended shows the vault's verdict, whatever
//! its slot showed before.

use super::*;

const ID: &str = "oauth:anthropic";

/// Claude with one sign-in, which fails every fetch with `error`.
struct FailingSignIn {
    id: &'static str,
    error: fn() -> FetchError,
    fetches: Arc<AtomicUsize>,
}

#[async_trait]
impl UsageProvider for FailingSignIn {
    fn name(&self) -> &str {
        "claude"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![CredentialHandle::scoped(self.id, "oauth")])
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        FetchAttempt::failure(
            Some(AccountObservation::new(Some("account-a".into()), Some(1))),
            Some("vault".into()),
            (self.error)(),
        )
    }
}

fn listing(
    version: u64,
    state: &str,
    account: Option<&str>,
) -> Result<ScopedSnapshot, VaultGetError> {
    Ok(scoped_snapshot(
        1,
        vec![ScopedRowState {
            account_id: account.map(str::to_string),
            ..scoped_row(ID, "oauth", version, state)
        }],
    ))
}

#[tokio::test]
async fn an_ended_sign_in_replaces_an_earlier_failure() {
    type Failure = (fn() -> FetchError, &'static str);
    let failures: [Failure; 2] = [
        (
            || FetchError::ProviderStatus(401, String::new()),
            "credential_rejected",
        ),
        (|| FetchError::Decode("no windows".into()), "decode_failed"),
    ];
    for (error, class) in failures {
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = FailingSignIn {
            id: ID,
            error,
            fetches: Arc::clone(&fetches),
        };
        let source = ScriptedScopedSource::new(vec![
            listing(1, "active", Some("account-a")),
            listing(1, "needs_reauth", Some("account-a")),
            listing(1, "needs_reauth", Some("account-a")),
            // Somebody else signs in under the same id, and that ends as well.
            listing(2, "needs_reauth", Some("account-b")),
            listing(2, "needs_reauth", Some("account-b")),
        ]);
        let registry = scoped_registry(
            vec![Box::new(provider)],
            Arc::new(VaultHandleLoader::default()),
            Arc::new(source),
        );
        let handle = CredentialHandle::scoped(ID, "oauth");

        tick(&registry).await;
        let entries = registry.get_usage(None).await;
        assert_eq!(entries[0].error_class.as_deref(), Some(class));
        let backoff_ends = slot_for(&registry, &handle).next_due_at;

        for account in ["account-a", "account-b"] {
            let mut failures = Vec::new();
            for _ in 0..2 {
                tick(&registry).await;
                let snapshot = registry.usage_snapshot(None).await;
                assert_eq!(snapshot.entries.len(), 1);
                let entry = &snapshot.entries[0];
                assert_eq!(
                    entry.error_class.as_deref(),
                    Some("credential_unusable"),
                    "after {class}"
                );
                assert_eq!(entry.account.as_deref(), Some(account));
                assert_eq!(complete_set(&snapshot), ["claude"]);
                failures.push(slot_for(&registry, &handle).retry_count);
            }
            assert_eq!(
                failures[0], failures[1],
                "the same listing again is not another failure"
            );
        }
        assert_eq!(slot_for(&registry, &handle).next_due_at, backoff_ends);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }
}

/// Where the listing names no account, an earlier label isn't kept: the ended
/// sign-in could be somebody else's.
#[tokio::test]
async fn an_ended_sign_in_without_a_listed_account_is_shown_once_without_a_label() {
    let provider = FailingSignIn {
        id: ID,
        error: || FetchError::ProviderStatus(401, String::new()),
        fetches: Arc::new(AtomicUsize::new(0)),
    };
    let source = ScriptedScopedSource::new(vec![
        listing(1, "active", None),
        listing(1, "needs_reauth", None),
        listing(1, "needs_reauth", None),
    ]);
    let registry = scoped_registry(
        vec![Box::new(provider)],
        Arc::new(VaultHandleLoader::default()),
        Arc::new(source),
    );
    tick(&registry).await;
    let handle = CredentialHandle::scoped(ID, "oauth");
    let mut failures = Vec::new();
    for _ in 0..2 {
        tick(&registry).await;
        let snapshot = registry.usage_snapshot(None).await;
        assert_eq!(snapshot.entries.len(), 1);
        let entry = &snapshot.entries[0];
        assert_eq!(entry.error_class.as_deref(), Some("credential_unusable"));
        assert!(entry.account.is_none());
        assert!(snapshot.complete_providers.is_empty());
        failures.push(slot_for(&registry, &handle).retry_count);
    }
    assert_eq!(failures[0], failures[1]);
}

/// One Antigravity sign-in, which the vault lists as ended.
struct EndedAntigravity;

#[async_trait]
impl UsageProvider for EndedAntigravity {
    fn name(&self) -> &str {
        "antigravity"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![CredentialHandle::scoped(
            "antigravity:google",
            "oauth",
        )])
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        FetchAttempt::failure(None, None, FetchError::NoSession("not reached".into()))
    }
}

/// Other modules find the account by comparing its published name with the vault's
/// listing byte for byte, so the capitals stay.
#[tokio::test]
async fn an_ended_antigravity_sign_in_keeps_the_vaults_spelling() {
    let source = ScriptedScopedSource::new(vec![Ok(scoped_snapshot(
        1,
        vec![ScopedRowState {
            account_id: Some("Paid@Example.Test".into()),
            ..scoped_row("antigravity:google", "oauth", 1, "needs_reauth")
        }],
    ))]);
    let registry = scoped_registry(
        vec![Box::new(EndedAntigravity)],
        Arc::new(VaultHandleLoader::default()),
        Arc::new(source),
    );
    tick(&registry).await;
    let entries = registry.get_usage(None).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].error_class.as_deref(),
        Some("credential_unusable")
    );
    assert_eq!(entries[0].account.as_deref(), Some("Paid@Example.Test"));
}

/// `ck auth login` renews an account's sign-in, but neither a web session nor a
/// key. Both when the listing says that it has ended and when the vault refuses
/// the read. Every one keeps the class that readers know.
#[tokio::test]
async fn an_ended_sign_in_names_the_step_that_renews_it() {
    const WEB: &str = "cookie:claude.ai:synthetic";
    for (id, step, code) in [
        (ID, "Sign in again with `ck auth login`", "sign_in_ended"),
        (
            WEB,
            "Store a new web sign-in with `ck auth put`",
            "web_login_ended",
        ),
        (
            "apikey:openai-session:synthetic",
            "Store a new web sign-in with `ck auth put`",
            "web_login_ended",
        ),
        (
            "apikey:openrouter:synthetic",
            "Store a new key with `ck auth put`",
            "key_refused",
        ),
    ] {
        let provider = FailingSignIn {
            id,
            error: || FetchError::Decode("not fetched".into()),
            fetches: Arc::new(AtomicUsize::new(0)),
        };
        let row = scoped_row(id, "oauth", 1, "needs_reauth");
        let source = ScriptedScopedSource::new(vec![Ok(scoped_snapshot(1, vec![row]))]);
        let registry = scoped_registry(
            vec![Box::new(provider)],
            Arc::new(VaultHandleLoader::default()),
            Arc::new(source),
        );
        tick(&registry).await;
        let entry = registry.get_usage(None).await.remove(0);
        assert_eq!(entry.error_class.as_deref(), Some("credential_unusable"));
        assert_eq!(entry.causes.unwrap()[0].code, code, "{id}");
        let listed = entry.error.unwrap();

        let mut refused = FetchAttempt::unverified_vault_failure(VaultGetError::AuthRequired);
        refused.name_ended_deposit(&CredentialHandle::scoped(id, "oauth"));
        assert_eq!(refused.usage.unwrap_err().to_string(), listed);
        assert!(listed.contains(step), "{listed}");
    }
}
