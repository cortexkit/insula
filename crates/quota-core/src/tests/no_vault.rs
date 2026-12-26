//! A computer without a vault has only its local sign-ins, and says so.

use super::*;

/// One local sign-in, by whoever signed in last.
struct LocalLogin(Arc<Mutex<&'static str>>);

#[async_trait]
impl UsageProvider for LocalLogin {
    fn name(&self) -> &str {
        "codex"
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        let account = *self.0.lock().unwrap();
        let usage = serde_json::json!({"primary": {"usedPercent": 40, "windowMinutes": 300}});
        FetchAttempt::success(
            observed(Some(account)),
            "local",
            serde_json::from_value(usage).unwrap(),
        )
    }
}

type Listing = Result<ScopedSnapshot, VaultGetError>;

/// The module's own wiring: a client for the vault is always there.
fn local_registry(answers: Vec<Listing>) -> (Registry, Arc<Mutex<&'static str>>) {
    let loader = Arc::new(VaultHandleLoader::default());
    loader.await_first_answer();
    let login = Arc::new(Mutex::new("a"));
    let registry = scoped_registry(
        vec![Box::new(LocalLogin(Arc::clone(&login)))],
        loader,
        Arc::new(ScriptedScopedSource::new(answers)),
    );
    (registry, login)
}

/// The accounts that a turn after `seconds` leaves, and the complete providers.
async fn after(registry: &Registry, seconds: u64) -> (Vec<String>, Vec<String>) {
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tick(registry).await;
    let snapshot = registry.usage_snapshot(None).await;
    let entries = snapshot.entries.into_iter();
    (
        entries.filter_map(|entry| entry.account).collect(),
        snapshot.complete_providers,
    )
}

const NO_MODULE: Listing = Err(VaultGetError::Unavailable);

/// While the provider was never called complete here, the apps kept an account for
/// good after it had signed out.
#[tokio::test(start_paused = true)]
async fn without_a_vault_the_local_sign_ins_are_all_there_are() {
    let (registry, login) = local_registry(vec![NO_MODULE; 4]);
    for seconds in [0, 59] {
        let (accounts, complete) = after(&registry, seconds).await;
        assert_eq!(accounts, ["a"]);
        assert!(complete.is_empty(), "a vault may still be starting");
        // An app keeps its request then, because the vault may have the account.
        assert!(matches!(
            registry.missing_account("codex"),
            crate::codex_resets::SavedResetError::ProviderUnavailable(_)
        ));
    }
    assert_eq!(after(&registry, 1).await.1, ["codex"]);
    assert_eq!(
        registry.missing_account("codex"),
        crate::codex_resets::SavedResetError::UnknownAccount
    );

    *login.lock().unwrap() = "b";
    let (accounts, complete) = after(&registry, 120).await;
    assert_eq!(accounts, ["b"]);
    assert_eq!(complete, ["codex"], "so the apps may drop `a`");
}

/// Any other answer than "no such module" ends the claim to be complete at once.
/// After one that came from a vault the claim doesn't return; after a silence the
/// minute without a vault starts again.
#[tokio::test(start_paused = true)]
async fn any_other_answer_says_that_there_may_be_a_vault() {
    for (answer, from_a_vault) in [
        (Err(VaultGetError::Locked), true),
        (Err(VaultGetError::NotFound), true),
        (Err(VaultGetError::FailClosed), true),
        (Ok(scoped_snapshot(0, vec![])), true),
        (Err(VaultGetError::Transient), false),
    ] {
        let label = format!("{answer:?}");
        let (registry, _) = local_registry(vec![
            NO_MODULE, NO_MODULE, answer, NO_MODULE, NO_MODULE, NO_MODULE,
        ]);
        after(&registry, 0).await;
        assert_eq!(after(&registry, 60).await.1, ["codex"], "{label}");
        assert!(after(&registry, 60).await.1.is_empty(), "{label}");
        assert!(after(&registry, 60).await.1.is_empty(), "{label}");
        assert!(after(&registry, 59).await.1.is_empty(), "{label}");
        let complete = after(&registry, 1).await.1;
        assert_eq!(complete.is_empty(), from_a_vault, "{label}");
    }
}
