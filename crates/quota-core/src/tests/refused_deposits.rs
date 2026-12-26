//! Several stored keys that can't be told apart are not an empty vault.

use super::*;

const PROVIDER: &str = "openrouter";
const KEY: &str = "apikey:openrouter";
const SECOND_KEY: &str = "apikey:openrouter:second";

/// Enumerates as the key providers do: the vault's handles, or its own key when
/// the vault has none. Every key names its own owner.
struct KeyLane {
    loader: Arc<VaultHandleLoader>,
    read: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl UsageProvider for KeyLane {
    fn name(&self) -> &str {
        PROVIDER
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        let vault = self.loader.openrouter_handles()?;
        Ok(if vault.is_empty() {
            vec![CredentialHandle::implicit()]
        } else {
            vault
        })
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let id = handle.stable_id().to_string();
        self.read.lock().unwrap().push(id.clone());
        FetchAttempt::success(
            observed(Some(&format!("owner of {id}"))),
            "test",
            Usage::default(),
        )
    }
}

fn keys(ids: &[&str]) -> Result<ScopedSnapshot, VaultGetError> {
    let rows = ids
        .iter()
        .map(|id| scoped_row(id, "apikey", 1, "active"))
        .collect();
    Ok(scoped_snapshot(1, rows))
}

#[tokio::test]
async fn a_second_stored_key_is_a_conflict_and_not_an_empty_vault() {
    let loader = Arc::new(VaultHandleLoader::default());
    let read = Arc::new(Mutex::new(Vec::new()));
    let source = Arc::new(ScriptedScopedSource::new(vec![
        keys(&[KEY]),
        keys(&[KEY, SECOND_KEY]),
        keys(&[KEY]),
        keys(&[]),
    ]));
    let provider = KeyLane {
        loader: Arc::clone(&loader),
        read: Arc::clone(&read),
    };
    let registry = scoped_registry(vec![Box::new(provider)], loader, source);
    let owner = format!("owner of {KEY}");

    tick(&registry).await;
    let one_key = registry.usage_snapshot(None).await;
    assert_eq!(accounts_of(&one_key), [Some(owner.as_str())]);
    assert_eq!(complete_set(&one_key), [PROVIDER]);

    tick(&registry).await;
    let two_keys = registry.usage_snapshot(None).await;
    assert!(
        complete_set(&two_keys).is_empty(),
        "the first owner's key is still stored, so nobody may remove the account"
    );
    assert_eq!(two_keys.entries.len(), 1, "{:?}", two_keys.entries);
    let entry = &two_keys.entries[0];
    assert_eq!(entry.error_class.as_deref(), Some("credential_unusable"));
    assert_eq!((&entry.account, &entry.credential_ref), (&None, &None));
    assert!(entry.usage.is_none());
    let error = entry.error.as_deref().unwrap();
    assert!(error.contains("2 keys are stored"), "{error}");
    assert!(!error.contains("apikey:"), "{error}");
    let health = registry.health();
    assert_eq!(health.degraded, [PROVIDER]);
    assert!(health.without_handles.is_empty());
    assert_eq!(
        *read.lock().unwrap(),
        [KEY],
        "neither a refused key nor the local one may be read"
    );

    tick(&registry).await;
    let resolved = registry.usage_snapshot(None).await;
    assert_eq!(accounts_of(&resolved), [Some(owner.as_str())]);
    assert_eq!(complete_set(&resolved), [PROVIDER]);
    assert_eq!(*read.lock().unwrap(), [KEY, KEY], "read again at once");

    tick(&registry).await;
    let no_key = registry.usage_snapshot(None).await;
    assert_eq!(accounts_of(&no_key), [Some("owner of implicit-local")]);
    assert_eq!(complete_set(&no_key), [PROVIDER]);
}

/// Kimi for Coding reads two families beside each other. Two keys of one leave
/// the sign-in of the other as it is, but the account set is not known.
#[tokio::test]
async fn a_conflict_leaves_the_providers_other_family_readable() {
    const SIGN_IN: &str = "kimi-for-coding";
    struct Kimi(Arc<VaultHandleLoader>);

    #[async_trait]
    impl UsageProvider for Kimi {
        fn name(&self) -> &str {
            SIGN_IN
        }

        fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
            self.0.kimi_for_coding_handles()
        }

        async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
            FetchAttempt::success(
                observed(Some(handle.stable_id())),
                "vault",
                Usage::default(),
            )
        }
    }

    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![keys(&[
        SIGN_IN,
        "apikey:kimi-for-coding:first",
        "apikey:kimi-for-coding:second",
    ])]));
    let registry = scoped_registry(vec![Box::new(Kimi(Arc::clone(&loader)))], loader, source);

    tick(&registry).await;

    let snapshot = registry.usage_snapshot(None).await;
    let mut accounts = accounts_of(&snapshot);
    accounts.sort();
    assert_eq!(accounts, [None, Some(SIGN_IN)]);
    assert!(complete_set(&snapshot).is_empty());
}
