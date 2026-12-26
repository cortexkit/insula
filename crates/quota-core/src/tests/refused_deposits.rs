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
    assert!(error.contains("2 keys"), "{error}");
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

/// Two ElevenLabs keys refuse that family through the real provider too: neither
/// the stored keys nor the environment key is sent, and the entry is degraded.
#[tokio::test]
async fn two_elevenlabs_keys_refuse_the_real_provider_without_sending_any_key() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let served = Arc::clone(&requests);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = crate::loopback::read_request(&mut stream).await;
            use tokio::io::AsyncWriteExt;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
                .await;
        }
    });

    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![keys(&[
        "apikey:elevenlabs",
        "apikey:elevenlabs:second",
    ])]));
    let provider = crate::elevenlabs::ElevenLabsProvider::new_with_handle_loader(
        Some(Arc::clone(&source) as Arc<dyn CredentialSource>),
        Arc::clone(&loader),
    )
    .with_test_overrides(
        &base,
        Arc::new(|key| (key == "ELEVENLABS_API_KEY").then(|| "env-key".to_string())),
    );
    let registry = scoped_registry(vec![Box::new(provider)], loader, source);

    tick(&registry).await;

    let snapshot = registry.usage_snapshot(None).await;
    assert_eq!(snapshot.entries.len(), 1, "{snapshot:?}");
    let entry = &snapshot.entries[0];
    assert_eq!(entry.provider, "elevenlabs");
    assert_eq!(entry.error_class.as_deref(), Some("credential_unusable"));
    assert_eq!((&entry.account, &entry.credential_ref), (&None, &None));
    assert!(entry.usage.is_none());
    assert!(entry
        .error
        .as_deref()
        .is_some_and(|error| error.contains("2 keys")));
    assert!(complete_set(&snapshot).is_empty());
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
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
