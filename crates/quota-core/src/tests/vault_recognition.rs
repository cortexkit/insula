use super::*;

const FIRST: &str = "oauth:anthropic:first";
const SECOND: &str = "oauth:anthropic:second";

#[derive(Default)]
struct Source {
    listing: Mutex<Option<Result<ScopedInventory, VaultGetError>>>,
    denied: AtomicBool,
    reads: AtomicUsize,
}

#[async_trait]
impl CredentialSource for Source {
    async fn refresh_inventory(&self, _: bool) -> Option<Result<ScopedInventory, VaultGetError>> {
        self.listing.lock().unwrap().take()
    }

    async fn get_scoped(&self, id: &str, _: u64) -> Result<VaultCredential, VaultGetError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.denied.load(Ordering::SeqCst) && id == SECOND {
            return Err(VaultGetError::Unreachable);
        }
        let account = if id == FIRST { "first" } else { "second" };
        Ok(VaultCredential {
            payload: b"synthetic".to_vec(),
            expires_at_ms: None,
            record_version: 1,
            account_id: Some(account.into()),
            person_id: None,
            email: None,
            org_name: None,
            project_id: None,
        })
    }
}

struct Provider {
    name: &'static str,
    loader: Arc<VaultHandleLoader>,
    source: Arc<dyn CredentialSource>,
}

#[async_trait]
impl UsageProvider for Provider {
    fn name(&self) -> &str {
        self.name
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        match self.name {
            "claude" => self.loader.anthropic_handles(),
            "deepseek" => self.loader.deepseek_handles(),
            _ => Ok(Vec::new()),
        }
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let credential =
            match credential_source::get_vault_credential(&self.source, handle, 0).await {
                Ok(credential) => credential,
                Err(error) => return FetchAttempt::unverified_vault_failure(error),
            };
        FetchAttempt::success(
            Some(AccountObservation::new(
                credential.account_id.clone(),
                Some(credential.record_version),
            )),
            "vault",
            Usage {
                primary: Some(RateWindow {
                    window_kind: None,
                    used_percent: 42.0,
                    raw_used_percent: None,
                    resets_at: None,
                    window_minutes: Some(300),
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: None,
                }),
                ..Usage::default()
            },
        )
    }
}

fn registry() -> (Registry, Arc<Source>) {
    let source = Arc::new(Source::default());
    let loader = Arc::new(VaultHandleLoader::default());
    loader.await_first_answer();
    let providers = ["claude", "deepseek", "only-local"].map(|name| -> Box<dyn UsageProvider> {
        Box::new(Provider {
            name,
            loader: loader.clone(),
            source: source.clone(),
        })
    });
    (
        scoped_registry(Vec::from(providers), loader, source.clone()),
        source,
    )
}

fn listing(both: bool) -> ScopedSnapshot {
    let mut rows = vec![scoped_row_for_account(FIRST, "oauth", "first")];
    if both {
        rows.push(scoped_row_for_account(SECOND, "oauth", "second"));
    }
    scoped_snapshot(1, rows)
}

#[tokio::test]
async fn vault_recognition_short_rows_serve_without_a_complete_vault_provider_or_healthy_vault() {
    let (registry, source) = registry();
    *source.listing.lock().unwrap() = Some(Ok(ScopedInventory::Unrecognised(None)));
    tick(&registry).await;
    assert!(registry.usage_snapshot(None).await.entries.is_empty());
    assert!(
        !registry.health().vault_denies_access(),
        "do not report refusal while awaiting the first list"
    );

    *source.listing.lock().unwrap() = Some(Ok(ScopedInventory::Unrecognised(Some(listing(false)))));
    tick(&registry).await;
    let manual = registry.usage_snapshot(None).await;
    assert_eq!(manual.entries.len(), 1);
    assert_eq!(manual.entries[0].account.as_deref(), Some("first"));
    assert!(manual.entries[0].usage.is_some());
    assert_eq!(
        manual.complete_providers,
        ["only-local"],
        "even vault families with no listed row are incomplete"
    );
    assert!(registry.health().vault_denies_access());
    assert!(registry.health().is_degraded());

    *source.listing.lock().unwrap() = Some(Err(VaultGetError::Transient));
    tick(&registry).await;
    assert!(
        registry.health().vault_denies_access(),
        "a silent retry did not restore declared access"
    );

    *source.listing.lock().unwrap() = Some(Ok(ScopedInventory::Recognised(listing(true))));
    tick(&registry).await;
    assert_eq!(
        registry.usage_snapshot(None).await.complete_providers,
        ["claude", "deepseek", "only-local"]
    );
    assert!(!registry.health().is_degraded());
}

#[tokio::test(start_paused = true)]
async fn vault_recognition_retains_accounts_and_repolls_after_a_short_list_without_waiting_for_backoff(
) {
    let (registry, source) = registry();
    *source.listing.lock().unwrap() = Some(Ok(ScopedInventory::Recognised(listing(true))));
    tick(&registry).await;
    let good = registry.usage_snapshot(None).await;
    assert_eq!(good.entries.len(), 2);
    assert_eq!(
        good.complete_providers,
        ["claude", "deepseek", "only-local"]
    );

    for short in [None, Some(listing(false))] {
        *source.listing.lock().unwrap() = Some(Ok(ScopedInventory::Unrecognised(short)));
        tick(&registry).await;
        let retained = registry.usage_snapshot(None).await;
        assert_eq!(retained.entries.len(), 2);
        assert_eq!(retained.complete_providers, ["only-local"]);
    }
    source.denied.store(true, Ordering::SeqCst);
    tokio::time::advance(refresh::poll_interval("claude")).await;
    tick(&registry).await;
    assert_eq!(source.reads.load(Ordering::SeqCst), 4);
    let denied = registry.usage_snapshot(None).await;
    assert_eq!(denied.entries.len(), 2);
    let held = denied
        .entries
        .iter()
        .find(|row| row.account.as_deref() == Some("second"))
        .unwrap();
    assert_eq!(
        held.usage
            .as_ref()
            .unwrap()
            .primary
            .as_ref()
            .unwrap()
            .used_percent,
        42.0
    );
    assert!(held.stale.is_some());

    source.denied.store(false, Ordering::SeqCst);
    *source.listing.lock().unwrap() = Some(Ok(ScopedInventory::Recognised(listing(true))));
    tick(&registry).await;
    assert_eq!(
        source.reads.load(Ordering::SeqCst),
        5,
        "no clock advance or record version change was needed"
    );
    let recovered = registry.usage_snapshot(None).await;
    assert_eq!(recovered.complete_providers, good.complete_providers);
    assert!(recovered.entries.iter().all(|row| row.stale.is_none()));
    assert!(!registry.health().is_degraded());
}
