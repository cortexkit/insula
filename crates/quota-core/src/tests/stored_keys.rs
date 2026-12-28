use super::*;

const FIRST: &str = "apikey:deepseek";
const SECOND: &str = "apikey:deepseek:server";

struct KeyLane {
    loader: Arc<VaultHandleLoader>,
    name: &'static str,
    read: Arc<Mutex<Vec<String>>>,
    failures: Arc<Mutex<HashSet<String>>>,
}

impl KeyLane {
    fn attempt(&self, id: &str, version: u64) -> FetchAttempt {
        let failed = self.failures.lock().unwrap().contains(id);
        let account = (self.name == "openrouter" && !failed).then(|| "same-owner".into());
        let observed = Some(AccountObservation::new(account, Some(version)));
        if failed {
            return FetchAttempt::failure(
                observed,
                None,
                FetchError::Unauthorized("test key was revoked".into()),
            );
        }
        let mut attempt = FetchAttempt::success(
            observed,
            "vault",
            Usage {
                primary: Some(RateWindow {
                    used_percent: if id.ends_with(":server") {
                        70.0
                    } else {
                        10.0 * version as f64
                    },
                    window_kind: None,
                    raw_used_percent: None,
                    resets_at: None,
                    window_minutes: None,
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: None,
                }),
                ..Usage::default()
            },
        );
        // The second OpenRouter observation is newer, irrespective of fetch order.
        attempt.value_observed_at = Some(
            if id.ends_with(":server") {
                "2026-01-02T00:00:00Z"
            } else {
                "2026-01-01T00:00:00Z"
            }
            .parse()
            .unwrap(),
        );
        attempt
    }
}

#[async_trait]
impl UsageProvider for KeyLane {
    fn name(&self) -> &str {
        self.name
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        let listed = match self.name {
            "deepseek" => self.loader.deepseek_handles(),
            "openrouter" => self.loader.openrouter_handles(),
            "openai-platform" => self.loader.openai_platform_handles(),
            _ => self.loader.anthropic_handles(),
        }?;
        Ok(if listed.is_empty() {
            vec![CredentialHandle::implicit()]
        } else {
            listed
        })
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let id = handle.stable_id();
        self.read.lock().unwrap().push(id.into());
        let version = self
            .loader
            .listed_row(id)
            .map_or(1, |row| row.record_version);
        self.attempt(id, version)
    }
}

fn listing(rows: &[(&str, u64)]) -> ScopedSnapshot {
    scoped_snapshot(
        1,
        rows.iter()
            .map(|(id, version)| {
                let mut row = scoped_row(id, id.split(':').next().unwrap(), *version, "active");
                row.same_key = Some(format!("{version:032x}"));
                row
            })
            .collect(),
    )
}

fn fixture(name: &'static str) -> (Registry, Arc<VaultHandleLoader>, KeyLane) {
    struct WatchedVault;
    #[async_trait]
    impl CredentialSource for WatchedVault {
        async fn refresh_scoped(&self) -> Option<Result<ScopedSnapshot, VaultGetError>> {
            // The test installs lists as if the vault's watch just read them.
            None
        }
    }
    let loader = Arc::new(VaultHandleLoader::default());
    let lane = || KeyLane {
        loader: loader.clone(),
        name,
        read: Arc::new(Mutex::new(Vec::new())),
        failures: Arc::new(Mutex::new(HashSet::new())),
    };
    let fixture = lane();
    let provider = KeyLane {
        read: fixture.read.clone(),
        failures: fixture.failures.clone(),
        ..lane()
    };
    let mut registry = Registry::new(vec![Box::new(provider)]);
    registry.attach_vault_handle_loader(loader.clone());
    registry.attach_credential_source(Arc::new(WatchedVault));
    (registry, loader, fixture)
}

fn usage_by_key(snapshot: &UsageSnapshot) -> Vec<(&str, Option<f64>)> {
    snapshot
        .entries
        .iter()
        .map(|entry| {
            assert!(entry.account.is_none());
            (
                entry.credential_ref.as_deref().unwrap(),
                entry
                    .usage
                    .as_ref()
                    .map(|usage| usage.primary.as_ref().unwrap().used_percent),
            )
        })
        .collect()
}

#[tokio::test]
async fn a_second_stored_key_keeps_the_first_and_swapping_removal_do_not_mix_readings() {
    let (registry, loader, fixture) = fixture("deepseek");
    for (rows, expected) in [
        (&[(FIRST, 1)][..], &[(FIRST, Some(10.0))][..]),
        (
            &[(FIRST, 1), (SECOND, 1)],
            &[(FIRST, Some(10.0)), (SECOND, Some(70.0))],
        ),
        (
            &[(SECOND, 1), (FIRST, 1)],
            &[(FIRST, Some(10.0)), (SECOND, Some(70.0))],
        ),
        (&[(SECOND, 1)], &[(SECOND, Some(70.0))]),
    ] {
        loader.install_snapshot(listing(rows), Instant::now());
        tick(&registry).await;
        let snapshot = registry.usage_snapshot(None).await;
        assert_eq!(usage_by_key(&snapshot), expected);
        assert_eq!(complete_set(&snapshot), ["deepseek"]);
        assert!(!registry.has_several_accounts("deepseek"));
    }
    assert_eq!(*fixture.read.lock().unwrap(), [FIRST, SECOND]);
    loader.install_snapshot(listing(&[]), Instant::now());
    tick(&registry).await;
    let local = registry.usage_snapshot(None).await;
    assert_eq!(local.entries.len(), 1);
    assert_eq!(local.entries[0].credential_ref, None);
    assert_eq!(local.entries[0].same_key, None);
    assert_eq!(
        fixture.read.lock().unwrap().last().unwrap(),
        "implicit-local"
    );
}

#[tokio::test]
async fn every_failed_key_has_its_own_verdict_and_does_not_hide_a_working_key() {
    let (registry, loader, fixture) = fixture("deepseek");
    loader.install_snapshot(listing(&[(FIRST, 1), (SECOND, 1)]), Instant::now());
    fixture.failures.lock().unwrap().insert(SECOND.into());
    tick(&registry).await;
    let snapshot = registry.usage_snapshot(None).await;
    assert_eq!(
        usage_by_key(&snapshot),
        [(FIRST, Some(10.0)), (SECOND, None)]
    );
    assert_eq!(complete_set(&snapshot), ["deepseek"]);
    fixture.failures.lock().unwrap().insert(FIRST.into());
    force_due(&registry, "deepseek");
    tick(&registry).await;
    let snapshot = registry.usage_snapshot(None).await;
    assert_eq!(usage_by_key(&snapshot), [(FIRST, None), (SECOND, None)]);
    assert_eq!(complete_set(&snapshot), ["deepseek"]);
    assert!(snapshot
        .entries
        .iter()
        .all(|row| row.error_class.as_deref() == Some("credential_rejected")));
}

#[tokio::test]
async fn completeness_needs_a_listing_and_a_verdict_for_each_key() {
    let (registry, loader, _) = fixture("deepseek");
    loader.install_snapshot(listing(&[(FIRST, 1)]), Instant::now());
    tick(&registry).await;
    assert_eq!(
        complete_set(&registry.usage_snapshot(None).await),
        ["deepseek"]
    );
    loader.install_snapshot(listing(&[(FIRST, 1), (SECOND, 1)]), Instant::now());
    registry.refresh_turn(false).await;
    let pending = registry.usage_snapshot(None).await;
    assert_eq!(usage_by_key(&pending), [(FIRST, Some(10.0))]);
    assert!(complete_set(&pending).is_empty());
    tick(&registry).await;
    assert_eq!(
        complete_set(&registry.usage_snapshot(None).await),
        ["deepseek"]
    );
    loader.retain_after_failure("listing failed");
    tick(&registry).await;
    let failed = registry.usage_snapshot(None).await;
    assert_eq!(
        usage_by_key(&failed),
        [(FIRST, Some(10.0)), (SECOND, Some(70.0))]
    );
    assert_eq!(
        complete_set(&failed),
        ["deepseek"],
        "the vault's last good list still holds"
    );

    let (registry, loader, _) = fixture("deepseek");
    loader.await_first_answer();
    tick(&registry).await;
    let unanswered = registry.usage_snapshot(None).await;
    assert!(complete_set(&unanswered).is_empty());

    let (registry, loader, fixture) = self::fixture("deepseek");
    let mut ended = listing(&[(SECOND, 1)]);
    ended.rows[0].state = "needs_reauth".into();
    loader.install_snapshot(ended, Instant::now());
    tick(&registry).await;
    let snapshot = registry.usage_snapshot(None).await;
    assert_eq!(usage_by_key(&snapshot), [(SECOND, None)]);
    assert!(fixture.read.lock().unwrap().is_empty());
    assert!(complete_set(&snapshot).is_empty());
}

#[tokio::test]
async fn replacing_a_key_keeps_its_identity_but_never_serves_the_old_reading() {
    let (registry, loader, fixture) = fixture("deepseek");
    loader.install_snapshot(listing(&[(FIRST, 1), (SECOND, 1)]), Instant::now());
    tick(&registry).await;
    assert_eq!(
        usage_by_key(&registry.usage_snapshot(None).await)[0],
        (FIRST, Some(10.0))
    );
    fixture.failures.lock().unwrap().insert(FIRST.into());
    loader.install_snapshot(listing(&[(FIRST, 2), (SECOND, 1)]), Instant::now());
    let in_flight = registry.usage_snapshot(None).await;
    assert_eq!(usage_by_key(&in_flight), [(SECOND, Some(70.0))]);
    tick(&registry).await;
    let failed = registry.usage_snapshot(None).await;
    assert_eq!(usage_by_key(&failed), [(FIRST, None), (SECOND, Some(70.0))]);
    assert_eq!(
        failed.entries[0].same_key.as_deref(),
        Some("00000000000000000000000000000002")
    );
    fixture.failures.lock().unwrap().clear();
    force_due(&registry, "deepseek");
    tick(&registry).await;
    assert_eq!(
        usage_by_key(&registry.usage_snapshot(None).await)[0],
        (FIRST, Some(20.0))
    );
}

#[tokio::test]
async fn two_keys_of_an_account_deduplicate_but_an_unidentified_failure_withholds_completeness() {
    let bare = "apikey:openrouter";
    let named = "apikey:openrouter:server";
    let (registry, loader, fixture) = fixture("openrouter");
    loader.install_snapshot(listing(&[(bare, 1), (named, 2)]), Instant::now());
    tick(&registry).await;
    let healthy = registry.usage_snapshot(None).await;
    assert_eq!(healthy.entries.len(), 1);
    assert_eq!(healthy.entries[0].account.as_deref(), Some("same-owner"));
    assert_eq!(healthy.entries[0].credential_ref.as_deref(), Some(named));
    assert_eq!(
        healthy.entries[0]
            .usage
            .as_ref()
            .unwrap()
            .primary
            .as_ref()
            .unwrap()
            .used_percent,
        70.0
    );
    assert_eq!(complete_set(&healthy), ["openrouter"]);

    fixture.failures.lock().unwrap().insert(named.into());
    force_due(&registry, "openrouter");
    tick(&registry).await;
    let failed = registry.usage_snapshot(None).await;
    assert_eq!(failed.entries.len(), 2);
    let failed_key = failed
        .entries
        .iter()
        .find(|row| row.credential_ref.as_deref() == Some(named))
        .unwrap();
    assert_eq!(
        failed_key.error_class.as_deref(),
        Some("credential_rejected")
    );
    assert!(failed_key.account.is_none());
    assert!(complete_set(&failed).is_empty());
}

#[tokio::test]
async fn dead_openai_platform_sessions_are_separate_and_an_unnamed_claude_stays_collapsed() {
    let (registry, loader, fixture) = fixture("openai-platform");
    let ids = ["apikey:openai-session", "apikey:openai-session:fixture"];
    fixture
        .failures
        .lock()
        .unwrap()
        .extend(ids.map(str::to_owned));
    loader.install_snapshot(listing(&ids.map(|id| (id, 1))), Instant::now());
    tick(&registry).await;
    let snapshot = registry.usage_snapshot(None).await;
    assert_eq!(usage_by_key(&snapshot), ids.map(|id| (id, None)));
    assert!(complete_set(&snapshot).is_empty());

    let (claude, loader, _) = self::fixture("claude");
    loader.install_snapshot(
        listing(&[("oauth:anthropic", 1), ("oauth:anthropic:fixture", 1)]),
        Instant::now(),
    );
    tick(&claude).await;
    let snapshot = claude.usage_snapshot(None).await;
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].account, None);
    assert_eq!(snapshot.entries[0].label, None);
    assert!(complete_set(&snapshot).is_empty());
}

#[tokio::test]
async fn a_key_stored_anew_under_its_id_loses_the_old_readings_at_a_lower_version_too() {
    let (registry, loader, fixture) = fixture("deepseek");
    let stored = |version, incarnation: Option<&str>, key: u8| {
        let mut listing = listing(&[(FIRST, version)]);
        listing.rows[0].incarnation = incarnation.map(str::to_owned);
        listing.rows[0].same_key = Some(format!("{key:032x}"));
        listing
    };
    for (listing, used, reads) in [
        (stored(2, Some("first"), 1), 20.0, 1),
        // The key's shared reference alone is no new record.
        (stored(2, Some("first"), 2), 20.0, 1),
        (stored(1, Some("second"), 3), 10.0, 2),
        // An older vault says nothing about incarnations.
        (stored(1, None, 3), 10.0, 2),
    ] {
        let key = listing.rows[0].same_key.clone();
        loader.install_snapshot(listing, Instant::now());
        tick(&registry).await;
        let snapshot = registry.usage_snapshot(None).await;
        assert_eq!(usage_by_key(&snapshot), [(FIRST, Some(used))]);
        assert_eq!(snapshot.entries[0].same_key, key);
        assert_eq!(fixture.read.lock().unwrap().len(), reads);
    }
}

/// The program that is published today: see `fold_key_lines`.
#[tokio::test]
async fn the_default_registry_folds_unnamed_keys_into_one_row() {
    let defaults = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
    assert!(defaults.folds_key_lines);

    let (mut registry, loader, fixture) = fixture("deepseek");
    registry.folds_key_lines = true;
    loader.install_snapshot(listing(&[(FIRST, 1)]), Instant::now());
    tick(&registry).await;
    let one = registry.usage_snapshot(None).await;
    assert_eq!(usage_by_key(&one), [(FIRST, Some(10.0))]);
    assert_eq!(complete_set(&one), ["deepseek"]);

    loader.install_snapshot(listing(&[(FIRST, 1), (SECOND, 1)]), Instant::now());
    tick(&registry).await;
    let two = registry.usage_snapshot(None).await;
    assert!(complete_set(&two).is_empty());
    assert_eq!(two.entries.len(), 1);
    let row = &two.entries[0];
    assert_eq!((&row.account, &row.credential_ref), (&None, &None));
    assert_eq!((&row.label, &row.same_key), (&None, &None));
    assert!(row.usage.is_none() && row.causes.is_none());
    assert_eq!(row.error_class.as_deref(), Some("credential_unusable"));
    assert_eq!(row.api_provider.as_deref(), Some("deepseek"));
    assert_eq!(
        row.error.as_deref(),
        Some(
            "credential unusable: Keep one of the 2 keys: \
             `ck auth list`, `ck auth logout --id <id>`"
        )
    );

    assert!(row.error.as_ref().unwrap().chars().count() <= 100);

    // Without any figures the first key says what is wrong with it.
    fixture
        .failures
        .lock()
        .unwrap()
        .extend([FIRST.to_owned(), SECOND.to_owned()]);
    loader.install_snapshot(listing(&[(FIRST, 2), (SECOND, 2)]), Instant::now());
    tick(&registry).await;
    let failed = registry.usage_snapshot(None).await;
    assert_eq!(usage_by_key(&failed), [(FIRST, None)]);
    assert_eq!(
        failed.entries[0].error_class.as_deref(),
        Some("credential_rejected")
    );
    assert!(complete_set(&failed).is_empty());
}

/// Rows that name their account aren't unnamed keys, and neither are sign-ins.
#[test]
fn only_unnamed_keys_are_folded() {
    let row = |provider: &str, id: &str, account: Option<&str>| {
        let mut row = ProviderUsage::degraded(provider, "synthetic");
        row.credential_ref = Some(id.into());
        row.account = account.map(str::to_owned);
        row
    };
    let rows = vec![
        row("claude", "oauth:anthropic", None),
        row("claude", "oauth:anthropic:second", None),
        row("openrouter", "apikey:openrouter", Some("first")),
        row("openrouter", "apikey:openrouter:second", Some("second")),
        row("deepseek", FIRST, None),
    ];
    let (mut folded, mut complete) = (rows.clone(), vec!["openrouter".to_owned()]);
    crate::fold_key_lines(&mut folded, &mut complete);
    assert_eq!(folded, rows);
    assert_eq!(complete, ["openrouter"]);
}

/// The vault raises a sign-in's version with each token renewal, without a new
/// listing. A stored key's version only rises when the key is another one.
#[tokio::test]
async fn a_reading_ahead_of_the_listing_keeps_only_a_sign_ins_shared_id() {
    for (name, id, kept) in [
        ("claude", "oauth:anthropic", true),
        ("deepseek", FIRST, false),
    ] {
        let (registry, loader, _) = fixture(name);
        loader.install_snapshot(listing(&[(id, 2)]), Instant::now());
        tick(&registry).await;
        let behind = listing(&[(id, 1)]);
        let shared = behind.rows[0].same_key.clone();
        loader.install_snapshot(behind, Instant::now());
        let snapshot = registry.usage_snapshot(None).await;
        assert!(snapshot.entries[0].usage.is_some());
        assert_eq!(snapshot.entries[0].same_key, shared.filter(|_| kept));
    }
}

#[tokio::test]
async fn a_sign_in_stored_anew_keeps_its_readings_until_the_next_poll() {
    let (registry, loader, fixture) = fixture("claude");
    for incarnation in ["first", "second"] {
        let mut listing = listing(&[("oauth:anthropic", 1)]);
        listing.rows[0].incarnation = Some(incarnation.into());
        loader.install_snapshot(listing, Instant::now());
        tick(&registry).await;
        let snapshot = registry.usage_snapshot(None).await;
        assert!(snapshot.entries[0].usage.is_some());
    }
    assert_eq!(*fixture.read.lock().unwrap(), ["oauth:anthropic"]);
}

#[tokio::test]
async fn vault_labels_and_same_keys_are_optional_bounded_wire_members() {
    let (registry, loader, _) = fixture("deepseek");
    let long = format!("{FIRST}:{}", "é".repeat(400));
    let mut listing = listing(&[(FIRST, 1), (&long, 2)]);
    listing.rows[0].same_key = None;
    loader.install_snapshot(listing, Instant::now());
    tick(&registry).await;
    let reply = registry.usage_snapshot(None).await.to_envelope();
    let entries = reply["result"].as_array().unwrap();
    assert_eq!(entries[0]["credentialRef"], FIRST);
    assert!(entries[0].get("label").is_none());
    assert!(entries[0].get("sameKey").is_none());
    assert_eq!(entries[1]["credentialRef"], long);
    assert_eq!(entries[1]["sameKey"], format!("{:032x}", 2));
    let label = entries[1]["label"].as_str().unwrap();
    assert_eq!(label, format!("{}… [288 more bytes]", "é".repeat(256)));
    assert_eq!(
        crate::vault_handles::credential_label("kimi-for-coding:fixture:west"),
        Some("fixture:west")
    );
    assert_eq!(
        crate::vault_handles::credential_label("apikey:siliconflow-cn:fixture"),
        Some("fixture")
    );
    assert_eq!(
        crate::vault_handles::credential_label("apikey:siliconflow-country:fixture"),
        None
    );
    for (key, passes) in [
        ("3b80e5a1f6974c2d8e0a5d61c7f4b392", true),
        ("3B80E5A1F6974C2D8E0A5D61C7F4B392", false),
        ("3b80e5a1f6974c2d8e0a5d61c7f4b39", false),
        ("", false),
    ] {
        assert_eq!(crate::is_same_key(key), passes, "{key}");
    }
}
