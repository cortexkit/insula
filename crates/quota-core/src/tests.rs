// Test clients live for one test, so the pool bound in clippy.toml's client
// rule does not apply to them.
#![allow(clippy::disallowed_methods)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::codex_resets::{
    evaluate_trigger, normalize_credits, reporting_eligible, response_now, AuthFailureContext,
    ConsumeOutcome, CreditsHttpResponse, RedemptionJournal, ReqwestResetTransport, Reservation,
    ResetCoordinator, ResetRequest, ResetTickInput, ResetTransport, TriggerInput, UsageFacts,
};
use crate::credential_source::{
    CredentialSource, CredentialStatus, ScopedRowState, ScopedSnapshot, VaultCredential,
    VaultGetError,
};
use crate::model::{AccountInfo, ExtraWindow, RateWindow, Usage};
use crate::provider::{AccountObservation, CredentialHandle, FetchError, HandlesError};
use crate::refresh::{
    Incarnation, BASE_INTERVAL, FETCH_BLACKOUT_HORIZON, FETCH_DEADLINE, FRESH_HORIZON,
    MAX_TRANSIENT_BACKOFF,
};
use crate::vault_handles::VaultHandleLoader;

mod causes;
mod codex_seats;
mod ended_sign_ins;
mod no_vault;
mod percent_range;
mod renewing_vault;
mod replaced_records;
mod request_scheduling;
mod stored_keys;
mod two_sign_ins;
mod waits;

fn handle(id: &str) -> CredentialHandle {
    CredentialHandle::new(id)
}

fn observed(account: Option<&str>) -> Option<AccountObservation> {
    Some(AccountObservation::new(
        account.map(ToString::to_string),
        None,
    ))
}

async fn tick(registry: &Registry) {
    registry.refresh_tick(&CancellationToken::new()).await;
}

pub(crate) fn force_due(registry: &Registry, provider: &str) {
    let mut store = registry.store.lock().unwrap();
    for (key, mut slot) in store.snapshot() {
        if key.provider != provider {
            continue;
        }
        slot.next_due_at = Instant::now();
        let incarnation = slot.incarnation;
        let attempt_sequence = slot.attempt_sequence;
        assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
    }
}

fn slot(registry: &Registry, provider: &str, handle_id: &str) -> ProviderSlot {
    let key = SlotKey::new(provider, handle(handle_id));
    registry.store.lock().unwrap().get(&key).unwrap().clone()
}

struct StubProvider {
    name: &'static str,
    cookie: bool,
    ok: bool,
}

#[async_trait]
impl UsageProvider for StubProvider {
    fn name(&self) -> &str {
        self.name
    }

    fn is_cookie_based(&self) -> bool {
        self.cookie
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        if self.ok {
            FetchAttempt::success(None, "test", Usage::default())
        } else {
            FetchAttempt::failure(None, None, FetchError::NoSession("stub degraded".into()))
        }
    }
}

fn registry(specs: &[(&'static str, bool, bool)]) -> Registry {
    Registry::new(
        specs
            .iter()
            .map(|&(name, cookie, ok)| {
                Box::new(StubProvider { name, cookie, ok }) as Box<dyn UsageProvider>
            })
            .collect(),
    )
}

#[tokio::test]
async fn after_turn_observer_receives_the_serving_snapshot() {
    let registry = registry(&[("deepseek", false, true)]);
    let cancel = CancellationToken::new();
    let observed = Mutex::new(Vec::new());
    registry
        .refresh_loop_observed(cancel.clone(), |snapshot| {
            *observed.lock().unwrap() = snapshot.entries;
            cancel.cancel();
            std::future::ready(())
        })
        .await;
    let expected = registry.get_usage(None).await;
    assert_eq!(expected.len(), 1);
    assert_eq!(
        serde_json::to_value(&*observed.lock().unwrap()).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
}

#[tokio::test]
async fn refresher_counts_each_dispatched_fetch_attempt_per_provider() {
    let registry = registry(&[("due", false, true), ("not_due", false, true)]);
    tick(&registry).await;

    let defer_not_due = || {
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            if key.provider != "not_due" {
                continue;
            }
            slot.next_due_at = Instant::now() + Duration::from_secs(60);
            let incarnation = slot.incarnation;
            let attempt_sequence = slot.attempt_sequence;
            assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
        }
    };

    defer_not_due();
    tick(&registry).await;
    assert_eq!(
        registry.health().fetch_attempts_by_provider,
        [("due".to_string(), 1), ("not_due".to_string(), 1)]
            .into_iter()
            .collect()
    );

    for expected_due_attempts in 2..=3 {
        force_due(&registry, "due");
        tick(&registry).await;
        assert_eq!(
            registry.health().fetch_attempts_by_provider,
            [
                ("due".to_string(), expected_due_attempts),
                ("not_due".to_string(), 1)
            ]
            .into_iter()
            .collect()
        );
    }
}

struct BlockingProvider {
    name: &'static str,
    started: Arc<Notify>,
    gate: Arc<Notify>,
}

#[async_trait]
impl UsageProvider for BlockingProvider {
    fn name(&self) -> &str {
        self.name
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        self.started.notify_one();
        self.gate.notified().await;
        FetchAttempt::success(None, "test", Usage::default())
    }
}

struct RelaxThenBlockProvider {
    calls: AtomicUsize,
    started: Arc<Notify>,
    gate: Arc<Notify>,
}

#[async_trait]
impl UsageProvider for RelaxThenBlockProvider {
    fn name(&self) -> &str {
        "codex"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return FetchAttempt::success(None, "test", full_usage(47.0)).with_relax_eligible(true);
        }
        self.started.notify_one();
        self.gate.notified().await;
        FetchAttempt::success(None, "test", full_usage(99.0))
    }
}

#[tokio::test]
async fn f4_in_flight_refresh_revokes_previous_relaxation() {
    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let registry = Arc::new(Registry::new(vec![Box::new(RelaxThenBlockProvider {
        calls: AtomicUsize::new(0),
        started: Arc::clone(&started),
        gate: Arc::clone(&gate),
    })]));
    tick(&registry).await;
    assert_eq!(primary_percent(&registry.get_usage(None).await[0]), 0.0);

    force_due(&registry, "codex");
    let refresh = {
        let registry = Arc::clone(&registry);
        tokio::spawn(async move { registry.refresh_tick(&CancellationToken::new()).await })
    };
    started.notified().await;
    assert_eq!(
        primary_percent(&registry.get_usage(None).await[0]),
        47.0,
        "the raw stored value must be visible while a newer fetch is in flight"
    );
    gate.notify_one();
    refresh.await.unwrap();
}

/// The parts of a source file that ship, with every test module removed.
///
/// EVERY SOURCE WALK HERE USED `split("#[cfg(test)]")` AND EVERY ONE OF THEM WAS
/// READING A TRUNCATED FILE. That attribute appears on production items too --
/// a `thread_local!` used only under test, a constructor like `new_for_test`, a
/// helper gated for one platform -- so splitting on it stops at the FIRST such
/// item rather than at a test module. Measured across both crates on 2026-09-04,
/// ten files were cut short:
///
///   lib.rs           saw   1.9% of its production body
///   refresh.rs       saw  26.9%
///   vault_client.rs  saw  60.7%   -- and hid 3 of its stderr emissions
///   codex.rs         saw  66.5%   -- and hid 2 more
///
/// So a fence over "every production module" was examining 23 of 29 emission
/// sites and reporting a clean pass. The failure is silent in the direction that
/// matters: a walk that sees less finds fewer offenders and looks healthier.
///
/// REMOVING BLOCKS RATHER THAN CUTTING AT THE FIRST ONE, which is the second
/// defect and the less obvious one. Six files name their test module something
/// other than `tests` (`stage_tests`, `wallet_tests`, `credit_pool_tests`), and
/// eight carry top-level items AFTER their first test module -- `model.rs` puts
/// `pub fn windows_mut` there, which a cut-at-the-first rule would drop while
/// claiming to examine the file. Cutting trades one blind spot for another.
///
/// Line-based rather than brace-matched ON PURPOSE: several files embed raw
/// strings full of JS and XML braces, so counting braces would need a lexer to be
/// correct and would fail silently when it was not. A top-level module's closing
/// brace is `}` at column zero, which rustfmt guarantees and no embedded literal
/// in this workspace produces. `the_production_boundary_removes_test_modules`
/// pins that this leaks no test code.
///
/// `scripts/prod_body.py` has cut correctly for weeks. The rule existed in the
/// tooling and not in the tests, which is why five checks here shared one defect.
pub(crate) fn production_body(source: &str) -> String {
    production_lines(source)
        .into_iter()
        .map(|(_, line)| line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The lines `production_body` keeps, each with its 1-based line number in the
/// original file, for a check that has to name where an offender is. One
/// implementation of the rule serves both, so they cannot disagree about what
/// counts as a test module.
fn production_lines(source: &str) -> Vec<(usize, &str)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut kept = Vec::with_capacity(lines.len());
    let mut index = 0;

    while index < lines.len() {
        // A test module may be `pub(crate)` so the registry tests can share its
        // fixtures; it is still test code.
        let opens_test_module = lines[index].trim_end() == "#[cfg(test)]"
            && lines.get(index + 1).is_some_and(|next| {
                let next = next.strip_prefix("pub(crate) ").unwrap_or(next);
                next.starts_with("mod ") && next.ends_with('{')
            });
        if opens_test_module {
            index += 2;
            while index < lines.len() && lines[index] != "}" {
                index += 1;
            }
            // Step past the closing brace. An unterminated module (only possible
            // in a file that does not compile) consumes the rest, which is the
            // safe direction: it cannot admit test code as production.
            index += 1;
            continue;
        }
        kept.push((index + 1, lines[index]));
        index += 1;
    }

    kept
}

/// `providers_with_a_lane_beside_vault` names exactly the coexisting providers.
///
/// This backs the falsifier in `vault-lanes`, which reports a DUAL_LANE exemption
/// as STALE when the provider it names no longer enumerates a lane beside its
/// vault handles. That checker runs only against a live daemon, so without this
/// the predicate is verifiable on one host and nowhere else -- and the defect it
/// exists to catch (an exemption outliving its reason) is invisible precisely
/// because it raises no alarm.
///
/// All three arms matter and each fails differently: over-wide exempts a provider
/// whose stored lane is then never verified, under-wide makes the checker cry
/// wolf on a provider that is working, and treating an enumeration ERROR as
/// coexistence would turn an unreadable config into a silent exemption -- the
/// failure this whole checker exists to catch, wearing the costume of a skip.
#[test]
fn a_lane_beside_vault_is_named_only_when_both_kinds_are_enumerated() {
    struct LaneStub {
        name: &'static str,
        handles: Vec<CredentialHandle>,
        /// Enumeration fails before it can produce an authoritative handle set.
        refuses: bool,
    }

    #[async_trait]
    impl UsageProvider for LaneStub {
        fn name(&self) -> &str {
            self.name
        }

        fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
            if self.refuses {
                return Err(crate::provider::HandlesError::new(
                    "stub refuses to enumerate",
                ));
            }
            Ok(self.handles.clone())
        }

        async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
            FetchAttempt::success(None, "test", Usage::default())
        }
    }

    let vault = || CredentialHandle::scoped("oauth:test", "oauth");
    let registry = Registry::new(vec![
        Box::new(LaneStub {
            name: "both",
            handles: vec![CredentialHandle::implicit(), vault()],
            refuses: false,
        }),
        Box::new(LaneStub {
            name: "vault-only",
            handles: vec![vault()],
            refuses: false,
        }),
        Box::new(LaneStub {
            name: "local-only",
            handles: vec![CredentialHandle::implicit()],
            refuses: false,
        }),
        Box::new(LaneStub {
            name: "none",
            handles: Vec::new(),
            refuses: false,
        }),
        // THE ARM THAT WAS UNDEFENDED: an enumeration failure must NOT be read
        // as coexistence. Assuming it would turn a broken source into a silent
        // exemption -- the failure the checker exists to catch, wearing the
        // costume of a skip. Proved by mutation: returning `true` on the error
        // path reddened nothing until this stub existed.
        Box::new(LaneStub {
            name: "unreadable",
            handles: vec![CredentialHandle::implicit(), vault()],
            refuses: true,
        }),
    ]);

    assert_eq!(
        registry.providers_with_a_lane_beside_vault(),
        vec!["both"],
        "only a provider enumerating BOTH kinds can publish the other lane's source"
    );
}

/// No provider offers an implicit local lane BESIDE vault handles, except one.
///
/// THE SHAPE, reported on insula#19 and then found a second time by sweep: an
/// implicit lane enumerated alongside vault handles is a second slot for one
/// account. The pair deduplicates only while BOTH resolve the same identity --
/// and a local lane that resolves none deduplicates only while the vault side is
/// unlabelled too. Label the vault record and the row splits, publishing whatever
/// the local lane has become: a tombstone after a custody migration (grok), or a
/// permanently refused credential after an upstream sunset (gemini).
///
/// Both were fixed by hand. This is the fence, because the defect is an ABSENCE
/// -- a guard nobody wrote -- and a new provider written from the shape of an old
/// one inherits it silently. Neither instance failed a test when it landed.
///
/// CODEX IS EXEMPT AND THE REASON IS VERIFIED AT SOURCE, not assumed:
/// `ServedCodexContext::local` sets `canonical_account_id` from the credential
/// store, so its local lane resolves an identity of its own and deduplicates
/// against a labelled vault sibling correctly. The exemption is keyed on that
/// property, so a change making codex's local lane identity-less should REMOVE
/// the exemption rather than widen it.
#[test]
fn no_provider_mixes_an_identity_less_local_lane_with_vault_handles() {
    use crate::vault_handles::CREDENTIAL_FAMILIES;
    // Verified at crates/quota-core/src/codex.rs `ServedCodexContext::local`.
    const EXEMPT: &[&str] = &["codex"];

    let registry = Registry::with_defaults(
        crate::config::QuotaConfig::default(),
        Some(Arc::new(DefaultListSource)),
    );
    let loader = Arc::clone(
        registry
            .vault_handle_loader
            .as_ref()
            .expect("the default registry wires a vault handle loader"),
    );
    let offering_implicit = |registry: &Registry| -> Vec<String> {
        registry
            .providers
            .iter()
            .filter(|provider| {
                provider
                    .fetcher
                    .handles()
                    .is_ok_and(|handles| handles.contains(&CredentialHandle::implicit()))
            })
            .map(|provider| provider.name.clone())
            .collect()
    };

    // NOT VACUOUS: with the vault answered and holding nothing, the providers
    // that keep an implicit lane for a `NoSession` entry do offer it here, so
    // the check below runs against real implicit lanes rather than an
    // environment that offers none. (Before any answer the vault-backed
    // providers refuse to enumerate at all.)
    loader.install_snapshot(scoped_snapshot(1, Vec::new()), Instant::now());
    let before = offering_implicit(&registry);
    for provider in ["deepseek", "openrouter", "synthetic"] {
        assert!(
            before.iter().any(|name| name == provider),
            "{provider} offers no implicit lane without a deposit, so this test no \
             longer exercises the shape it guards: {before:?}"
        );
    }

    // One deposit in every family at once, so every vault-backed provider has a
    // vault handle to show beside whatever local lane it offers.
    let mut rows = Vec::new();
    for (family, _) in CREDENTIAL_FAMILIES {
        let deposit = format!("{family}:fence");
        if rows
            .iter()
            .any(|row: &ScopedRowState| row.credential_id == deposit)
        {
            continue;
        }
        let credential_type = if family.starts_with("cookie:") {
            "cookie"
        } else if family.starts_with("apikey:") || *family == "kimi-for-coding" {
            "apikey"
        } else {
            "oauth"
        };
        rows.push(scoped_row(&deposit, credential_type, 1, "active"));
    }
    loader.install_snapshot(scoped_snapshot(1, rows), Instant::now());

    let mut mixers = Vec::new();
    for provider in &registry.providers {
        let Ok(handles) = provider.fetcher.handles() else {
            continue;
        };
        let has_vault = handles.iter().any(CredentialHandle::is_vault);
        if has_vault && handles.contains(&CredentialHandle::implicit()) {
            mixers.push(provider.name.as_str());
        }
    }
    mixers.retain(|name| !EXEMPT.contains(name));
    assert!(
        mixers.is_empty(),
        "these providers offer an implicit local lane beside vault handles: \
         {mixers:?}. Either return the vault set alone when it is non-empty (see \
         anthropic, deepseek, grok, openrouter, synthetic), or add an \
         exemption stating why this provider's LOCAL lane resolves an account \
         identity of its own."
    );
}

/// The boundary helper removes test modules and keeps everything else.
///
/// Pinned against REAL FILES rather than synthetic strings, because both defects
/// this replaces were invisible on synthetic ones: a fixture with a single
/// `#[cfg(test)] mod tests` at the end passes under the naive split, the
/// cut-at-first rule, and this one. Only files carrying an early attribute on a
/// production item, or production code after a test module, separate them.
///
/// Three properties, and each corresponds to a way this has been got wrong:
/// it must see far more than the naive split (the truncation defect), it must
/// keep a production item that sits after a test module (the cutting defect),
/// and it must leak no test code (the reason a cheap rule is tempting at all).
#[test]
fn the_production_boundary_removes_test_modules() {
    // Plant a violation before trusting the source walk: arbitrary test module
    // names must be stripped without dropping the production item after them.
    let planted = "fn before() {}\n#[cfg(test)]\nmod checks {\n    #[test]\n    fn violation() {}\n}\nfn after() {}\n";
    let body = production_body(planted);
    assert!(
        !body.contains("violation"),
        "planted test code must be stripped"
    );
    assert!(body.contains("fn before()") && body.contains("fn after()"));
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    // lib.rs carries `#[cfg(test)]` on a test hook near its top, so the naive
    // split stops there and reads a small fraction of the file.
    let lib = std::fs::read_to_string(src.join("lib.rs")).expect("lib.rs is readable");
    let naive = lib.split("#[cfg(test)]").next().unwrap_or_default();
    let real = production_body(&lib);
    assert!(
        real.len() > naive.len() * 2,
        "lib.rs carries #[cfg(test)] on a production item, so the naive split \
         sees dramatically less: naive {} bytes, real {} bytes",
        naive.len(),
        real.len()
    );

    // model.rs defines `windows_mut` AFTER its first test module. A rule that
    // cuts rather than removes drops it while reporting the file as examined.
    let model = std::fs::read_to_string(src.join("model.rs")).expect("model.rs is readable");
    assert!(
        production_body(&model).contains("pub fn windows_mut"),
        "a production item after a test module must survive"
    );

    // The walk every production scan uses reaches subdirectories and leaves out
    // files that are test modules from their first line.
    let files = production_sources_under(&src);
    let walked = |relative: &str| files.iter().any(|path| *path == src.join(relative));
    assert!(walked("muse/web.rs") && walked("lib.rs"));
    for test_only in ["tests.rs", "loopback.rs", "muse/web_tests.rs"] {
        assert!(!walked(test_only), "{test_only} is test code");
    }

    // And nothing test-shaped may survive anywhere, or a walk would flag test
    // scaffolding as a production violation and push authors to weaken it.
    for path in files {
        let source = std::fs::read_to_string(&path).expect("a readable source file");
        let production = production_body(&source);
        assert!(
            !production.contains("#[test]") && !production.contains("#[tokio::test]"),
            "test code leaked into the production body of {}",
            path.display()
        );
    }
}

/// Errors with a literal message or format string at the construction site.
fn provider_errors(production: &str) -> Vec<FetchError> {
    let mut errors = Vec::new();
    for site in production.split("FetchError::").skip(1) {
        let Some((variant, rest)) = site.split_once('(') else {
            continue;
        };
        let rest = rest.trim_start();
        let rest = rest.strip_prefix("format!(").unwrap_or(rest).trim_start();
        let Some(literal) = rest.strip_prefix('"') else {
            continue;
        };
        let mut text = String::new();
        let mut chars = literal.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    // A line that goes on in the next one.
                    Some('\n') => while chars.next_if(|c| c.is_whitespace()).is_some() {},
                    Some(escaped) => text.push(escaped),
                    None => break,
                },
                c => text.push(c),
            }
        }
        let error = match variant {
            "NoSession" => FetchError::NoSession(text),
            "CredentialUnusable" => FetchError::CredentialUnusable(text),
            "NoQuotaReported" => FetchError::NoQuotaReported(text),
            "LocalSourceUnavailable" => FetchError::LocalSourceUnavailable(text),
            "Unauthorized" => FetchError::Unauthorized(text),
            "Upstream" => FetchError::Upstream(text),
            "Decode" => FetchError::Decode(text),
            "known" => {
                use crate::causes::{FileLegacy, KnownCause, LoginLegacy, Program};
                let Some((_, cause)) = rest.split_once("KnownCause::") else {
                    continue;
                };
                let legacy = if cause
                    .split(')')
                    .next()
                    .unwrap_or_default()
                    .contains("LoginLegacy::Unusable")
                {
                    LoginLegacy::Unusable
                } else {
                    LoginLegacy::Unauthorized
                };
                let kind = cause
                    .split(|c: char| !c.is_ascii_alphabetic() && c != '_')
                    .next()
                    .unwrap();
                let cause = match kind {
                    "AddressNotAllowed" => KnownCause::AddressNotAllowed,
                    "KeyLacksRight" => KnownCause::KeyLacksRight,
                    "KeyRefused" => KnownCause::KeyRefused,
                    "KeyUnreadable" => KnownCause::KeyUnreadable,
                    "LocalFileUnreadable" => {
                        KnownCause::LocalFileUnreadable(Program::Codex, FileLegacy::Unusable)
                    }
                    "LocalLoginEnded" => KnownCause::LocalLoginEnded(Program::Codex, legacy),
                    "NeedsOwner" => KnownCause::NeedsOwner,
                    "NoRecentReading" => KnownCause::NoRecentReading(Program::Codex),
                    "PaymentMethodMissing" => KnownCause::PaymentMethodMissing,
                    "ProgramNotRunning" => KnownCause::ProgramNotRunning(Program::Codex),
                    "Refused" => KnownCause::Refused,
                    "SettingsIncomplete" => KnownCause::SettingsIncomplete(None),
                    "SignInEnded" => KnownCause::SignInEnded,
                    "unreadable_file" => KnownCause::unreadable_file(Program::Codex),
                    "WebLoginEnded" => KnownCause::WebLoginEnded(legacy),
                    "WorkspaceClosed" => KnownCause::WorkspaceClosed,
                    _ => continue,
                };
                FetchError::known(text, cause)
            }
            _ => continue,
        };
        errors.push(error);
    }
    errors
}

fn provider_messages(production: &str) -> Vec<String> {
    provider_errors(production)
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[test]
fn known_failure_sites_keep_their_technical_text_and_class() {
    let pinned: Vec<(&str, &str, &str)> =
        serde_json::from_str(include_str!("../fixtures/failure-messages.json")).unwrap();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut actual = std::collections::BTreeMap::new();
    for (file, class, text) in pinned {
        let expected = actual.entry(file).or_insert_with(|| {
            provider_errors(&production_body(
                &std::fs::read_to_string(src.join(file)).unwrap(),
            ))
            .iter()
            .map(|error| (error.error_class(), error.to_string()))
            .collect::<Vec<_>>()
        });
        let index = expected.iter().position(|(c, t)| *c == class && t == text);
        assert!(index.is_some(), "{file}: missing ({class}, {text:?})");
        expected.swap_remove(index.unwrap());
    }
}

/// Whether a published message asks a person to do something.
fn asks_for_a_step(message: &str) -> bool {
    const OPENERS: &[&str] = &[
        "Add ", "Ask ", "Give ", "Keep ", "Remove ", "Run ", "Set ", "Sign ", "Store ", "Use ",
    ];
    const PHRASES: &[&str] = &[
        "sign in",
        "run `",
        "logout`",
        "ask the ",
        "must ",
        "capture ",
        "check the ",
    ];
    let (_, text) = message.split_once(": ").unwrap_or_default();
    OPENERS.iter().any(|opener| text.starts_with(opener))
        || PHRASES
            .iter()
            .any(|phrase| text.to_lowercase().contains(phrase))
}

/// `ck quota` cuts a message after 120 characters. A step that is cut off can't
/// be followed, so every message that asks for one stays under that with room.
#[test]
fn every_message_that_asks_for_a_step_is_short_enough_to_be_read_whole() {
    let planted = "Err(FetchError::Unauthorized(format!(\n    \"expired; \\\n     sign in\"\n)))";
    let read = provider_messages(planted);
    assert_eq!(read, ["unauthorized: expired; sign in"]);
    assert!(asks_for_a_step(&read[0]));

    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut asking, mut filled_in, mut too_long) = (0, HashSet::new(), Vec::new());
    for path in production_sources_under(&src) {
        let source = std::fs::read_to_string(&path).expect("a readable source file");
        for message in provider_messages(&production_body(&source)) {
            if !asks_for_a_step(&message) {
                continue;
            }
            asking += 1;
            if message.contains('{') {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                filled_in.insert(name);
            } else if message.chars().count() > 100 {
                too_long.push(message);
            }
        }
    }
    assert!(too_long.is_empty(), "{too_long:#?}");
    assert!(asking > 20, "only {asking} messages were found");
    // Their own tests measure these with real values.
    let measured = ["doubao.rs", "lib.rs", "vercel_budget.rs"];
    assert_eq!(filled_in, HashSet::from(measured.map(str::to_string)));
}

/// Every production stderr tag must come from the shared crate constant.
///
/// Supervised modules write to one shared log, so a literal prefix in a new
/// emission would make that line invisible to a reader selecting this module.
/// Test-only diagnostics are excluded because they do not reach a supervised
/// process and may intentionally describe test scaffolding.
///
/// BOTH CRATES, and the second one is why this is not just the obvious walk.
/// `quota-core` holds 23 of the emission sites and `quota-module` holds 6 --
/// including the startup line an operator sees first. A walk rooted at this
/// crate's `CARGO_MANIFEST_DIR` covers only its own, so a literal reintroduced in
/// the module crate would pass a fence that reports itself as covering "every
/// production module". The sibling path is relative because the two crates are
/// fixed in one workspace; if that stops being true this fails loudly on a
/// missing directory rather than silently examining fewer files.
#[test]
fn production_stderr_emissions_do_not_hard_code_ck_tags() {
    let core = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let module = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../quota-module/src")
        .canonicalize()
        .expect("the sibling module crate must be present in this workspace");
    let mut offenders = Vec::new();
    let mut examined = 0usize;

    for dir in [core, module] {
        for path in production_sources_under(&dir) {
            let name = path.display().to_string();
            let source = std::fs::read_to_string(&path).expect("a readable source file");
            let production = production_body(&source);
            examined += 1;
            let mut remainder = production.as_str();
            while let Some(start) = remainder.find("eprintln!(") {
                let invocation = &remainder[start..];
                let Some(end) = invocation.find(");") else {
                    break;
                };
                if invocation[..end].contains("[ck-") {
                    offenders.push(name.clone());
                    break;
                }
                remainder = &invocation[end + 2..];
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "production stderr emissions must use LOG_TAG, not hard-coded prefixes: {offenders:?}"
    );
    // Floor covers BOTH crates, so a walk that silently lost one of them fails
    // here rather than reporting a clean pass over half the population.
    assert!(
        examined > 55,
        "expected to examine both crates' production modules; examined only {examined}"
    );
}

/// The marks a browser-store reader leaves in source, and what each one is.
///
/// Insula reads cookies only from vault deposits; Cerebellum is the one module
/// that reads browsers. Each string here is something a reader of Chrome's own
/// store cannot avoid naming: the Keychain item holding the cookie key and the
/// `security` verb that fetches it, the file holding the Windows/Linux key, and
/// the cookie database's path.
const BROWSER_STORE_MARKS: &[(&str, &str)] = &[
    (
        "Chrome Safe Storage",
        "the Keychain item holding Chrome's cookie key",
    ),
    (
        "find-generic-password",
        "the `security` verb that reads a Keychain item",
    ),
    (
        "Local State",
        "Chrome's file holding its cookie encryption key",
    ),
    (
        "/Cookies",
        "Chrome's cookie database path (`Default/Cookies`)",
    ),
    ("\\Cookies", "Chrome's cookie database path on Windows"),
];

/// The browser-store marks found in one production body, by name.
fn browser_store_marks(production: &str) -> Vec<&'static str> {
    BROWSER_STORE_MARKS
        .iter()
        .filter(|(mark, _)| production.contains(mark))
        .map(|(mark, _)| *mark)
        .collect()
}

/// Every `.rs` file under `dir`, recursively, so a module in a subdirectory
/// cannot sit outside the walk.
fn rust_sources_under(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("the source directory must be readable") {
        let path = entry.expect("a readable directory entry").path();
        if path.is_dir() {
            rust_sources_under(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// Every `.rs` file under `dir`, recursively, except whole-file test modules.
///
/// A file declared as `#[cfg(test)] mod name;` (this file, `loopback.rs`,
/// `muse/web_tests.rs`, the `usage_watch_tests/` directory) is test code from
/// its first line, and nothing inside it says so, so `production_body` would
/// keep all of it. The declarations are read from the walked files themselves,
/// so a new test-only file is left out without anyone listing it here, and a
/// production file is never skipped because of its name alone.
fn production_sources_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    rust_sources_under(dir, &mut files);

    let mut test_only: Vec<std::path::PathBuf> = Vec::new();
    for file in &files {
        let source = std::fs::read_to_string(file).expect("a readable source file");
        let lines: Vec<&str> = source.lines().map(str::trim).collect();
        let parent = file.parent().expect("a source file has a directory");
        let stem = file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        // Where this file's child modules live: beside it for a crate root or a
        // mod.rs, otherwise in a directory named after it.
        let children = if matches!(stem, "lib" | "main" | "mod") {
            parent.to_path_buf()
        } else {
            parent.join(stem)
        };
        for (index, line) in lines.iter().enumerate() {
            // `test-hooks` is enabled only by quota-module's dev-dependency, so a
            // module gated on it is test code that the module's own tests reuse.
            if *line != "#[cfg(test)]" && *line != "#[cfg(any(test, feature = \"test-hooks\"))]" {
                continue;
            }
            let mut explicit = None;
            for next in lines.iter().skip(index + 1).take(2) {
                if let Some(path) = next
                    .strip_prefix("#[path = \"")
                    .and_then(|rest| rest.strip_suffix("\"]"))
                {
                    explicit = Some(parent.join(path));
                    continue;
                }
                let declaration = next
                    .trim_start_matches("pub(crate) ")
                    .trim_start_matches("pub ");
                if let Some(name) = declaration
                    .strip_prefix("mod ")
                    .and_then(|rest| rest.strip_suffix(';'))
                {
                    match explicit.take() {
                        Some(path) => test_only.push(path),
                        None => {
                            test_only.push(children.join(format!("{name}.rs")));
                            test_only.push(children.join(name));
                        }
                    }
                }
                break;
            }
        }
    }

    files.retain(|file| !test_only.iter().any(|gated| file.starts_with(gated)));
    files
}

/// No production code in either crate reads a browser's cookie store.
///
/// The Chrome reader was removed because a deposit captured by Cerebellum is the
/// only cookie source: reading Chrome needed Full Disk Access, Keychain prompts,
/// and per-platform decryption, and could not work at all where App-Bound
/// Encryption seals the store. A reader added back would compile, pass every
/// provider test (they use deposits), and quietly reintroduce all of that, so
/// this fence looks for the names such a reader cannot avoid.
///
/// Comments count: a comment describing a browser-store read as current
/// behaviour is the same mistake in prose. This file is skipped because it
/// holds the marks themselves, for the control below.
#[test]
fn no_production_source_reads_a_browser_cookie_store() {
    // The control first: each mark planted in a snippet must be flagged, so a
    // matcher that can never match cannot pass this fence.
    for (mark, what) in BROWSER_STORE_MARKS {
        let planted = format!("fn reader() {{\n    let _ = \"{mark}\";\n}}\n");
        assert_eq!(
            browser_store_marks(&production_body(&planted)),
            vec![*mark],
            "the fence must flag {what}"
        );
    }
    assert!(browser_store_marks(&production_body("fn clean() {}\n")).is_empty());

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let module = root
        .join("../quota-module/src")
        .canonicalize()
        .expect("the sibling module crate must be present in this workspace");
    let mut files = Vec::new();
    rust_sources_under(&root.join("src"), &mut files);
    let core_files = files.len();
    rust_sources_under(&module, &mut files);

    let mut offenders = Vec::new();
    let mut examined = 0usize;
    for path in &files {
        if path.file_name().is_some_and(|name| name == "tests.rs") {
            continue;
        }
        let source = std::fs::read_to_string(path).expect("a readable source file");
        examined += 1;
        for mark in browser_store_marks(&production_body(&source)) {
            offenders.push(format!("{}: {mark}", path.display()));
        }
    }

    assert!(
        offenders.is_empty(),
        "production code must not read a browser cookie store; cookies come from \
         vault deposits only: {offenders:#?}"
    );
    // Both crates, so a walk that lost one fails here instead of passing over half.
    assert!(
        core_files > 40 && files.len() >= core_files + 3 && examined > 55,
        "expected to examine both crates' production modules; examined {examined} \
         ({core_files} in quota-core)"
    );
}

/// Every read of the launch nonce in production source, as `path:line: text`,
/// with the files examined.
///
/// A read is a string literal naming either nonce variable, or one of the
/// constants that name them. Whole-line comments are skipped so the reasons for
/// the rule can be written down beside the code; a trailing comment is not, which
/// errs towards a false alarm rather than a missed read.
fn launch_nonce_reads_in(dirs: &[std::path::PathBuf]) -> (Vec<String>, Vec<String>) {
    let mut offenders = Vec::new();
    let mut examined = Vec::new();

    for dir in dirs {
        // Recursive, and without whole-file test modules: tests.rs holds this
        // check's own list of names.
        for path in production_sources_under(dir) {
            let source = std::fs::read_to_string(&path).expect("a readable source file");
            examined.push(path.display().to_string());
            for (number, line) in production_lines(&source) {
                if line_reads_launch_nonce(line) {
                    offenders.push(format!("{}:{number}: {}", path.display(), line.trim()));
                }
            }
        }
    }
    (offenders, examined)
}

/// Whether one source line reads the launch nonce: a string literal naming
/// either nonce variable, or one of the constants that name them.
fn line_reads_launch_nonce(line: &str) -> bool {
    const LITERALS: [&str; 2] = ["\"SUBC_LAUNCH_NONCE\"", "\"SUBC_LAUNCH_NONCE_FD\""];
    const CONSTANTS: [&str; 3] = [
        "SUBC_LAUNCH_NONCE_ENV",
        "LAUNCH_NONCE_ENV",
        "LAUNCH_NONCE_FD_ENV",
    ];
    if line.trim_start().starts_with("//") {
        return false;
    }
    // Whole identifiers only: `LAUNCH_NONCE_ENV` is a suffix of
    // `SUBC_LAUNCH_NONCE_ENV`, and both are listed in their own right.
    let names_a_constant = line
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|token| CONSTANTS.contains(&token));
    names_a_constant || LITERALS.iter().any(|literal| line.contains(literal))
}

/// The launch-nonce matcher flags every read shape and nothing else.
///
/// The tree scan below asserts which files it read, so it cannot pass by
/// reading nothing. It can still pass with a matcher that matches nothing:
/// every line would come back clean and the offender list would be empty for
/// the wrong reason. This plants each read shape the matcher claims to catch,
/// and the lines it must leave alone, so a blind or over-wide matcher fails here
/// before the scan's empty result is trusted.
#[test]
fn the_launch_nonce_matcher_flags_planted_reads_and_nothing_else() {
    let reads = [
        r#"let nonce = std::env::var("SUBC_LAUNCH_NONCE");"#,
        r#"let fd = std::env::var_os("SUBC_LAUNCH_NONCE_FD");"#,
        "let nonce = std::env::var(subc_protocol::SUBC_LAUNCH_NONCE_ENV);",
        "let nonce = lookup(LAUNCH_NONCE_ENV);",
        "let fd = lookup(LAUNCH_NONCE_FD_ENV);",
    ];
    let clean = [
        "let launch_nonce = subc_os::launch_nonce()?;",
        "// SUBC_LAUNCH_NONCE is read through the accessor, never directly",
        "let token = OTHER_LAUNCH_NONCE_ENV_X;",
        r#"let name = "SUBC_LAUNCH_NONCE_SOMETHING";"#,
    ];
    let missed: Vec<_> = reads
        .iter()
        .filter(|line| !line_reads_launch_nonce(line))
        .collect();
    let flagged: Vec<_> = clean
        .iter()
        .filter(|line| line_reads_launch_nonce(line))
        .collect();
    assert!(
        missed.is_empty(),
        "the matcher misses these planted reads, so the tree scan's clean result \
         proves nothing: {missed:?}"
    );
    assert!(
        flagged.is_empty(),
        "the matcher flags lines that read nothing: {flagged:?}"
    );
}

/// Nothing in production reads the launch nonce except `subc_os::launch_nonce()`.
///
/// The daemon hands a supervised module its launch nonce on an inherited pipe,
/// descriptor 3, and for now also in the environment. The accessor reads the
/// pipe once, closes it and caches the value. So two rules follow, and a direct
/// read breaks one of them:
///
/// - reading the environment copy works today and fails silently when the daemon
///   stops setting it: HELLO goes out with no nonce and every vault route opens
///   as `Direct`, so every vault-backed account goes dark;
/// - reading the descriptor a second time reads and closes whatever the process
///   has opened at number 3 since, which is some unrelated socket or file.
///
/// BOTH CRATES: the direct reads this replaced were in `quota-module`, outside
/// this crate's own `src`, so a walk of this crate alone would pass while
/// missing the only places they ever were. And because a scan that finds no
/// files also finds no offenders, the test first asserts that it examined some
/// files, including `main.rs` and `vault_client.rs` in the module crate, before
/// trusting an empty offender list.
#[test]
fn no_production_source_reads_the_launch_nonce_directly() {
    let core = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let module = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../quota-module/src")
        .canonicalize()
        .expect("the sibling module crate must be present in this workspace");
    let dirs = [core, module];
    let (offenders, examined) = launch_nonce_reads_in(&dirs);

    assert!(
        !examined.is_empty(),
        "the scan examined no source files in {dirs:?}, so it proves nothing"
    );
    for required in [
        "quota-module/src/main.rs",
        "quota-module/src/vault_client.rs",
    ] {
        assert!(
            // By path components, not by string suffix: on Windows the examined
            // paths are joined with `\`, so a string suffix with `/` never matches
            // and the guard would fire on a correct scan.
            examined
                .iter()
                .any(|path| std::path::Path::new(path).ends_with(required)),
            "the scan must cover {required}, which reads the nonce; examined {examined:?}"
        );
    }
    assert!(
        offenders.is_empty(),
        "read the launch nonce through subc_os::launch_nonce(), not directly:\n{}",
        offenders.join("\n")
    );
}

/// No cookie provider reports an auth failure to the vault.
///
/// Reporting marks a credential stale so the NEXT get buys a refresh, and
/// recovery is automatic. That is the whole value, and it depends on the
/// credential being refreshable. A session cookie is not: the vault holds bytes
/// a human pasted, there is no refresh adapter and no intent behind it, so a
/// report would latch `needs_reauth` with no path out except a re-deposit the
/// operator is ALREADY being told to make by the wire error.
///
/// THE ARGUMENT IS THAT THE CALL CANNOT CHANGE ANY OUTCOME, not that it is
/// expensive. On a refreshable record a report is an INSTRUCTION: mark stale,
/// the next get exchanges, recovery is automatic and the operator never sees it.
/// On a cookie the identical call is only a LABEL, because the repair is a human
/// re-deposit either way.
///
/// An earlier version of this comment said the latch "has to be cleared" and
/// that the cost was therefore one-sided. THAT WAS FALSE: an overwrite sets
/// `state = 'active', stale_pending = 0`, so the re-deposit the operator is
/// already making clears the latch itself, and a latched cookie is mislabelled
/// until the next deposit rather than stranded.
///
/// That correction is BORROWED -- the vault seat's reading of their own store
/// (reported 2026-09-02), not a fact this repository can check. Dated because a
/// cited source with no date reads as current forever, and because the claim it
/// replaced was itself borrowed, believed, and wrong for weeks. The argument
/// above does not rest on it either way.
///
/// Recorded because a fence resting on an overstated cost is one someone later
/// dismantles by discovering the cost is small. The residual harm is real but
/// modest -- an inventory reading `needs_reauth` where the honest word is
/// "expired, re-deposit" trains the wrong reflex -- and the no-outcome-change
/// argument carries this on its own.
///
/// Confirmed against the vault's own audit chain after driving a real deposit to
/// a rejected upstream request: `auth_events` for `cookie:%` was zero, which is
/// the intended behaviour and not an accident of that response's shape.
///
/// TRUE TODAY BY CONSTRUCTION AND UNDEFENDED UNTIL NOW: zero of the nine cookie
/// providers call it, and all six that do are refreshable or re-issuable
/// families. Nothing stopped the tenth from copying a reporting call out of one
/// of those six, and the damage would be invisible here -- the wire would look
/// identical while the vault quietly held a latched record.
///
/// The cohort is derived from `is_cookie_based` rather than listed, so a new
/// cookie provider is covered without anyone remembering to add it.
#[test]
fn no_cookie_provider_reports_an_auth_failure_to_the_vault() {
    // The real cohort is clean today. Exercise the same predicate on a planted
    // call so a matcher that silently stops matching cannot report it as clean.
    assert!(
        cookie_provider_reports_auth_failure("fn fetch() { source.report_auth_failure(); }\n"),
        "the cookie fence must flag a planted auth-failure call"
    );
    assert!(!cookie_provider_reports_auth_failure(
        "fn fetch() {}\n#[cfg(test)]\nmod checks {\n    fn helper() { report_auth_failure(); }\n}\n"
    ));
    let registry = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    // SiliconFlow's regions share a module. Other providers map `-` to `_`,
    // as in `qwen-cloud` -> `qwen_cloud.rs`.
    let mut files: Vec<(String, std::path::PathBuf)> = registry
        .providers
        .iter()
        .filter(|provider| provider.fetcher.is_cookie_based())
        .map(|provider| {
            let file = if provider.name == "siliconflow-cn" {
                dir.join("siliconflow.rs")
            } else {
                dir.join(format!("{}.rs", provider.name.replace('-', "_")))
            };
            (provider.name.clone(), file)
        })
        .collect();
    // Cookie lanes inside providers that are not cookie-based as a whole: the
    // claude.ai session that enriches the Claude subscription, and the Muse web
    // team lane. `is_cookie_based` cannot name them, so they are listed here.
    files.push((
        "claude (claude.ai cookie)".into(),
        dir.join("claude_subscription.rs"),
    ));
    files.push(("muse (web cookie)".into(), dir.join("muse/web.rs")));

    let mut offenders = Vec::new();
    let mut unreadable = Vec::new();
    for (lane, path) in &files {
        // A missing file is a failure, not a skip: a provider whose source
        // moved would otherwise leave the cohort without anyone noticing.
        let Ok(source) = std::fs::read_to_string(path) else {
            unreadable.push(format!("{lane}: {}", path.display()));
            continue;
        };
        // Production only, matching the walk above: a reference inside a
        // provider's own test module is not a call on the fetch path.
        if cookie_provider_reports_auth_failure(&source) {
            offenders.push(lane.clone());
        }
    }

    assert!(
        unreadable.is_empty(),
        "these cookie lanes have no source where this fence looks for it: {unreadable:?}"
    );
    assert!(
        offenders.is_empty(),
        "these cookie providers report auth failures to the vault, which latches \
         needs_reauth on a credential that cannot be refreshed -- the operator must \
         then clear it by hand on top of the re-deposit the wire already asked for: \
         {offenders:?}"
    );
    // Not vacuous: an empty cohort would pass both checks above.
    assert!(
        files.len() >= 12,
        "expected every cookie provider in the cohort; found only {}",
        files.len()
    );
}

fn cookie_provider_reports_auth_failure(source: &str) -> bool {
    production_body(source).contains("report_auth_failure")
}

/// No vault lane hand-rolls the auth report or the payload scrub.
///
/// Both were byte-identical in four providers until 2026-08-22, and neither is
/// safe to re-derive:
///
/// * the auth report matches ONLY `ProviderStatus(401 | 403)`, an upstream
///   status that reaches it because the vault lane uses a send which preserves
///   it. The gate therefore depends on a transport decision in another file, and
///   deleting that decision once left the whole suite green while ending all
///   auth reporting. For a static API-key record this call is the ONLY automatic
///   invalidation trigger there is.
/// * the payload decode SCRUBS the bytes when they are not UTF-8, because
///   `String::from_utf8` hands the failed credential back inside its error. A
///   copy that omits the fill looks correct: the only difference is memory
///   nobody inspects.
///
/// Same shape as the HTTP client fence above, and for the same reason — the
/// regression that actually happens is a fifth lane copied from a fourth.
#[test]
fn no_vault_lane_rebuilds_the_shared_credential_helpers() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut offenders = Vec::new();
    let mut examined = 0usize;

    for path in production_sources_under(&dir) {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        // credential_source.rs owns both helpers.
        if name == "credential_source.rs" {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("a readable source file");
        let production = production_body(&source);
        examined += 1;
        // The gate's own shape, not the function name: a copy under any name is
        // the thing that matters. Matched on the BINDING rather than on one
        // spelling of the status set -- keying on "(401 | 403)" went stale the
        // day 403 was dropped, and a stale fence passes silently.
        if production.contains("FetchError::ProviderStatus(status @") {
            offenders.push(format!("{name}: hand-rolled auth-failure gate"));
        }
        if production.contains("String::from_utf8(std::mem::take(&mut credential.payload))") {
            offenders.push(format!("{name}: hand-rolled vault payload decode"));
        }
    }

    assert!(
        offenders.is_empty(),
        "call credential_source::report_vault_auth_failure / take_utf8_payload \
         instead of re-deriving them: {offenders:?}"
    );
    // Not vacuous: a broken directory walk or boundary split would otherwise
    // pass by examining nothing.
    assert!(
        examined > 30,
        "expected to examine every provider module; examined only {examined}"
    );
}

#[test]
fn a_pooled_connection_cannot_outlive_a_refresh_tick() {
    assert!(
        crate::http::POOL_IDLE_TIMEOUT < BASE_INTERVAL,
        "pool idle timeout {:?} must stay BELOW the refresh cadence {:?}, or a \
         connection is reused across ticks and a dead one is never evicted",
        crate::http::POOL_IDLE_TIMEOUT,
        BASE_INTERVAL
    );
}

#[tokio::test]
async fn a_lane_that_stops_succeeding_for_hours_reports_degraded() {
    let registry = registry(&[("stub", false, true)]);
    tick(&registry).await;
    assert!(
        !registry.health().is_degraded(),
        "a module that just fetched successfully is not degraded"
    );

    // The loop keeps running; the fetches stop landing.
    {
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            slot.status = SlotStatus::StaleTransient;
            slot.last_success_at =
                Some(Instant::now() - FETCH_BLACKOUT_HORIZON - Duration::from_secs(1));
            let incarnation = slot.incarnation;
            let attempt_sequence = slot.attempt_sequence;
            assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
        }
        store.mark_tick(Instant::now());
    }

    let health = registry.health();
    assert!(
        health.fetch_blackout,
        "every lane has gone {FETCH_BLACKOUT_HORIZON:?} without a success"
    );
    assert!(
        health.is_degraded(),
        "a module producing nothing must not report ok"
    );
    // Not vacuous: the OTHER fault is absent, so this is the new signal firing
    // rather than the old one. The loop is ticking normally.
    assert!(
        !health.refresher_stalled,
        "the loop is alive -- that was always the problem"
    );
}

/// A host that has never fetched anything successfully is not in a blackout.
///
/// THE TRAP THIS AVOIDS, which is the reason the signal asks only about slots
/// that have succeeded before: most hosts hold credentials for a handful of
/// these services and nothing else. If "no recent success" counted a lane that
/// never succeeded, the flag would be permanently true on the most ordinary
/// machine there is -- and a signal that is never clear when nothing is wrong is
/// trained into noise within a week, taking the real alarm with it.
#[tokio::test]
async fn a_host_that_never_fetched_anything_is_not_a_blackout() {
    // `ok: false` makes the stub fail with NoSession -- a host holding no
    // credential for this service, which is the ordinary case being defended.
    let registry = registry(&[("stub", false, false)]);
    tick(&registry).await;

    let health = registry.health();
    assert!(
        health.last_fetch_success_age.is_none(),
        "nothing ever succeeded, so there is no age to report"
    );
    assert!(
        !health.fetch_blackout,
        "an unconfigured host is not a fetch blackout"
    );
    assert!(
        !health.is_degraded(),
        "a host holding no credentials is healthy, not degraded"
    );
}

/// The blackout horizon must exceed the longest legitimate gap between successes.
///
/// A lane failing transiently retries on a ladder that caps at
/// `MAX_TRANSIENT_BACKOFF`, and each attempt may run to `FETCH_DEADLINE` before
/// giving up. So one provider having a bad afternoon can legitimately go that
/// long between successes, and the horizon has to sit above the sum or an
/// ordinary upstream outage would report this module as degraded.
///
/// Fenced here rather than explained in a comment because the three constants
/// are declared apart and nothing else relates them -- the relationship is
/// exactly what no single site owns.
#[test]
fn the_blackout_horizon_exceeds_the_longest_legitimate_success_gap() {
    let longest_legitimate = MAX_TRANSIENT_BACKOFF + FETCH_DEADLINE;
    assert!(
        FETCH_BLACKOUT_HORIZON > longest_legitimate,
        "blackout horizon {FETCH_BLACKOUT_HORIZON:?} must exceed \
         MAX_TRANSIENT_BACKOFF + FETCH_DEADLINE = {longest_legitimate:?}, or a \
         single provider outage reports the whole module degraded"
    );
}

#[tokio::test]
async fn a_cookie_login_leaves_the_stale_list_once_it_works_again() {
    struct RecoveringProvider {
        succeed: Arc<AtomicBool>,
    }

    #[async_trait]
    impl UsageProvider for RecoveringProvider {
        fn name(&self) -> &str {
            "recovering-cookie"
        }
        fn is_cookie_based(&self) -> bool {
            true
        }
        async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
            if self.succeed.load(Ordering::SeqCst) {
                FetchAttempt::success(None, "web", Usage::default())
            } else {
                FetchAttempt::failure(
                    None,
                    None,
                    FetchError::Unauthorized("HTTP 401 (session expired)".into()),
                )
            }
        }
    }

    let succeed = Arc::new(AtomicBool::new(false));
    let registry = Registry::new(vec![Box::new(RecoveringProvider {
        succeed: Arc::clone(&succeed),
    })]);

    tick(&registry).await;
    assert_eq!(
        registry.health().cookie_logins_stale,
        vec!["recovering-cookie"],
        "a rejected cookie must be listed while it is failing"
    );

    // The user signs back in.
    succeed.store(true, Ordering::SeqCst);
    force_due(&registry, "recovering-cookie");
    tick(&registry).await;

    let health = registry.health();
    assert!(
        health.cookie_logins_stale.is_empty(),
        "a recovered login is still listed as stale: {:?}",
        health.cookie_logins_stale
    );
    // Not vacuous: the provider really did recover, so the list is empty because
    // the class was cleared rather than because the slot vanished.
    assert_eq!(health.fresh, 1);
    assert!(health.degraded.is_empty());
}

/// and a real stale login would move it from seven to eight.
#[tokio::test]
async fn only_a_failed_cookie_counts_as_a_stale_login() {
    struct CookieProvider {
        name: &'static str,
        error: fn() -> FetchError,
    }

    #[async_trait]
    impl UsageProvider for CookieProvider {
        fn name(&self) -> &str {
            self.name
        }
        fn is_cookie_based(&self) -> bool {
            true
        }
        async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
            FetchAttempt::failure(None, None, (self.error)())
        }
    }

    let registry = Registry::new(vec![
        Box::new(CookieProvider {
            name: "not-logged-in",
            error: || FetchError::NoSession("no session cookie in the deposited cookie".into()),
        }),
        Box::new(CookieProvider {
            name: "login-expired",
            error: || FetchError::Unauthorized("HTTP 401".into()),
        }),
        // The site is down. A visitor with a perfectly good session sees the
        // same failure, so re-authenticating would change nothing.
        Box::new(CookieProvider {
            name: "site-erroring",
            error: || FetchError::Upstream("HTTP 500".into()),
        }),
        // The credential works and the account has no plan to report on.
        Box::new(CookieProvider {
            name: "no-plan",
            error: || FetchError::NoQuotaReported("no active quota".into()),
        }),
        // Our own defect. Reporting it as a credential problem would send the
        // reader to re-authenticate an account that is fine.
        Box::new(CookieProvider {
            name: "our-bug",
            error: || FetchError::Internal("provider fetch panicked".into()),
        }),
        // A scraped page that answered 200 without usage data. Several cookie
        // providers have no explicit signed-out detection, so this is what their
        // expired session actually looks like.
        Box::new(CookieProvider {
            name: "page-unparseable",
            error: || FetchError::Decode("no usage windows in response".into()),
        }),
    ]);
    tick(&registry).await;

    let health = registry.health();
    // No provider in this fixture is serving a window, and they split by whether
    // somebody can act on the failure. Asserted as whole lists rather than by
    // membership, so a class moving between the two fails here instead of
    // passing unnoticed.
    assert_eq!(
        health.degraded,
        vec![
            "login-expired",
            "site-erroring",
            "our-bug",
            "page-unparseable"
        ]
    );
    // Never logged in, and a working credential with no plan to report: both are
    // correct states rather than faults.
    assert_eq!(health.unconfigured, vec!["not-logged-in", "no-plan"]);
    // Only the one that means a stored login stopped working. Asserted as the
    // whole list rather than by membership, so a class wrongly joining the count
    // fails here instead of passing unnoticed.
    //
    // `page-unparseable` USED TO BE HERE and is deliberately not. A decode
    // failure is a statement about a payload, not about a credential: qwen-cloud
    // produced one from a live session (HTTP 200 on the real URL, valid cookie,
    // authenticated page) because the upstream moved its CSRF token, and
    // counting it told the operator to re-authenticate something that was
    // working. It still appears in `degraded` above, where it belongs.
    assert_eq!(health.cookie_logins_stale, vec!["login-expired"]);
    assert_eq!(health.cookie_cohort_total, 6);
}

#[tokio::test]
async fn health_reflects_provider_outcomes() {
    let registry = registry(&[
        ("codex", false, true),
        ("cursor", true, false),
        ("amp", true, true),
        ("elevenlabs", false, false),
    ]);
    assert!(registry.health().degraded.is_empty());

    tick(&registry).await;

    let health = registry.health();
    assert_eq!(health.fresh, 2);
    // Both failures here are absent credentials, which is the expected state on
    // a host that does not use those services -- so they are reported as
    // unconfigured rather than as something to act on. `degraded` staying empty
    // is the point: it is what an operator watches, and a host where nothing is
    // wrong must leave it empty however many adapters are unconfigured.
    assert!(
        health.degraded.is_empty(),
        "absent credentials must not raise the operator signal, got {:?}",
        health.degraded
    );
    assert_eq!(health.unconfigured, vec!["cursor", "elevenlabs"]);
    // Neither is a stale-login signal either: a cookie provider nobody has
    // logged into is behaving correctly. The cohort count is exercised with a
    // real failure in `only_a_failed_cookie_counts_as_a_stale_login`.
    assert!(health.cookie_logins_stale.is_empty());
    assert!(health.last_tick_age.is_some());
}

/// One broken account beside one that was never configured is a provider
/// somebody should look at.
///
/// The unconfigured bucket exists so the degraded count stays an operator
/// trigger, and it requires EVERY account to be an expected absence. Asking
/// whether ANY account is absent would move this provider out of the count --
/// which is worse than not having split at all, because the failure disappears
/// from the number an operator watches instead of merely being diluted in it.
#[tokio::test]
async fn a_broken_account_beside_an_unconfigured_one_stays_actionable() {
    struct MixedProvider;

    #[async_trait]
    impl UsageProvider for MixedProvider {
        fn name(&self) -> &str {
            "mixed"
        }

        fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
            Ok(vec![handle("never-configured"), handle("broken")])
        }

        async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
            let error = if handle.stable_id() == "broken" {
                FetchError::CredentialUnusable("token file is a directory".into())
            } else {
                FetchError::NoSession("no credential configured".into())
            };
            FetchAttempt::failure(None, None, error)
        }
    }

    let registry = Registry::new(vec![Box::new(MixedProvider) as Box<dyn UsageProvider>]);
    tick(&registry).await;

    let health = registry.health();
    assert_eq!(
        health.degraded,
        vec!["mixed"],
        "a provider with one unusable credential must stay in the operator count"
    );
    assert!(
        health.unconfigured.is_empty(),
        "unconfigured must require every account to be an expected absence, got {:?}",
        health.unconfigured
    );
}

#[tokio::test]
async fn get_usage_preserves_registry_order() {
    let registry = registry(&[
        ("codex", false, true),
        ("cursor", true, false),
        ("amp", true, true),
    ]);
    assert!(registry.get_usage(None).await.is_empty());

    tick(&registry).await;

    let usage = registry.get_usage(None).await;
    let names: Vec<_> = usage.iter().map(|entry| entry.provider.as_str()).collect();
    assert_eq!(names, vec!["codex", "cursor", "amp"]);
    assert!(usage[0].error.is_none());
    assert!(usage[1].error.is_some());
    assert!(usage[2].error.is_none());
}

#[tokio::test]
async fn read_never_blocks_on_an_inflight_fetch() {
    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let registry = Arc::new(Registry::new(vec![Box::new(BlockingProvider {
        name: "codex",
        started: Arc::clone(&started),
        gate: Arc::clone(&gate),
    })]));
    let running = {
        let registry = Arc::clone(&registry);
        tokio::spawn(async move { registry.refresh_tick(&CancellationToken::new()).await })
    };
    started.notified().await;

    let usage = tokio::time::timeout(Duration::from_millis(200), registry.get_usage(None))
        .await
        .expect("cache-only read waited for an in-flight fetch");
    assert!(usage.is_empty());

    gate.notify_one();
    running.await.unwrap();
}

/// The canonical slug must actually reach the wire, not merely exist in a table.
///
/// The neighbouring test parses the mapping out of the source text, so it stays
/// green even if nothing ever consults the map. That leaves the lookup itself
/// unproven: replacing it with one that returns nothing for every provider
/// passes, because absent is a LEGAL value here -- fourteen of this module's
/// providers have no counterpart and correctly publish no slug at all.
///
/// So a consumer joining capacity to spend on `apiProvider` would find the field
/// simply missing everywhere, which is indistinguishable from the honest case
/// and reads as "this producer has no canonical name for anything".
#[tokio::test]
async fn a_mapped_provider_publishes_its_canonical_slug() {
    // `codex` is in the map; `mock` deliberately is not, and its absence is the
    // control -- without it, a lookup returning a constant slug for everything
    // would also pass.
    let registry = registry(&[("codex", false, true), ("mock", false, true)]);
    tick(&registry).await;

    let entries = registry.get_usage(None).await;
    let slug = |name: &str| {
        entries
            .iter()
            .find(|entry| entry.provider == name)
            .unwrap_or_else(|| panic!("{name} must be served"))
            .api_provider
            .clone()
    };

    assert_eq!(
        slug("codex").as_deref(),
        Some("openai"),
        "a mapped provider must publish its canonical slug on the wire"
    );
    assert_eq!(
        slug("mock"),
        None,
        "a provider with no counterpart must publish no slug"
    );
}

#[test]
fn every_api_provider_key_names_a_registered_provider() {
    // Read this as a check on the MAP; `a_mapped_provider_publishes_its_canonical_slug`
    // covers the other half -- that the map's value reaches the wire.
    //
    // `apiProvider` is a claim about identity, not a label: consumers join
    // pricing and spend data on it. The mapping is keyed by this module's own
    // provider name, so renaming a provider silently strips the canonical slug
    // from its wire entries -- the stale key simply stops matching and the
    // lookup returns None, which is also what "no counterpart exists" looks
    // like. Nothing else would fail.
    //
    // Checking every key resolves to a registered provider makes that drift
    // visible at the moment of the rename.
    let registry = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
    let registered: std::collections::HashSet<&str> =
        registry.provider_names().into_iter().collect();

    let keys: Vec<(String, String)> = crate::API_PROVIDER_SLUGS
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();

    // The table is what the lookup reads: a row present here must come back
    // from it, so this checks the map that actually reaches the wire.
    for (key, value) in &keys {
        assert_eq!(crate::api_provider_name(key), Some(value.as_str()), "{key}");
    }
    // Fusiform keys Antigravity's quota-pool model lists by `google`.
    assert_eq!(crate::api_provider_name("antigravity"), Some("google"));
    assert_eq!(crate::api_provider_name("cursor"), None);

    assert!(
        keys.len() >= 15,
        "too few mapping rows ({}), the table was emptied rather than trimmed",
        keys.len()
    );

    let unknown: Vec<&str> = keys
        .iter()
        .map(|(key, _)| key.as_str())
        .filter(|key| !registered.contains(key))
        .collect();
    assert!(
        unknown.is_empty(),
        "api_provider_name maps provider names that are not registered: {unknown:?} -- \
         a provider was renamed and its canonical slug silently stopped reaching the wire"
    );

    for (key, value) in &keys {
        assert!(
            !value.is_empty(),
            "provider {key} maps to an empty canonical name"
        );
    }

    // No two providers may publish the same slug. Consumers key freshness,
    // pricing and spend on `apiProvider`, so a shared value merges two different
    // products into one identity -- and the merge is silent, because both
    // entries are individually well-formed and the collision is visible only by
    // comparing them.
    //
    // The near miss this guards against is concrete. `antigravity` and the
    // former `gemini` provider were separate products reached through the same
    // Google API, with separate credentials and quota pools, and `gemini`
    // published `google`. Giving two such products one slug makes one product's
    // exhaustion read as the other's.
    let mut by_slug: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
    for (key, value) in &keys {
        by_slug
            .entry(value.as_str())
            .or_default()
            .push(key.as_str());
    }
    let mut collisions: Vec<String> = by_slug
        .iter()
        .filter(|(_, providers)| providers.len() > 1)
        .map(|(slug, providers)| format!("{slug} <- {providers:?}"))
        .collect();
    collisions.sort();
    assert!(
        collisions.is_empty(),
        "two providers publish the same apiProvider slug, merging them into one \
         identity for every consumer that keys on it: {collisions:?}"
    );
}

/// Every cookie-cohort provider has a vault lane it can be deposited into.
///
/// THE FAILURE THIS PREVENTS IS SILENT. A deposit is the only cookie source, so a
/// cookie provider with no `cookie:` entry in `CREDENTIAL_FAMILIES` can never be
/// reached: `cookie_family_for` returns None, no captured header can route to it,
/// and the provider is unconfigured on every host with no error anywhere. Every
/// other test in this file still passes, because each one constructs the
/// provider's lane directly rather than through the routing table.
///
/// Derived from `is_cookie_based` rather than from a list, so adding another
/// cookie provider fails here until it is routable, instead of failing for an
/// operator who deposited a login that nothing reads.
#[test]
fn every_cookie_provider_can_be_reached_by_a_deposit() {
    let registry = Registry::with_defaults(crate::config::QuotaConfig::default(), None);

    let mut cohort = 0;
    let mut unroutable = Vec::new();
    for provider in &registry.providers {
        if !provider.fetcher.is_cookie_based() {
            continue;
        }
        cohort += 1;
        if crate::vault_handles::cookie_family_for(provider.name.as_str()).is_none() {
            unroutable.push(provider.name.clone());
        }
    }

    // The denominator is asserted because a cohort of zero would pass the
    // emptiness check below while proving nothing -- the same vacuity this repo
    // requires every checker to refuse.
    assert!(
        cohort >= 10,
        "expected the cookie cohort to be enumerable, found {cohort} providers; \
         if is_cookie_based stopped reporting, this test is vacuous"
    );
    assert!(
        unroutable.is_empty(),
        "these cookie providers have no cookie: family in CREDENTIAL_FAMILIES, so a \
         deposited header can never route to them -- they work on macOS and are \
         permanently dark on Windows and headless hosts with no error: \
         {unroutable:?} (of {cohort} in the cohort)"
    );
}

#[tokio::test]
async fn langdock_is_registered_as_cookie_based_without_a_guessed_catalog_slug() {
    let defaults = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
    assert!(defaults.provider_names().contains(&"langdock"));
    assert!(defaults.cookie_based_provider_names().contains(&"langdock"));
    let registry = registry(&[("langdock", true, true)]);
    tick(&registry).await;
    let entries = registry.get_usage(None).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].api_provider, None);
}

#[tokio::test]
async fn typesafe_is_cookie_based_with_one_host_family_and_no_catalog_slug() {
    let defaults = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
    assert!(defaults.provider_names().contains(&"typesafe"));
    assert!(defaults.cookie_based_provider_names().contains(&"typesafe"));
    assert_eq!(
        crate::vault_handles::CREDENTIAL_FAMILIES
            .iter()
            .filter(|(_, provider)| *provider == "typesafe")
            .copied()
            .collect::<Vec<_>>(),
        vec![("cookie:console.typesafe.ai", "typesafe")]
    );
    let registry = registry(&[("typesafe", true, true)]);
    tick(&registry).await;
    let entries = registry.get_usage(None).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].api_provider, None);
}

#[test]
fn typesafe_routes_both_deposits_and_ignores_keys_and_aliases() {
    let registry = Registry::with_defaults(
        crate::config::QuotaConfig::default(),
        Some(Arc::new(DefaultListSource)),
    );
    let loader = registry.vault_handle_loader.as_ref().unwrap();
    let provider = registry
        .providers
        .iter()
        .find(|p| p.name == "typesafe")
        .unwrap();
    assert!(provider.fetcher.handles().is_err());
    loader.install_snapshot(scoped_snapshot(1, vec![]), Instant::now());
    assert!(provider.fetcher.handles().unwrap().is_empty());
    for id in [
        "cookie:console.typesafe.ai",
        "cookie:console.typesafe.ai:fixture",
    ] {
        loader.install_snapshot(
            scoped_snapshot(1, vec![scoped_row(id, "cookie", 1, "active")]),
            Instant::now(),
        );
        let handles = provider.fetcher.handles().unwrap();
        assert_eq!(handles.len(), 1);
        assert_eq!(handles[0].vault_credential_id(), Some(id));
    }
    loader.install_snapshot(
        scoped_snapshot(
            1,
            vec![
                scoped_row("cookie:console.typesafe.ai:first", "cookie", 1, "active"),
                scoped_row("cookie:console.typesafe.ai:second", "cookie", 1, "active"),
            ],
        ),
        Instant::now(),
    );
    assert_eq!(provider.fetcher.handles().unwrap().len(), 2);
    assert!(loader.warning().is_none());
    for (id, kind) in [
        ("apikey:typesafe", "api_key"),
        ("apikey:typesafe:fixture", "api_key"),
        ("cookie:typesafe.ai", "cookie"),
        ("cookie:console.typesafe.ai.example.com", "cookie"),
    ] {
        loader.install_snapshot(
            scoped_snapshot(1, vec![scoped_row(id, kind, 1, "active")]),
            Instant::now(),
        );
        assert!(provider.fetcher.handles().unwrap().is_empty(), "{id}");
    }
}

#[tokio::test]
async fn opendesign_is_cookie_based_with_one_exact_vault_family_and_no_catalog_slug() {
    let defaults = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
    assert!(defaults.provider_names().contains(&"opendesign"));
    assert!(defaults
        .cookie_based_provider_names()
        .contains(&"opendesign"));
    assert_eq!(
        crate::vault_handles::CREDENTIAL_FAMILIES
            .iter()
            .filter(|(_, provider)| *provider == "opendesign")
            .copied()
            .collect::<Vec<_>>(),
        vec![("cookie:amr-api.open-design.ai", "opendesign")]
    );
    let registry = registry(&[("opendesign", true, true)]);
    tick(&registry).await;
    let entries = registry.get_usage(None).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].api_provider, None);
}

/// models.dev has no Trae provider, so no catalog slug is published for it.
#[tokio::test]
async fn traecn_is_registered_as_cookie_based_without_a_guessed_catalog_slug() {
    let defaults = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
    assert!(defaults.provider_names().contains(&"traecn"));
    assert!(defaults.cookie_based_provider_names().contains(&"traecn"));
    assert_eq!(
        crate::vault_handles::cookie_family_for("traecn"),
        Some("cookie:trae.cn")
    );
    let registry = registry(&[("traecn", true, true)]);
    tick(&registry).await;
    let entries = registry.get_usage(None).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].api_provider, None);
}

#[test]
fn langdock_routes_replacement_and_concurrent_deposits() {
    let registry = Registry::with_defaults(
        crate::config::QuotaConfig::default(),
        Some(Arc::new(DefaultListSource)),
    );
    let loader = registry.vault_handle_loader.as_ref().unwrap();
    let provider = registry
        .providers
        .iter()
        .find(|provider| provider.name == "langdock")
        .unwrap();
    for id in ["cookie:langdock.com", "cookie:langdock.com:second"] {
        loader.install_snapshot(
            scoped_snapshot(1, vec![scoped_row(id, "cookie", 1, "active")]),
            Instant::now(),
        );
        let handles = provider.fetcher.handles().unwrap();
        assert_eq!(handles.len(), 1);
        assert_eq!(handles[0].vault_credential_id(), Some(id));
    }
    loader.install_snapshot(
        scoped_snapshot(
            1,
            vec![
                scoped_row("cookie:langdock.com", "cookie", 1, "active"),
                scoped_row("cookie:langdock.com:second", "cookie", 1, "active"),
            ],
        ),
        Instant::now(),
    );
    assert_eq!(provider.fetcher.handles().unwrap().len(), 2);
    assert!(loader.warning().is_none());
}

#[test]
fn opendesign_routes_both_deposits_without_domain_aliases() {
    let registry = Registry::with_defaults(
        crate::config::QuotaConfig::default(),
        Some(Arc::new(DefaultListSource)),
    );
    let loader = registry.vault_handle_loader.as_ref().unwrap();
    let provider = registry
        .providers
        .iter()
        .find(|provider| provider.name == "opendesign")
        .unwrap();
    for id in [
        "cookie:amr-api.open-design.ai",
        "cookie:amr-api.open-design.ai:fixture",
    ] {
        loader.install_snapshot(
            scoped_snapshot(1, vec![scoped_row(id, "cookie", 1, "active")]),
            Instant::now(),
        );
        let handles = provider.fetcher.handles().unwrap();
        assert_eq!(handles.len(), 1);
        assert_eq!(handles[0].vault_credential_id(), Some(id));
    }
    loader.install_snapshot(
        scoped_snapshot(
            1,
            vec![
                scoped_row("cookie:amr-api.open-design.ai:first", "cookie", 1, "active"),
                scoped_row(
                    "cookie:amr-api.open-design.ai:second",
                    "cookie",
                    1,
                    "active",
                ),
            ],
        ),
        Instant::now(),
    );
    assert_eq!(provider.fetcher.handles().unwrap().len(), 2);
    assert!(loader.warning().is_none());
    for id in ["cookie:open-design.ai", "cookie:www.open-design.ai"] {
        loader.install_snapshot(
            scoped_snapshot(1, vec![scoped_row(id, "cookie", 1, "active")]),
            Instant::now(),
        );
        assert!(provider.fetcher.handles().unwrap().is_empty());
    }
}

/// Every provider with a vault credential family is BUILT to read the vault.
///
/// `every_cookie_provider_can_be_reached_by_a_deposit` checks the routing table,
/// and the table is only half of the lane. A provider's vault lane is also gated
/// on the credential source it was constructed with, and a provider built
/// without one has a family entry, a loader mapping and a granted deposit, and
/// still never enumerates that deposit. Ollama once shipped that way: the
/// default registry built it without a credential source, and a granted
/// `cookie:ollama.com:<account>` deposit was ignored while the table test
/// passed throughout.
///
/// So this builds the real default registry with a source wired and asks each
/// provider, through `handles()`, whether a deposit in its family reaches it.
/// The population is derived from the registry and the families table, so a
/// provider added to either is checked without editing this test.
///
/// ONE FAMILY PER SNAPSHOT. Several providers rank their lanes, and a snapshot
/// holding every family at once would let the ranking, not the wiring, decide
/// what `handles()` returns: cursor ignores `cookie:cursor.com` deposits when an
/// `oauth:cursor` one is present, and opencodego serves only its API key when
/// one is deposited beside a cookie. Those rules have their own tests.
/// Installing one deposit at a time leaves each provider exactly one vault
/// credential to show, so one assertion holds for all of them: a vault handle
/// for that id is AMONG the handles. "Among" rather than "only", because codex
/// and antigravity legitimately list a local lane beside their vault handles.
/// Enrichment-only routes are the exception: Claude's billing cookie must NOT
/// enumerate a usage handle. Claude still has to prove its OAuth family below;
/// the subscription fixtures separately prove the cookie is read for metadata.
#[test]
fn every_provider_with_a_vault_family_enumerates_a_deposit_in_it() {
    use crate::vault_handles::{CREDENTIAL_FAMILIES, ENRICHMENT_FAMILIES};
    use std::collections::BTreeSet;

    let registry = Registry::with_defaults(
        crate::config::QuotaConfig::default(),
        Some(Arc::new(DefaultListSource)),
    );
    let loader = Arc::clone(
        registry
            .vault_handle_loader
            .as_ref()
            .expect("the default registry wires a vault handle loader"),
    );

    // The denominator. A family naming a provider the registry does not hold
    // is its own defect (a deposit routed to nothing), and it would also shrink
    // the population below without anything failing.
    let family_providers: BTreeSet<&str> = CREDENTIAL_FAMILIES
        .iter()
        .map(|(_, provider)| *provider)
        .collect();
    let registered: BTreeSet<&str> = registry
        .providers
        .iter()
        .map(|provider| provider.name.as_str())
        .filter(|name| family_providers.contains(name))
        .collect();
    assert_eq!(
        registered, family_providers,
        "every provider in CREDENTIAL_FAMILIES must be in the default registry"
    );

    // OpenCode Go serves an API key from the environment ahead of any cookie
    // deposit (`OpenCodeGoProvider::handles`), so on a host that sets one the
    // cookie family cannot show for that provider. Its wiring is still proved
    // by the `apikey:opencode-go` round, which goes through the same source.
    let opencode_env_key = crate::env::first_env(&["OPENCODE_API_KEY"]).is_some();

    let mut families: Vec<&str> = Vec::new();
    for (family, _) in CREDENTIAL_FAMILIES {
        if !families.contains(family) {
            families.push(family);
        }
    }

    let mut pairs_checked = 0usize;
    let mut providers_proved: BTreeSet<&str> = BTreeSet::new();
    let mut shadowed_by_env = Vec::new();
    let mut unwired = Vec::new();
    for family in families {
        let deposit = format!("{family}:fence");
        let credential_type = if family.starts_with("cookie:") {
            "cookie"
        } else if family.starts_with("apikey:") || family == "kimi-for-coding" {
            "apikey"
        } else {
            "oauth"
        };
        loader.install_snapshot(
            scoped_snapshot(1, vec![scoped_row(&deposit, credential_type, 1, "active")]),
            Instant::now(),
        );

        for (_, provider_name) in CREDENTIAL_FAMILIES
            .iter()
            .filter(|(prefix, _)| *prefix == family)
        {
            pairs_checked += 1;
            let provider = registry
                .providers
                .iter()
                .find(|provider| provider.name == *provider_name)
                .expect("registered, asserted above");
            let handles = match provider.fetcher.handles() {
                Ok(handles) => handles,
                Err(error) => {
                    unwired.push(format!("{provider_name} ({deposit}): error {error:?}"));
                    continue;
                }
            };
            let enumerated = handles.iter().any(|handle| {
                handle.is_vault() && handle.vault_credential_id() == Some(deposit.as_str())
            });
            if family == crate::vault_handles::MIMO_RETIRED_CONSOLE_COOKIE {
                // Never served: it must become the row asking for a new sign-in.
                let moved = CredentialHandle::Named(crate::mimo::CONSOLE_MOVED.to_string());
                if handles != [moved] {
                    unwired.push(format!(
                        "{provider_name} ({deposit}): no row says that the console moved"
                    ));
                }
                continue;
            }
            if ENRICHMENT_FAMILIES.contains(&(family, *provider_name)) {
                if enumerated {
                    unwired.push(format!(
                        "{provider_name} ({deposit}): enrichment became a usage handle"
                    ));
                }
                continue;
            }
            if enumerated {
                providers_proved.insert(provider_name);
                continue;
            }
            let env_lane_only = handles.len() == 1 && handles[0] == CredentialHandle::implicit();
            if opencode_env_key
                && *provider_name == crate::opencodego::PROVIDER_NAME
                && family.starts_with("cookie:")
                && env_lane_only
            {
                shadowed_by_env.push(format!("{provider_name} ({deposit})"));
                continue;
            }
            let listed: Vec<&str> = handles.iter().map(CredentialHandle::stable_id).collect();
            unwired.push(format!("{provider_name} ({deposit}): handles {listed:?}"));
        }
    }

    assert!(
        unwired.is_empty(),
        "these providers did not enumerate a granted deposit in their own family, so \
         the default registry built them without the credential source (or the \
         lane is otherwise cut) and the deposit is never served: {unwired:?} \
         (checked {pairs_checked} family/provider pairs across {} providers)",
        family_providers.len()
    );
    assert_eq!(
        providers_proved, family_providers,
        "every family-bearing provider must be proved through at least one family; \
         {pairs_checked} pairs checked, shadowed by the environment: {shadowed_by_env:?}"
    );
    // An empty families table would pass both checks above while proving
    // nothing, so the population itself is asserted too.
    assert!(
        !family_providers.is_empty() && pairs_checked == CREDENTIAL_FAMILIES.len(),
        "every row of CREDENTIAL_FAMILIES must be checked: {pairs_checked} of {} pairs, \
         {} providers",
        CREDENTIAL_FAMILIES.len(),
        family_providers.len()
    );
}

/// Every shipped provider must enumerate the same handles twice in a row.
///
/// The scheduler calls `handles()` on all providers at the start of every turn
/// and treats the answer as authoritative: handles it does not name are reaped,
/// handles it names for the first time are created due-now. A provider whose
/// answer varies between identical calls therefore destroys and recreates its
/// own slot each turn -- which resets the incarnation, discards any cached
/// window, restarts backoff, and means a slow provider can never finish a fetch
/// before its slot is replaced.
///
/// Nothing else would report that. The module stays healthy and the provider
/// simply never produces a reading, which is indistinguishable from an account
/// with no credentials.
///
/// Every other test of this machinery uses purpose-built stubs, so the
/// obligation is proven about the stubs rather than about the implementations
/// that ship. This drives the real ones.
///
/// It compares consecutive calls rather than asserting a specific set: what a
/// provider finds depends on the machine, and on a host with no credentials most
/// return the same empty answer twice, which is agreement rather than vacuity.
/// `handles()` reads config and credential files only -- no network -- so calling
/// it twice is cheap.
#[test]
fn every_provider_enumerates_the_same_handles_twice() {
    let registry = Registry::with_defaults(crate::config::QuotaConfig::default(), None);
    let total = registry.provider_names().len();

    let mut compared = 0;
    for provider in &registry.providers {
        let name = provider.name.as_str();
        let (Ok(first), Ok(second)) = (provider.fetcher.handles(), provider.fetcher.handles())
        else {
            // An enumeration error is a legitimate answer -- an unreadable config
            // is retained rather than treated as authoritative-empty -- and says
            // nothing about determinism.
            continue;
        };
        let ids = |handles: Vec<CredentialHandle>| {
            let mut ids: Vec<String> = handles
                .iter()
                .map(|handle| handle.stable_id().to_string())
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(
            ids(first),
            ids(second),
            "{name} enumerated different handles on two consecutive calls, so the \
             scheduler would reap and recreate its slot every turn"
        );
        compared += 1;
    }

    // Without this the test passes on a machine where every provider errors, and
    // a clean result would cover nothing at all.
    assert_eq!(
        compared, total,
        "only {compared} of {total} providers were compared, so this covers less \
         than it appears to"
    );
}

struct LabelProvider {
    labels: Arc<Mutex<HashMap<String, Option<String>>>>,
}

#[async_trait]
impl UsageProvider for LabelProvider {
    fn name(&self) -> &str {
        "multi"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![handle("H1"), handle("H2")])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let account = self.labels.lock().unwrap()[handle.stable_id()].clone();
        // Descriptive text always accompanies the payload, whether or not an
        // identity resolved -- which is the real upstream shape and the reason
        // the two fields are asserted independently below.
        FetchAttempt::success(
            Some(AccountObservation::new(account, None)),
            "test",
            Usage::default(),
        )
        .with_account_info(Some(AccountInfo {
            email: Some(format!("{}@example.test", handle.stable_id())),
            org_name: None,
            plan_type: None,
            subscription_renews_at: None,
            subscription_ends_at: None,
        }))
    }
}

/// A provider whose two credentials resolve ONE account and whose usage falls
/// between ticks: the shape that emits a pair of drop records.
struct PairedDropProvider {
    percent: Arc<Mutex<f64>>,
}

#[async_trait]
impl UsageProvider for PairedDropProvider {
    fn name(&self) -> &str {
        "paired"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![handle("H1"), handle("H2")])
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let percent = *self.percent.lock().unwrap();
        FetchAttempt::success(
            // Both credentials reach the same account, which is what makes one
            // reset produce two records.
            Some(AccountObservation::new(Some("acct-1".to_string()), None)),
            "test",
            Usage {
                unmetered_pools: None,
                primary: Some(RateWindow {
                    window_kind: None,
                    used_percent: percent,
                    raw_used_percent: None,
                    resets_at: None,
                    window_minutes: None,
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: None,
                }),
                secondary: None,
                tertiary: None,
                extra_rate_windows: None,
            },
        )
    }
}

/// The refresher passes the observed identity into the drop record.
///
/// THE JOIN, and it was undefended: a store-level test proves the record carries
/// whatever it is handed, and nothing proved the refresher hands it the account
/// rather than `None`. Substituting `None` at the call site left the whole suite
/// green -- both halves tested, the join between them not.
///
/// Driven through two real ticks with a genuine decrease rather than by calling
/// the store directly, because the value under test is produced by the refresher
/// and a test that supplies it is testing itself.
#[tokio::test]
async fn the_refresher_attributes_a_drop_to_the_account_it_observed() {
    let percent = Arc::new(Mutex::new(90.0));
    let registry = Registry::new(vec![Box::new(PairedDropProvider {
        percent: Arc::clone(&percent),
    })]);

    tick(&registry).await;
    *percent.lock().unwrap() = 5.0;
    force_due(&registry, "paired");
    tick(&registry).await;

    let page = registry.store.lock().unwrap().drop_page(None);
    // ONE RESET, ONE RECORD -- through the real refresher, two credentials, one
    // account. This asserted 2 until insula#5 showed what that cost: the ring is
    // what `quotaDropsByProvider` counts, so every reset on an account present in
    // two lanes was published twice, and no consumer could tell an over-count from
    // a busy account.
    //
    // The end-to-end arm matters more than the store-level one. The fold keys on
    // the account, and the account is produced by the refresher -- a store test
    // supplies that value itself and so cannot show the two slots agreeing on it.
    assert_eq!(
        page.drops.len(),
        1,
        "two credentials watching one reset publish one event: {:?}",
        page.drops
    );
    assert_eq!(
        page.drops[0].account.as_deref(),
        Some("acct-1"),
        "the surviving record still names the account the refresher observed"
    );

    // AND THE COUNTER, which is the field that was wrong. The ring could always
    // be collapsed by a consumer; this number could not.
    assert_eq!(
        registry
            .store
            .lock()
            .unwrap()
            .quota_drops_by_provider()
            .get("paired")
            .copied(),
        Some(1),
        "one reset counts once"
    );
}

/// A credential verdict carries no `stale` disclosure; a stale-served window does.
///
/// PUBLISHED AS AN ASSERTION TO A CONSUMER (insula#8) before it was defended,
/// which is the reason this exists: `stale` is emitted only for
/// `SlotStatus::StaleTransient`, and a latched credential is `Degraded`, so the
/// two cannot co-occur. True by construction, and deleting the status gate
/// reddened nothing — so a refactor could have removed it silently while a
/// consumer was relying on the promise.
///
/// THE CONTROL IS HALF THE TEST. Asserting only that the verdict lacks `stale`
/// would pass just as well if `stale` were never emitted at all, so the same
/// case checks that a transient failure over a prior success DOES disclose. Two
/// providers, one tick, opposite outcomes.
#[tokio::test]
async fn a_verdict_discloses_no_staleness_while_a_stale_served_window_does() {
    struct SucceedsThenFails {
        name: &'static str,
        latched: Arc<Mutex<bool>>,
        transient: bool,
    }

    #[async_trait]
    impl UsageProvider for SucceedsThenFails {
        fn name(&self) -> &str {
            self.name
        }

        async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
            if !*self.latched.lock().unwrap() {
                return FetchAttempt::success(
                    Some(AccountObservation::new(None, Some(1))),
                    "vault",
                    Usage {
                        unmetered_pools: None,
                        primary: Some(RateWindow {
                            window_kind: None,
                            used_percent: 10.0,
                            raw_used_percent: None,
                            resets_at: None,
                            window_minutes: None,
                            used_count: None,
                            total_count: None,
                            regeneration: None,
                            breakdown: None,
                            model_scope: None,
                        }),
                        secondary: None,
                        tertiary: None,
                        extra_rate_windows: None,
                    },
                );
            }
            if self.transient {
                // Stale-serves the prior healthy window, which is the only state
                // that discloses.
                FetchAttempt::failure(
                    Some(AccountObservation::new(None, Some(1))),
                    None,
                    FetchError::Upstream("503".to_string()),
                )
            } else {
                // A credential verdict: identity unverified, so the entry is a
                // verdict with no usage and no timestamp.
                FetchAttempt::unverified_vault_failure(VaultGetError::AuthRequired)
            }
        }
    }

    let latched = Arc::new(Mutex::new(false));
    let registry = Registry::new(vec![
        Box::new(SucceedsThenFails {
            name: "verdict",
            latched: Arc::clone(&latched),
            transient: false,
        }),
        Box::new(SucceedsThenFails {
            name: "staleserved",
            latched: Arc::clone(&latched),
            transient: true,
        }),
    ]);
    tick(&registry).await;

    *latched.lock().unwrap() = true;
    force_due(&registry, "verdict");
    force_due(&registry, "staleserved");
    tick(&registry).await;

    let entries = registry.get_usage(None).await;
    let find = |name: &str| {
        entries
            .iter()
            .find(|entry| entry.provider == name)
            .unwrap_or_else(|| panic!("{name} must publish an entry: {entries:?}"))
    };

    let verdict = find("verdict");
    assert!(verdict.error.is_some(), "precondition: it is a verdict");
    assert!(
        verdict.fetched_at.is_none(),
        "precondition: an unverified identity attributes no prior success"
    );
    assert!(
        verdict.stale.is_none(),
        "a credential verdict is not a stale-served reading: {:?}",
        verdict.stale
    );

    let stale_served = find("staleserved");
    assert!(
        stale_served.error.is_none(),
        "precondition: the prior window is still being served"
    );
    assert!(
        stale_served.stale.is_some(),
        "a transient failure over a prior success MUST disclose, or the assertion \
         above would hold for the wrong reason"
    );
}

/// A vault latch on an identity-less credential publishes its verdict.
///
/// THE EXACT SHAPE A CONSUMER MEASURED, and the one path the fix's other tests do
/// not drive: a single handle, NO `account_id` at any point, and the vault
/// refusing the credential get. That combination reaches the wire through the
/// unlabeled representative rather than through `candidates`, which is the branch
/// the fix rewired.
///
/// Written because `VaultGetError::AuthRequired` was driven nowhere in the
/// registry-level suite. Every test updated with the fix used an account CHANGE
/// to reach identity flux; this reaches it with no account existing at all, which
/// is what a credential with no account dimension actually does.
///
/// Asserts three things a consumer distinguishes and cannot reconstruct from each
/// other: the entry is PRESENT (absence would read as "not swept yet" for a
/// credential this module reached and concluded on), it carries the class that
/// names the remedy, and `completeProviders` still withholds so nothing
/// authorises pruning the provider's accounts while identity is unverified.
/// The published stamp follows the WALL reading, not the monotonic one.
///
/// A SUSPEND IS EXACTLY THIS DISAGREEMENT, and it is the only way to test the fix
/// without one: `Instant` on macOS is `CLOCK_UPTIME_RAW`, which std documents as
/// not incrementing while the system is asleep, so after a suspend the monotonic
/// age of a fetch understates its real age by the suspended duration. The old
/// derivation -- startup wall anchor plus monotonic elapsed -- inherited that
/// error and never recovered, because the anchor is fixed for the process.
///
/// So the slot is built with the two clocks DISAGREEING by an hour, which is what
/// the machine produces on its own after an hour's sleep, and the assertion is
/// that the wire follows the wall.
///
/// The whole suite stayed green when the derivation was replaced, correctly: the
/// two forms agree exactly while the host is awake. That is why this case has to
/// be constructed rather than waited for.
#[tokio::test]
async fn the_published_timestamp_follows_the_wall_clock_not_the_monotonic_one() {
    let registry = registry(&[("clockskew", false, true)]);
    tick(&registry).await;

    // Push the wall reading an hour back while leaving the Instant alone: the
    // shape a suspend leaves behind.
    let skewed = chrono::Utc::now() - chrono::Duration::hours(1);
    {
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            if key.provider != "clockskew" {
                continue;
            }
            slot.last_success_wall = Some(skewed);
            let (incarnation, sequence) = (slot.incarnation, slot.attempt_sequence);
            assert!(store.publish_if_current(&key, incarnation, sequence, slot));
        }
    }

    let entry = registry
        .get_usage(None)
        .await
        .into_iter()
        .find(|entry| entry.provider == "clockskew")
        .expect("the provider serves");
    let published = entry
        .fetched_at
        .expect("a successful slot stamps fetchedAt");

    let parsed = chrono::DateTime::parse_from_rfc3339(&published)
        .expect("the stamp must be canonical RFC3339")
        .with_timezone(&chrono::Utc);
    assert!(
        (parsed - skewed).num_milliseconds().abs() < 5,
        "expected the stored wall reading {skewed}, got {parsed}: a derived stamp \
         would have ignored it and reported roughly now"
    );
}

#[tokio::test]
async fn a_vault_latch_on_an_identity_less_credential_publishes_a_verdict() {
    // THE CREDENTIAL MUST WORK FIRST. A cold slot holds no observation, so
    // `identity_may_have_changed` is false and flux never fires -- an
    // AuthRequired on the very first fetch degrades normally and proves nothing.
    // The measured sequence is a credential that serves, then latches, which is
    // the only way `prev.observation.is_some()` becomes true.
    //
    // The observation exists WITHOUT an account_id: it carries the record
    // version, which is what a credential with no account dimension still has.
    struct LatchedVaultProvider {
        latched: Arc<Mutex<bool>>,
    }

    #[async_trait]
    impl UsageProvider for LatchedVaultProvider {
        fn name(&self) -> &str {
            "latched"
        }

        async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
            if *self.latched.lock().unwrap() {
                // What `fetch_vault` returns when `credential_source.get` fails
                // with the vault's AuthRequired: unverified, no observation.
                FetchAttempt::unverified_vault_failure(VaultGetError::AuthRequired)
            } else {
                FetchAttempt::success(
                    Some(AccountObservation::new(None, Some(36))),
                    "vault",
                    Usage::default(),
                )
            }
        }
    }

    let latched = Arc::new(Mutex::new(false));
    let registry = Registry::new(vec![Box::new(LatchedVaultProvider {
        latched: Arc::clone(&latched),
    })]);
    tick(&registry).await;
    assert!(
        registry
            .get_usage(None)
            .await
            .iter()
            .any(|entry| entry.provider == "latched" && entry.error.is_none()),
        "precondition: the credential serves before it latches"
    );

    *latched.lock().unwrap() = true;
    force_due(&registry, "latched");
    tick(&registry).await;

    let snapshot = registry.usage_snapshot(None).await;
    let entries: Vec<_> = snapshot
        .entries
        .iter()
        .filter(|entry| entry.provider == "latched")
        .collect();

    assert_eq!(
        entries.len(),
        1,
        "the verdict must be published, not withheld: {:?}",
        snapshot.entries
    );
    assert!(
        entries[0].account.is_none(),
        "there is no identity to state"
    );
    assert!(entries[0].usage.is_none(), "and no window to attribute");
    assert_eq!(
        entries[0].error_class.as_deref(),
        Some("credential_unusable"),
        "the class names the remedy: this credential needs re-authentication"
    );
    assert!(
        !snapshot
            .complete_providers
            .iter()
            .any(|name| name == "latched"),
        "an unverified identity never authorises reconciling the account set"
    );
}

#[tokio::test]
async fn unresolved_multi_handle_provider_emits_one_unlabeled_entry_then_deduplicates() {
    let labels = Arc::new(Mutex::new(HashMap::from([
        ("H1".to_string(), None),
        ("H2".to_string(), None),
    ])));
    let registry = Registry::new(vec![Box::new(LabelProvider {
        labels: Arc::clone(&labels),
    })]);

    tick(&registry).await;
    let unresolved = registry.get_usage(None).await;
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved[0].account, None);
    // The two fields are gated independently: `account` is the identity this
    // module verified and is withheld while any handle is unresolved, while
    // `accountInfo` is unverified descriptive text that rides along with the
    // payload. A consumer must not reconstruct the withheld identity from it,
    // so the wire has to keep offering the case where one is present without
    // the other rather than quietly suppressing it.
    assert_eq!(
        unresolved[0]
            .account_info
            .as_ref()
            .and_then(|info| info.email.as_deref()),
        Some("H1@example.test"),
        "descriptive account text must survive an unlabeled emission"
    );

    *labels.lock().unwrap() = HashMap::from([
        ("H1".to_string(), Some("A".to_string())),
        ("H2".to_string(), Some("B".to_string())),
    ]);
    force_due(&registry, "multi");
    tick(&registry).await;
    let labeled = registry.get_usage(None).await;
    assert_eq!(
        labeled
            .iter()
            .map(|entry| entry.account.as_deref())
            .collect::<Vec<_>>(),
        vec![Some("A"), Some("B")]
    );

    labels.lock().unwrap().insert("H2".into(), Some("A".into()));
    force_due(&registry, "multi");
    tick(&registry).await;
    let deduplicated = registry.get_usage(None).await;
    assert_eq!(deduplicated.len(), 1);
    assert_eq!(deduplicated[0].account.as_deref(), Some("A"));
}

/// A contested identity records which slot won; an uncontested one records nothing.
///
/// WHY THIS EXISTS. When two credentials resolve one account, the row a consumer
/// sees is whichever slot holds the newest reading, and that choice is invisible:
/// same provider, same account, same `source`. A row alternating between two slots
/// and a row whose single slot changed lane produce the SAME wire symptom -- a
/// value time that steps backwards -- and separating them by elimination cost two
/// multi-turn investigations in one evening, one of which ended without an answer.
///
/// THE SILENT ARM CARRIES THE WEIGHT. Recording a winner for an account only one
/// slot serves would put a line per account on every read, and output produced on
/// every poll stops being read long before the rare line anyone needs appears.
/// That arm is what a careless widening breaks, and nothing else tests it.
#[tokio::test]
async fn a_contested_identity_names_its_winner_and_an_uncontested_one_stays_silent() {
    // Two handles, two distinct identities: no contest anywhere.
    let labels = Arc::new(Mutex::new(HashMap::from([
        ("H1".to_string(), Some("A".to_string())),
        ("H2".to_string(), Some("B".to_string())),
    ])));
    let registry = Registry::new(vec![Box::new(LabelProvider {
        labels: Arc::clone(&labels),
    })]);
    tick(&registry).await;
    let separate = registry.get_usage(None).await;
    assert_eq!(separate.len(), 2, "two identities, two rows");
    assert!(
        registry.dedup_winner.lock().unwrap().is_empty(),
        "an identity served by one slot has no contest to report"
    );

    // Now both handles resolve the same identity: one row, and a contest behind it.
    labels.lock().unwrap().insert("H2".into(), Some("A".into()));
    force_due(&registry, "multi");
    tick(&registry).await;
    let contested = registry.get_usage(None).await;
    assert_eq!(contested.len(), 1, "one identity, one row");
    let winners = registry.dedup_winner.lock().unwrap().clone();
    assert_eq!(
        winners.len(),
        1,
        "exactly the contested identity is recorded: {winners:?}"
    );
    let winner = winners.get("A").expect("the contested identity");
    assert!(
        winner.contains("H1") || winner.contains("H2"),
        "the winner names the handle that served the row, not a provider: {winner}"
    );
}

#[tokio::test]
async fn one_identity_less_handle_suppresses_the_labels_of_every_other_handle() {
    // The mixed case: one handle resolves an account and the other cannot. The
    // read path emits labeled entries only when EVERY handle resolves one, so a
    // single identity-less lane collapses the whole provider to one unlabeled
    // entry and the account that WAS resolved becomes invisible.
    //
    // The shape that reaches this state: a provider whose vault lanes carry
    // identity beside a local lane that can never resolve one. It is invisible
    // while both lanes are identity-less, and appears the moment the credential
    // store starts capturing identity for that provider — without any change
    // here.
    let labels = Arc::new(Mutex::new(HashMap::from([
        ("H1".to_string(), Some("A".to_string())),
        ("H2".to_string(), None),
    ])));
    let registry = Registry::new(vec![Box::new(LabelProvider {
        labels: Arc::clone(&labels),
    })]);

    tick(&registry).await;
    let mixed = registry.get_usage(None).await;
    assert_eq!(mixed.len(), 1, "mixed resolution must not emit two entries");
    assert_eq!(
        mixed[0].account, None,
        "one identity-less handle forces the whole provider unlabeled"
    );

    // Remove the identity-less lane and the resolved account becomes visible,
    // which is what proves the suppression above was caused by that lane rather
    // than by the label never being resolved at all.
    labels.lock().unwrap().insert("H2".into(), Some("A".into()));
    force_due(&registry, "multi");
    tick(&registry).await;
    let labeled = registry.get_usage(None).await;
    assert_eq!(labeled.len(), 1);
    assert_eq!(labeled[0].account.as_deref(), Some("A"));
}

/// A labeled provider can publish one account and omit a sibling that still
/// exists.
///
/// Both accounts resolve, so the read path takes the labeled branch and every
/// entry carries its own account. A handle whose identity then becomes
/// unconfirmed is withheld -- its entry is cleared while its observation is
/// kept, so the provider still counts as fully resolved and its remaining
/// accounts stay labeled. The result is an array naming account A with no
/// mention of account B at all.
///
/// This is the case a consumer cannot infer from the array: nothing marks the
/// response as partial, and B's absence is identical in shape to B having been
/// removed. A consumer that reconciles by provider -- deleting stored accounts
/// not named in a response that contained a usable entry -- loses B here, and
/// gets it back only if it refetches. Absence of an account is never a statement
/// that the account is gone.
#[tokio::test]
async fn a_withheld_account_leaves_its_labeled_siblings_published() {
    let labels = Arc::new(Mutex::new(HashMap::from([
        ("H1".to_string(), Some("A".to_string())),
        ("H2".to_string(), Some("B".to_string())),
    ])));
    let registry = Registry::new(vec![Box::new(LabelProvider {
        labels: Arc::clone(&labels),
    })]);

    tick(&registry).await;
    let both = registry.get_usage(None).await;
    assert_eq!(
        both.iter()
            .map(|entry| entry.account.as_deref())
            .collect::<Vec<_>>(),
        vec![Some("A"), Some("B")],
        "both accounts must be published before one is withheld"
    );

    // Withhold H2 exactly as the fail-closed path does: clear the entry, keep
    // the observation. Keeping it is what holds the provider "fully resolved",
    // so the siblings stay labeled instead of collapsing to one unlabeled entry.
    let key = SlotKey::new("multi", handle("H2"));
    {
        let mut store = registry.store.lock().unwrap();
        let mut slot = store.get(&key).unwrap().clone();
        slot.label_in_flux = true;
        slot.entry = None;
        let incarnation = slot.incarnation;
        let attempt_sequence = slot.attempt_sequence;
        assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
    }

    let partial = registry.get_usage(None).await;
    assert_eq!(
        partial
            .iter()
            .map(|entry| entry.account.as_deref())
            .collect::<Vec<_>>(),
        vec![Some("A")],
        "the withheld account must vanish from the array while its sibling stays labeled"
    );

    // Not vacuous: B is still a live account, and returns on the next successful
    // fetch without anything being re-added. If withholding had removed the
    // account rather than suppressing one response, this would stay absent.
    force_due(&registry, "multi");
    tick(&registry).await;
    let restored = registry.get_usage(None).await;
    assert_eq!(
        restored
            .iter()
            .map(|entry| entry.account.as_deref())
            .collect::<Vec<_>>(),
        vec![Some("A"), Some("B")],
        "the withheld account must come back on its own"
    );
}

/// A provider whose handle set and per-handle accounts are both steerable, so a
/// credential can be withdrawn or an enumeration made to fail mid-test.
struct CompletenessProvider {
    name: &'static str,
    handles: Arc<Mutex<Result<Vec<CredentialHandle>, ()>>>,
    labels: Arc<Mutex<HashMap<String, Option<String>>>>,
    fail: Arc<Mutex<HashSet<String>>>,
}

impl CompletenessProvider {
    fn new(handles: &[&str], labels: &[(&str, Option<&str>)]) -> Self {
        Self::named("complete", handles, labels)
    }

    fn named(name: &'static str, handles: &[&str], labels: &[(&str, Option<&str>)]) -> Self {
        Self {
            name,
            handles: Arc::new(Mutex::new(Ok(handles
                .iter()
                .map(|id| handle(id))
                .collect()))),
            labels: Arc::new(Mutex::new(
                labels
                    .iter()
                    .map(|(id, account)| ((*id).to_string(), account.map(ToString::to_string)))
                    .collect(),
            )),
            fail: Arc::new(Mutex::new(HashSet::new())),
        }
    }
}

#[async_trait]
impl UsageProvider for CompletenessProvider {
    fn name(&self) -> &str {
        self.name
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.handles
            .lock()
            .unwrap()
            .clone()
            .map_err(|()| HandlesError::new("enumeration failed"))
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let id = handle.stable_id().to_string();
        let account = self.labels.lock().unwrap().get(&id).cloned().flatten();
        if self.fail.lock().unwrap().contains(&id) {
            return FetchAttempt::failure(
                observed(account.as_deref()),
                Some("test".to_string()),
                FetchError::Unauthorized("token rejected".to_string()),
            );
        }
        // The source names the HANDLE, not the provider, so a test can observe
        // which slot won a dedup. A constant here made a stable-label assertion
        // compare one literal against itself and pass however the winner was
        // chosen -- the vacuity that let the insula#17 label flap through.
        let source: &'static str = if id.contains("H2") { "vault" } else { "oauth" };
        FetchAttempt::success(observed(account.as_deref()), source, Usage::default())
    }
}

fn complete_set(snapshot: &crate::UsageSnapshot) -> Vec<&str> {
    snapshot
        .complete_providers
        .iter()
        .map(String::as_str)
        .collect()
}

fn accounts_of(snapshot: &crate::UsageSnapshot) -> Vec<Option<&str>> {
    snapshot
        .entries
        .iter()
        .map(|entry| entry.account.as_deref())
        .collect()
}

/// Every error class the wire can carry is documented, and nothing extra is.
///
/// The class strings are the machine-readable half of the contract: three
/// consumer teams branch on them, and the table in docs/consumer-contract.md is
/// where they read what each one means. `FetchError::error_class` matches
/// exhaustively over the variants, so adding a ninth breaks the BUILD -- but
/// nothing makes anyone add the row, and a class published without a row is one
/// a consumer meets with no way to learn what it means.
///
/// Compared BOTH directions on purpose. A missing row is the drift above; an
/// extra row is a class documented and never emitted, which sends a consumer to
/// write handling for a state that cannot occur.
///
/// Precedent for reading a doc from a test is the provider count pinned against
/// the registry in this file: the same defect, the same fix.
#[test]
fn every_wire_error_class_has_a_documented_row() {
    let contract = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/consumer-contract.md"),
    )
    .expect("consumer-contract.md must be readable from the crate directory");

    // Every variant gets a sample, and the match below names each variant
    // without a wildcard: a new variant fails to compile here, so the class it
    // publishes cannot be left out of the comparison.
    let samples = [
        FetchError::NoSession(String::new()),
        FetchError::CredentialUnusable(String::new()),
        FetchError::NoQuotaReported(String::new()),
        FetchError::LocalSourceUnavailable(String::new()),
        FetchError::Unauthorized(String::new()),
        FetchError::ProviderStatus(401, String::new()),
        FetchError::ProviderStatus(500, String::new()),
        FetchError::Upstream(String::new()),
        FetchError::Unreachable(String::new()),
        FetchError::known(String::new(), crate::causes::KnownCause::NeedsOwner),
        FetchError::Decode(String::new()),
        FetchError::Internal(String::new()),
    ];
    let emitted: Vec<&'static str> = samples
        .iter()
        .map(|error| match error {
            FetchError::NoSession(_)
            | FetchError::CredentialUnusable(_)
            | FetchError::NoQuotaReported(_)
            | FetchError::LocalSourceUnavailable(_)
            | FetchError::Unauthorized(_)
            | FetchError::ProviderStatus(..)
            | FetchError::Upstream(_)
            | FetchError::Unreachable(_)
            | FetchError::Known(_)
            | FetchError::Decode(_)
            | FetchError::UpstreamAction(_)
            | FetchError::Internal(_) => error.error_class(),
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();

    for class in &emitted {
        assert!(
            contract.contains(&format!("`{class}`")),
            "{class} reaches the wire with no row in docs/consumer-contract.md: a \
             consumer meets it with nothing to read"
        );
    }

    // The other direction: a row for a class nothing emits describes a state that
    // cannot occur, which is worse than silence because it reads as reachable.
    //
    // SCOPED TO ONE TABLE, not to every table in the file. The first version
    // matched any row whose first cell was a backticked snake_case token, and
    // that shape is used by several unrelated vocabularies in this document --
    // adding a table of not-comparable reasons broke it immediately, and the
    // failure named a bogus error class rather than the table that had just been
    // added. A fence keyed on FORMATTING reads whatever happens to look like its
    // subject.
    const CLASS_TABLE_HEADER: &str = "| class | meaning | self-recovers? |";
    let section = contract
        .split_once(CLASS_TABLE_HEADER)
        .unwrap_or_else(|| panic!("expected the error-class table header in the contract"))
        .1;
    // Taken line by line to the first non-table line, NOT by splitting on a blank
    // line. The blank-line form was `split("\n\n")`, which fails on a CRLF
    // checkout: the separator there is "\r\n\r\n", the split never matches, the
    // section runs to end of file, and the fence picks up every other table in the
    // document -- the exact over-wide read this scoping was added to prevent. It
    // passed on the developer's machine and failed on the Windows CI leg.
    // `lines()` handles both endings, so the boundary is stated in a way that
    // does not depend on how the file was checked out.
    let documented: Vec<String> = section
        .lines()
        .skip_while(|line| !line.starts_with("| `"))
        .take_while(|line| line.starts_with("| `"))
        .filter_map(|line| line.split('`').nth(1).map(str::to_string))
        .filter(|token| {
            token.contains('_') && token.chars().all(|c| c.is_ascii_lowercase() || c == '_')
        })
        .collect();
    for row in &documented {
        assert!(
            emitted.contains(&row.as_str()),
            "docs/consumer-contract.md documents `{row}`, which no FetchError \
             produces: a consumer would write handling for an unreachable state"
        );
    }

    // Not vacuous: the table was actually found and read. Without this, a renamed
    // heading or a moved table passes both loops above by matching nothing.
    assert_eq!(
        documented.len(),
        emitted.len(),
        "expected one row per class; found rows {documented:?} against {emitted:?}"
    );
}

/// Before the refresher's first turn, no provider is complete.
///
/// At that moment no provider has slots, so a rule keyed on "has no slots"
/// would call every provider complete-with-zero-accounts and authorise a
/// consumer to delete its entire store at every module start. Completeness is
/// keyed on a handle enumeration having SUCCEEDED, which cannot have happened
/// before the first turn.
#[tokio::test]
async fn no_provider_is_complete_before_the_first_turn() {
    let registry = Registry::new(vec![Box::new(CompletenessProvider::new(
        &["H1"],
        &[("H1", Some("A"))],
    ))]);

    let cold = registry.usage_snapshot(None).await;
    assert!(cold.entries.is_empty());
    assert!(
        cold.complete_providers.is_empty(),
        "a cold registry must authorise no deletion: {:?}",
        cold.complete_providers
    );

    // Not vacuous: one turn later the same provider IS complete, so the
    // emptiness above is the pre-tick state rather than the mechanism never
    // producing anything.
    tick(&registry).await;
    assert_eq!(
        complete_set(&registry.usage_snapshot(None).await),
        ["complete"]
    );
}

/// A provider with one fixed handle whose readings carry no account identity.
struct OneHandleProvider {
    name: &'static str,
    handle: CredentialHandle,
}

#[async_trait]
impl UsageProvider for OneHandleProvider {
    fn name(&self) -> &str {
        self.name
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![self.handle.clone()])
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        FetchAttempt::success(None, "vault", Usage::default())
    }
}

/// An entry read from a vault record names that record in `credentialRef`, so
/// a consumer can key an account-less entry by credential. Any other lane
/// publishes none: a local file or env var is not a stored credential.
#[tokio::test]
async fn vault_entries_name_their_credential_and_local_entries_do_not() {
    let registry = Registry::new(vec![
        Box::new(OneHandleProvider {
            name: "keyed",
            handle: CredentialHandle::scoped("apikey:keyed", "apikey"),
        }),
        Box::new(OneHandleProvider {
            name: "local",
            handle: CredentialHandle::implicit(),
        }),
    ]);
    tick(&registry).await;
    let snapshot = registry.usage_snapshot(None).await;
    let by_provider = |name: &str| {
        snapshot
            .entries
            .iter()
            .find(|entry| entry.provider == name)
            .unwrap_or_else(|| panic!("{name} published no entry"))
            .clone()
    };
    assert_eq!(
        by_provider("keyed").credential_ref.as_deref(),
        Some("apikey:keyed")
    );
    assert_eq!(by_provider("keyed").account, None);
    assert_eq!(by_provider("local").credential_ref, None);
}

/// A provider whose enumeration always fails but names the handles it knows.
struct PartlyKnownProvider {
    known: Vec<CredentialHandle>,
}

#[async_trait]
impl UsageProvider for PartlyKnownProvider {
    fn name(&self) -> &str {
        "partly"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Err(HandlesError::with_known(
            "second source unreadable",
            self.known.clone(),
        ))
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        FetchAttempt::success(observed(Some("A")), "vault", Usage::default())
    }
}

/// A failed enumeration that still names a known handle is fetched and served
/// even on the registry's first turn, when no earlier handle set exists to fall
/// back on (as right after a restart). It still claims no complete account set.
#[tokio::test]
async fn known_handles_from_a_failed_enumeration_serve_without_claiming_completeness() {
    let registry = Registry::new(vec![Box::new(PartlyKnownProvider {
        known: vec![handle("H1")],
    })]);
    tick(&registry).await;
    let snapshot = registry.usage_snapshot(None).await;
    assert_eq!(
        accounts_of(&snapshot),
        [Some("A")],
        "the known handle serves"
    );
    assert!(
        complete_set(&snapshot).is_empty(),
        "a partial enumeration authorises no deletion: {:?}",
        snapshot.complete_providers
    );
}

/// A failed enumeration withdraws the completeness claim while entries remain.
///
/// The previous handle set is deliberately retained on a failed enumeration, so
/// the entries keep serving. But a retained set may name accounts that no longer
/// exist and cannot name any that were added, so it confirms nothing about the
/// account set and must not authorise a replacement.
#[tokio::test]
async fn an_enumeration_failure_withdraws_completeness_but_keeps_the_entries() {
    let provider = CompletenessProvider::new(&["H1"], &[("H1", Some("A"))]);
    let handles = Arc::clone(&provider.handles);
    let registry = Registry::new(vec![Box::new(provider)]);

    tick(&registry).await;
    assert_eq!(
        complete_set(&registry.usage_snapshot(None).await),
        ["complete"]
    );

    *handles.lock().unwrap() = Err(());
    tick(&registry).await;

    let after = registry.usage_snapshot(None).await;
    assert_eq!(
        accounts_of(&after),
        vec![Some("A")],
        "a failed enumeration must not disturb the entries"
    );
    assert!(
        after.complete_providers.is_empty(),
        "a retained handle set cannot confirm the account set: {:?}",
        after.complete_providers
    );
}

/// An account still waiting on its first fetch forfeits the claim.
///
/// Its resolved sibling stays LABELED: a handle with no entry publishes no
/// capacity, so it cannot be the same account as a labeled sibling and there is
/// nothing to double-count by keeping the label. Completeness is withheld all
/// the same, and that is the property protecting the consumer here — the array
/// is missing an account, so authorising a replacement against it would delete
/// one that exists.
#[tokio::test]
async fn a_pending_account_forfeits_the_claim() {
    let provider = CompletenessProvider::new(&["H1"], &[("H1", Some("A"))]);
    let handles = Arc::clone(&provider.handles);
    let labels = Arc::clone(&provider.labels);
    let registry = Registry::new(vec![Box::new(provider)]);

    tick(&registry).await;
    assert_eq!(
        complete_set(&registry.usage_snapshot(None).await),
        ["complete"]
    );

    // A second credential appears and has not been fetched yet.
    *handles.lock().unwrap() = Ok(vec![handle("H1"), handle("H2")]);
    labels.lock().unwrap().insert("H2".into(), Some("B".into()));
    {
        let mut store = registry.store.lock().unwrap();
        store.insert_known("complete", &[handle("H2")], std::time::Instant::now());
    }

    let mid = registry.usage_snapshot(None).await;
    assert_eq!(
        accounts_of(&mid),
        vec![Some("A")],
        "a handle awaiting its first fetch must not cost its sibling the label"
    );
    assert!(
        mid.complete_providers.is_empty(),
        "an array missing an account must never authorise replacing them"
    );
}

/// A handle that resolves no account and serves no usage keeps its siblings labeled.
///
/// This is the state a handle reaches when the credential behind it is removed
/// and the handle is left configured: it can never resolve again, and nothing
/// about it changes on its own. Collapsing the provider for it used to cost
/// every healthy account its identity permanently and silently — the wire
/// showed one unlabeled row, every health reading said serving, and only the
/// completeness claim recorded that anything was wrong.
///
/// The label is safe to keep because the failing handle publishes no capacity:
/// a degraded entry carries an error and no usage, so it cannot be the same
/// account as a labeled sibling in the way an identity-less handle SERVING
/// usage can. That distinction is the whole rule, and its other half is pinned
/// by `one_identity_less_handle_suppresses_the_labels_of_every_other_handle`.
#[tokio::test]
async fn a_failing_identity_less_handle_does_not_unlabel_its_siblings() {
    let provider =
        CompletenessProvider::new(&["H1", "H2"], &[("H1", Some("A")), ("H2", Some("B"))]);
    let fail = Arc::clone(&provider.fail);
    let labels = Arc::clone(&provider.labels);
    let registry = Registry::new(vec![Box::new(provider)]);

    // H2's credential is removed: it resolves no identity and its fetch fails.
    fail.lock().unwrap().insert("H2".to_string());
    labels.lock().unwrap().insert("H2".into(), None);

    tick(&registry).await;
    let snapshot = registry.usage_snapshot(None).await;

    let labeled: Vec<_> = snapshot
        .entries
        .iter()
        .filter_map(|entry| entry.account.as_deref())
        .collect();
    assert_eq!(
        labeled,
        vec!["A"],
        "a dead handle must not cost its healthy sibling the account label"
    );

    // Exactly one unlabeled entry, never one per failing handle: two unlabeled
    // entries for a provider are indistinguishable from two accounts.
    let unlabeled: Vec<_> = snapshot
        .entries
        .iter()
        .filter(|entry| entry.account.is_none())
        .collect();
    assert_eq!(
        unlabeled.len(),
        1,
        "the failure stays visible, exactly once"
    );

    // And it carries NO usage. This is what makes the mixed shape safe for a
    // consumer summing a provider's capacity: the unlabeled entry may be the
    // same account as one of the labeled ones reached by a second credential,
    // so if it ever published usage the total would count that account twice.
    // The narrower collapse rule above is only sound while this holds -- a
    // handle serving usage without an identity still collapses the provider.
    assert!(
        unlabeled[0].usage.is_none(),
        "the unlabeled representative must publish no capacity: {:?}",
        unlabeled[0].usage
    );
    assert!(
        unlabeled[0].error.is_some(),
        "and it must say why it resolved no account"
    );

    // The claim is still withheld: an account is missing from the array, so
    // authorising a replacement against it would delete one that exists.
    assert!(
        snapshot.complete_providers.is_empty(),
        "a provider missing an account must not authorise replacing its set"
    );
}

/// A withheld account forfeits the claim, even though its siblings look healthy.
///
/// This is the case no other signal covers: the siblings stay labeled, provider
/// health still reports the provider serving, and the array is indistinguishable
/// from the account having been removed. Completeness is the only thing standing
/// between that array and a consumer deleting a live account.
#[tokio::test]
async fn a_withheld_account_forfeits_the_claim() {
    let registry = Registry::new(vec![Box::new(CompletenessProvider::new(
        &["H1", "H2"],
        &[("H1", Some("A")), ("H2", Some("B"))],
    ))]);

    tick(&registry).await;
    assert_eq!(
        complete_set(&registry.usage_snapshot(None).await),
        ["complete"]
    );

    let key = SlotKey::new("complete", handle("H2"));
    {
        let mut store = registry.store.lock().unwrap();
        let mut slot = store.get(&key).unwrap().clone();
        slot.label_in_flux = true;
        slot.entry = None;
        let incarnation = slot.incarnation;
        let attempt_sequence = slot.attempt_sequence;
        assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
    }

    let withheld = registry.usage_snapshot(None).await;
    assert_eq!(
        accounts_of(&withheld),
        vec![Some("A")],
        "the withheld account vanishes while its sibling stays labeled"
    );
    assert!(
        withheld.complete_providers.is_empty(),
        "a withheld account must forfeit the claim: {:?}",
        withheld.complete_providers
    );
}

/// A provider whose upstream never reports an account is never complete.
///
/// Several providers publish a single unlabeled entry by contract, because their
/// upstream exposes no account identity at all. They never enter an
/// account-keyed store, so there is nothing to authorise and their permanent
/// absence from the claim is correct rather than a fault.
#[tokio::test]
async fn an_identity_less_provider_is_never_complete() {
    let registry = Registry::new(vec![Box::new(CompletenessProvider::new(
        &["H1"],
        &[("H1", None)],
    ))]);

    tick(&registry).await;
    let snapshot = registry.usage_snapshot(None).await;

    assert_eq!(accounts_of(&snapshot), vec![None]);
    assert!(
        snapshot.complete_providers.is_empty(),
        "an identity-less provider cannot claim a complete account set"
    );
}

/// Two handles resolving one account stay complete after the dedup.
///
/// A provider can reach one account through several credentials -- a local lane
/// beside a vault lane, or two vault handles -- and those are collapsed to one
/// entry deliberately. Comparing handle count against entry count would read
/// that dedup as a missing account and suppress the claim forever, on exactly
/// the providers this mechanism exists to serve.
#[tokio::test]
async fn duplicate_handles_resolving_one_account_stay_complete() {
    let registry = Registry::new(vec![Box::new(CompletenessProvider::new(
        &["H1", "H2"],
        &[("H1", Some("A")), ("H2", Some("A"))],
    ))]);

    tick(&registry).await;
    let snapshot = registry.usage_snapshot(None).await;

    assert_eq!(
        accounts_of(&snapshot),
        vec![Some("A")],
        "two handles on one account publish one entry"
    );
    assert_eq!(
        complete_set(&snapshot),
        ["complete"],
        "the dedup must not read as a missing account"
    );
}

/// The newest READING wins the dedup, not the slot that fetched most recently.
///
/// THE BUG THIS PINS PUBLISHED FOUR READINGS IN ROTATION AND A `fetchedAt` THAT
/// STEPPED BACKWARDS BY 56 MINUTES. Two handles resolving one account each hold
/// their own last-good value. While every lane fetched its value at the moment
/// it polled, ordering by fetch completion and ordering by reading age were the
/// same question, so fetch completion was used as the proxy.
///
/// A lane that serves a value from a source it does NOT poll -- antigravity
/// reading the editor plugin's cache -- broke that equivalence. Each slot
/// captured a different snapshot of that cache, then alternated as winner by
/// whichever had polled last, publishing whichever cache snapshot it happened
/// to be holding. A router saw a 19-point headroom swing with no consumption
/// behind it. Reported from outside across 100 snapshots as insula#17.
///
/// So the slot that fetched LATER is given the OLDER reading here, which is the
/// configuration the proxy gets wrong and the only one that distinguishes the
/// two orderings. Asserting on `fetchedAt` rather than on the percent because
/// the timestamp is what a consumer dedups and orders on, and the report's
/// sharpest finding was that one percent appeared against two different
/// timestamps -- so the value alone does not identify a reading.
#[tokio::test]
async fn the_newest_reading_wins_the_dedup_not_the_latest_fetch() {
    let registry = Registry::new(vec![Box::new(CompletenessProvider::new(
        &["H1", "H2"],
        &[("H1", Some("A")), ("H2", Some("A"))],
    ))]);
    tick(&registry).await;

    let newest_reading = Utc::now() - chrono::Duration::minutes(3);
    let stale_reading = Utc::now() - chrono::Duration::minutes(59);

    {
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            let handle = format!("{:?}", key.handle);
            // H2 polled MORE recently and holds the OLDER reading: the shape a
            // cache-backed lane produces, and the one the old ordering inverts.
            let (wall, monotonic) = if handle.contains("H2") {
                (
                    stale_reading,
                    slot.last_success_at.map(|at| at + Duration::from_secs(30)),
                )
            } else {
                (newest_reading, slot.last_success_at)
            };
            slot.last_success_wall = Some(wall);
            slot.last_success_at = monotonic;
            let (incarnation, sequence) = (slot.incarnation, slot.attempt_sequence);
            assert!(store.publish_if_current(&key, incarnation, sequence, slot));
        }
    }

    let entry = registry
        .get_usage(None)
        .await
        .into_iter()
        .find(|entry| entry.account.as_deref() == Some("A"))
        .expect("the account serves");
    let published = chrono::DateTime::parse_from_rfc3339(
        entry
            .fetched_at
            .as_deref()
            .expect("a served entry stamps it"),
    )
    .expect("canonical RFC3339")
    .with_timezone(&Utc);

    assert!(
        (published - newest_reading).num_seconds().abs() < 2,
        "expected the 3-minute-old reading {newest_reading}, got {published}: \
             ordering on fetch completion serves whichever slot polled last, which \
             is how a published timestamp walks backwards"
    );
}

/// A momentary failure on the fresher lane must not publish an older reading.
///
/// insula#17: a paid antigravity row rotated among three readings with
/// `fetchedAt` STEPPING BACKWARDS 25 minutes, source flipping vault -> oauth.
/// An earlier fix ordered equal readings by a stable handle key, and the filer's
/// 100-snapshot witness showed the rotation surviving it -- correctly, because
/// that fix addressed a different tie.
///
/// THE CAUSE IS THE ORDER OF THE TWO KEYS. The dedup ranked slot STATUS first and
/// value time second, so a lane that blipped to stale-serving lost to a lane that
/// had polled successfully more recently -- EVEN WHERE THE BLIPPING LANE HELD THE
/// NEWER READING. Stale-serving preserves `last_success_wall`, so the value was
/// still there; it was outranked.
///
/// Those are two different axes and this module documents them as such: status is
/// FETCH recency, `last_success_wall` is VALUE age. For an ordinary lane they move
/// together, which is why this went unnoticed. For a CACHE-BACKED lane they come
/// apart by up to an hour -- antigravity's plugin lane is "fresh" the moment it
/// reads the cache file, whatever age the cache's own contents are.
///
/// The consumer question is which READING to publish, so value age decides among
/// slots that are serving, and status only separates serving from not.
#[tokio::test]
async fn a_blip_on_the_fresher_lane_does_not_republish_an_older_reading() {
    let registry = Registry::new(vec![Box::new(CompletenessProvider::new(
        &["H1", "H2"],
        &[("H1", Some("A")), ("H2", Some("A"))],
    ))]);
    tick(&registry).await;

    let older = Utc::now() - chrono::Duration::minutes(30);
    let newer = Utc::now() - chrono::Duration::minutes(2);
    {
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            let is_h2 = format!("{:?}", key.handle).contains("H2");
            // H2 holds the NEWER reading and is stale-serving it through a
            // transient failure. H1 polled successfully but its reading is
            // half an hour old -- the cache-backed lane's normal state.
            slot.status = if is_h2 {
                SlotStatus::StaleTransient
            } else {
                SlotStatus::Fresh
            };
            slot.last_success_wall = Some(if is_h2 { newer } else { older });
            let (incarnation, sequence) = (slot.incarnation, slot.attempt_sequence);
            assert!(store.publish_if_current(&key, incarnation, sequence, slot));
        }
    }

    let entry = registry
        .get_usage(None)
        .await
        .into_iter()
        .find(|entry| entry.account.as_deref() == Some("A"))
        .expect("the account serves");

    assert_eq!(
        entry.source.as_deref(),
        Some("vault"),
        "the lane holding the NEWER reading must win even while stale-serving it; \
         ranking fetch recency first publishes the older reading and steps \
         fetchedAt backwards, which is insula#17"
    );
    assert_eq!(
        entry.fetched_at.as_deref(),
        Some(rfc3339_canonical(newer)).as_deref(),
        "the published fetchedAt must be the newer reading's"
    );
}

/// A degraded lane must not win on value age alone.
///
/// THE CONTROL FOR THE TEST ABOVE, and it was undefended until this was written:
/// collapsing Degraded into the serving rank reddened NOTHING. That matters
/// precisely because the fix above collapses two ranks, so the next reader has a
/// worked example of collapsing and no test saying where to stop.
///
/// A degraded slot can hold a NEWER `last_success_wall` than a serving one -- it
/// keeps the timestamp of its last success while it fails -- so with ranks fully
/// collapsed it would win on value age and publish an error in place of a lane
/// that is still serving real windows.
#[tokio::test]
async fn a_degraded_lane_never_outranks_one_that_is_still_serving() {
    let registry = Registry::new(vec![Box::new(CompletenessProvider::new(
        &["H1", "H2"],
        &[("H1", Some("A")), ("H2", Some("A"))],
    ))]);
    tick(&registry).await;

    let older = Utc::now() - chrono::Duration::minutes(30);
    let newer = Utc::now() - chrono::Duration::minutes(2);
    {
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            let is_h2 = format!("{:?}", key.handle).contains("H2");
            // H2 is DEGRADED but holds the newer timestamp; H1 is serving an
            // older reading. Value age alone would pick H2.
            slot.status = if is_h2 {
                SlotStatus::Degraded
            } else {
                SlotStatus::Fresh
            };
            slot.last_success_wall = Some(if is_h2 { newer } else { older });
            let (incarnation, sequence) = (slot.incarnation, slot.attempt_sequence);
            assert!(store.publish_if_current(&key, incarnation, sequence, slot));
        }
    }

    let entry = registry
        .get_usage(None)
        .await
        .into_iter()
        .find(|entry| entry.account.as_deref() == Some("A"))
        .expect("the account serves");

    assert_eq!(
        entry.source.as_deref(),
        Some("oauth"),
        "the SERVING lane must win over a degraded one even though the degraded \
         lane's timestamp is newer: status separates serving from not, and value \
         age only decides among those that serve"
    );
}

/// Two slots holding the SAME reading publish the same `source` every tick.
///
/// The other half of insula#17, and the symptom that led the filer to the bug:
/// one reading -- identical value, identical timestamp -- published alternately
/// as `oauth` and `vault`, so a routine sweep counted 6 vault-backed lanes and
/// then 5 twenty seconds later with nothing having changed.
///
/// When the readings agree, either slot is an equally correct answer, so the
/// choice is free. A free choice RE-MADE each cycle is not neutral: the winner
/// flips, and its provenance label rides along. Stability is the whole property
/// here; which slot wins does not matter.
///
/// Driven through two full ticks with the monotonic clock advanced between them
/// on the slot that would otherwise take the lead, because a single snapshot
/// cannot observe a flip and that advance is exactly what the refresher does on
/// every poll.
#[tokio::test]
async fn identical_readings_publish_a_stable_source_label() {
    let registry = Registry::new(vec![Box::new(CompletenessProvider::new(
        &["H1", "H2"],
        &[("H1", Some("A")), ("H2", Some("A"))],
    ))]);
    tick(&registry).await;

    // One reading, held by both slots: the state a shared upstream cache leaves.
    let shared = Utc::now() - chrono::Duration::minutes(4);
    let base_instant = Instant::now();
    let mut published = Vec::new();

    for round in 0..2 {
        {
            let mut store = registry.store.lock().unwrap();
            for (key, mut slot) in store.snapshot() {
                slot.last_success_wall = Some(shared);
                // Alternate which slot polled most recently, which is what the
                // refresher produces and what used to decide the winner.
                //
                // Set ABSOLUTELY rather than incremented: incrementing the
                // leader each round makes the two converge to the same value by
                // round two, so the winner never flips and the test passes
                // whether or not the stable key exists. That vacuity was real
                // and was caught by the mutation below reddening nothing.
                let leads =
                    format!("{:?}", key.handle).contains(if round == 0 { "H1" } else { "H2" });
                slot.last_success_at =
                    Some(base_instant + Duration::from_secs(if leads { 120 } else { 60 }));
                let (incarnation, sequence) = (slot.incarnation, slot.attempt_sequence);
                assert!(store.publish_if_current(&key, incarnation, sequence, slot));
            }
        }
        let entry = registry
            .get_usage(None)
            .await
            .into_iter()
            .find(|entry| entry.account.as_deref() == Some("A"))
            .expect("the account serves");
        published.push(entry.source.clone());
    }

    assert_eq!(
        published[0], published[1],
        "the same reading must publish the same source both times: a label that \
             flips under an unchanged reading reads as a lane appearing and vanishing"
    );
}

/// A successful enumeration returning no handles is complete with no entries.
///
/// This is the only way a consumer is ever authorised to clear a provider
/// outright, and it is why completeness cannot be keyed on having at least one
/// slot: the case the signal exists for is precisely the one with nothing left
/// to point at.
#[tokio::test]
async fn a_provider_with_no_credentials_left_is_complete_with_no_entries() {
    let provider = CompletenessProvider::new(&["H1"], &[("H1", Some("A"))]);
    let handles = Arc::clone(&provider.handles);
    let registry = Registry::new(vec![Box::new(provider)]);

    tick(&registry).await;
    assert_eq!(
        accounts_of(&registry.usage_snapshot(None).await),
        vec![Some("A")]
    );

    *handles.lock().unwrap() = Ok(Vec::new());
    tick(&registry).await;

    let cleared = registry.usage_snapshot(None).await;
    assert!(cleared.entries.is_empty(), "{:?}", accounts_of(&cleared));
    assert_eq!(
        complete_set(&cleared),
        ["complete"],
        "a provider with no credentials must be clearable, not merely silent"
    );
}

/// An account whose credential is withdrawn is dropped under a complete claim.
///
/// The whole point of the mechanism: the array names only the surviving account
/// AND says so authoritatively, which is the one situation where deleting the
/// other one is right. Without this case an implementation that never claims
/// completeness passes every other test here while doing nothing.
#[tokio::test]
async fn a_removed_account_leaves_a_complete_claim_naming_only_the_survivor() {
    let provider =
        CompletenessProvider::new(&["H1", "H2"], &[("H1", Some("A")), ("H2", Some("B"))]);
    let handles = Arc::clone(&provider.handles);
    let registry = Registry::new(vec![Box::new(provider)]);

    tick(&registry).await;
    let before = registry.usage_snapshot(None).await;
    assert_eq!(accounts_of(&before), vec![Some("A"), Some("B")]);
    assert_eq!(complete_set(&before), ["complete"]);

    // B's credential is withdrawn and the enumeration SUCCEEDS without it.
    *handles.lock().unwrap() = Ok(vec![handle("H1")]);
    tick(&registry).await;

    let after = registry.usage_snapshot(None).await;
    assert_eq!(
        accounts_of(&after),
        vec![Some("A")],
        "the withdrawn account must be gone from the entries"
    );
    assert_eq!(
        complete_set(&after),
        ["complete"],
        "and the claim must stand, or the consumer can never remove it"
    );
}

/// A degraded account is still named, and the provider is still complete.
///
/// A degraded entry names an account that exists and is currently unusable. If a
/// consumer builds its survivor set from USABLE entries only, a complete claim
/// authorises deleting an account whose token merely expired -- the original
/// data loss wearing a different costume, and worse because the deletion now
/// looks authorised.
#[tokio::test]
async fn a_degraded_account_is_named_and_keeps_the_provider_complete() {
    let provider =
        CompletenessProvider::new(&["H1", "H2"], &[("H1", Some("A")), ("H2", Some("B"))]);
    let fail = Arc::clone(&provider.fail);
    let registry = Registry::new(vec![Box::new(provider)]);

    fail.lock().unwrap().insert("H2".to_string());
    tick(&registry).await;

    let snapshot = registry.usage_snapshot(None).await;
    assert_eq!(
        accounts_of(&snapshot),
        vec![Some("A"), Some("B")],
        "a degraded account must still be named on the wire"
    );
    let degraded = snapshot
        .entries
        .iter()
        .find(|entry| entry.account.as_deref() == Some("B"))
        .expect("B is present");
    assert!(degraded.error.is_some(), "B is degraded, not healthy");
    assert!(degraded.usage.is_none());
    assert_eq!(
        complete_set(&snapshot),
        ["complete"],
        "an unusable account does not make the account SET incomplete"
    );
}

/// Either suppression alone is enough, and together they still suppress.
///
/// Pinned as a conjunction rather than inferred from the two single cases: an
/// implementation that returns the claim when both conditions hold at once --
/// a plausible way to get a boolean expression wrong -- passes both single-cause
/// tests and fails only here.
#[tokio::test]
async fn an_enumeration_failure_and_a_withheld_account_together_still_suppress() {
    let provider =
        CompletenessProvider::new(&["H1", "H2"], &[("H1", Some("A")), ("H2", Some("B"))]);
    let handles = Arc::clone(&provider.handles);
    let registry = Registry::new(vec![Box::new(provider)]);

    tick(&registry).await;
    assert_eq!(
        complete_set(&registry.usage_snapshot(None).await),
        ["complete"]
    );

    let key = SlotKey::new("complete", handle("H2"));
    {
        let mut store = registry.store.lock().unwrap();
        let mut slot = store.get(&key).unwrap().clone();
        slot.label_in_flux = true;
        slot.entry = None;
        let incarnation = slot.incarnation;
        let attempt_sequence = slot.attempt_sequence;
        assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
    }
    *handles.lock().unwrap() = Err(());
    tick(&registry).await;

    let snapshot = registry.usage_snapshot(None).await;
    assert!(
        snapshot.complete_providers.is_empty(),
        "two independent suppressions must not cancel: {:?}",
        snapshot.complete_providers
    );
}

/// The claim is scoped and ordered exactly like the entries.
///
/// A consumer reads the two together, so a claim listing a provider the entries
/// do not cover would authorise a deletion against an array that never described
/// it.
#[tokio::test]
async fn the_claim_follows_the_filter_and_the_registry_order() {
    let registry = Registry::new(vec![
        Box::new(CompletenessProvider::named(
            "zeta",
            &["H1"],
            &[("H1", Some("A"))],
        )),
        Box::new(CompletenessProvider::new(&["H1"], &[("H1", Some("A"))])),
    ]);
    tick(&registry).await;

    // Registry order, not alphabetical: `zeta` is registered first.
    assert_eq!(
        complete_set(&registry.usage_snapshot(None).await),
        ["zeta", "complete"]
    );

    let filtered = registry.usage_snapshot(Some("complete")).await;
    assert_eq!(
        complete_set(&filtered),
        ["complete"],
        "a filtered read must not claim anything about providers it excluded"
    );
}

struct UnresolvedSelectionProvider;

#[async_trait]
impl UsageProvider for UnresolvedSelectionProvider {
    fn name(&self) -> &str {
        "selection"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![
            CredentialHandle::implicit(),
            CredentialHandle::scoped("chatgpt:openai", "oauth"),
        ])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.is_local() {
            FetchAttempt::success(observed(None), "local-primary", Usage::default())
        } else {
            FetchAttempt::failure(
                None,
                None,
                FetchError::NoSession("vault credential not found".to_string()),
            )
        }
    }
}

#[tokio::test]
async fn unresolved_selection_prefers_fresh_local_over_cold_vault() {
    assert!(
        CredentialHandle::scoped("chatgpt:openai", "oauth").sort_cmp(&CredentialHandle::implicit())
            == std::cmp::Ordering::Less,
        "the regression must put the degraded vault slot first in stable order"
    );
    let registry = Registry::new(vec![Box::new(UnresolvedSelectionProvider)]);
    tick(&registry).await;

    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0].source.as_deref(), Some("local-primary"));
    assert!(usage[0].error.is_none());
}

#[tokio::test]
async fn i6_pending_local_does_not_hide_degraded_vault_entry() {
    let registry = Registry::new(vec![Box::new(UnresolvedSelectionProvider)]);
    tick(&registry).await;

    let local_key = SlotKey::new("selection", CredentialHandle::implicit());
    {
        let mut store = registry.store.lock().unwrap();
        let mut local = store.get(&local_key).unwrap().clone();
        local.entry = None;
        local.status = refresh::SlotStatus::Pending;
        assert!(store.publish_if_current(
            &local_key,
            local.incarnation,
            local.attempt_sequence,
            local,
        ));
    }

    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 1);
    assert!(usage[0].error.is_some(), "degraded vault entry was hidden");
}

struct SwapFailureProvider {
    calls: Mutex<usize>,
}

#[async_trait]
impl UsageProvider for SwapFailureProvider {
    fn name(&self) -> &str {
        "swap"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let mut calls = self.calls.lock().unwrap();
        *calls += 1;
        if *calls == 1 {
            FetchAttempt::success(observed(Some("A")), "test", Usage::default())
        } else {
            FetchAttempt::failure(
                observed(Some("B")),
                Some("test".into()),
                FetchError::Upstream("timeout".into()),
            )
        }
    }
}

#[tokio::test]
async fn account_change_observed_on_failure_clears_old_window_and_restarts_backoff() {
    let registry = Registry::new(vec![Box::new(SwapFailureProvider {
        calls: Mutex::new(0),
    })]);
    tick(&registry).await;
    assert_eq!(
        registry.get_usage(None).await[0].account.as_deref(),
        Some("A")
    );

    force_due(&registry, "swap");
    tick(&registry).await;

    // The old account's USAGE is gone from the wire. The array is not EMPTY: the
    // failure publishes one unlabeled verdict, because an absent entry means "not
    // fetched yet" to a consumer following the contract, and this credential was
    // reached and found unusable (insula#8).
    let published = registry.get_usage(None).await;
    assert_eq!(published.len(), 1, "one unlabeled verdict, not silence");
    assert!(
        published[0].usage.is_none(),
        "no window crosses the identity"
    );
    assert!(published[0].account.is_none(), "and it attributes nothing");
    assert!(published[0].error.is_some(), "the failure is stated");
    // THE SAFE HALF MUST STILL HOLD. Publishing the verdict does not authorise a
    // consumer to reconcile this provider's account set: identity is unverified,
    // so the completeness claim is still forfeit. Asserted here because making the
    // entry visible is exactly the change that could have granted it by accident.
    assert!(
        complete_set(&registry.usage_snapshot(None).await).is_empty(),
        "an unverified identity never authorises pruning"
    );
    let slot = slot(&registry, "swap", "implicit-local");
    assert!(slot.entry.as_ref().is_some_and(|e| e.usage.is_none()));
    assert!(slot.last_success_at.is_none());
    assert!(slot.label_in_flux);
    assert_eq!(slot.account_id(), Some("B"));
    assert_eq!(slot.retry_count, 1);
    assert!(slot.next_due_at >= slot.last_attempt_at.unwrap() + BASE_INTERVAL);
}

#[tokio::test]
async fn label_in_flux_is_unavailable_even_if_a_stale_entry_exists() {
    let registry = Registry::new(vec![Box::new(StubProvider {
        name: "flux",
        cookie: false,
        ok: true,
    })]);
    tick(&registry).await;
    assert_eq!(registry.get_usage(None).await.len(), 1);

    let key = SlotKey::new("flux", CredentialHandle::implicit());
    {
        let mut store = registry.store.lock().unwrap();
        let mut slot = store.get(&key).unwrap().clone();
        assert!(slot.entry.is_some());
        slot.label_in_flux = true;
        let incarnation = slot.incarnation;
        let attempt_sequence = slot.attempt_sequence;
        assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
    }

    assert!(registry.get_usage(None).await.is_empty());
}

struct FencedProvider {
    handles: Arc<Mutex<Vec<CredentialHandle>>>,
    calls: AtomicUsize,
    started: [Arc<Notify>; 2],
    gates: [Arc<Notify>; 2],
}

#[async_trait]
impl UsageProvider for FencedProvider {
    fn name(&self) -> &str {
        "fenced"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(self.handles.lock().unwrap().clone())
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        self.started[call].notify_one();
        self.gates[call].notified().await;
        let account = if call == 0 { "OLD" } else { "NEW" };
        FetchAttempt::success(observed(Some(account)), "test", Usage::default())
    }
}

#[tokio::test]
async fn late_fetch_cannot_resurrect_a_reaped_or_readded_handle() {
    let handles = Arc::new(Mutex::new(vec![handle("H")]));
    let old_started = Arc::new(Notify::new());
    let new_started = Arc::new(Notify::new());
    let old_gate = Arc::new(Notify::new());
    let new_gate = Arc::new(Notify::new());
    let registry = Arc::new(Registry::new(vec![Box::new(FencedProvider {
        handles: Arc::clone(&handles),
        calls: AtomicUsize::new(0),
        started: [Arc::clone(&old_started), Arc::clone(&new_started)],
        gates: [Arc::clone(&old_gate), Arc::clone(&new_gate)],
    })]));

    let old_tick = {
        let registry = Arc::clone(&registry);
        tokio::spawn(async move { registry.refresh_tick(&CancellationToken::new()).await })
    };
    old_started.notified().await;
    let old_incarnation = slot(&registry, "fenced", "H").incarnation;

    handles.lock().unwrap().clear();
    tick(&registry).await;
    assert!(registry.store.lock().unwrap().snapshot().is_empty());

    handles.lock().unwrap().push(handle("H"));
    tick(&registry).await;
    let new_incarnation = slot(&registry, "fenced", "H").incarnation;
    assert_ne!(old_incarnation, new_incarnation);
    assert!(registry.get_usage(None).await.is_empty());

    old_gate.notify_one();
    old_tick.await.unwrap();
    assert!(registry.get_usage(None).await.is_empty());

    let new_tick = {
        let registry = Arc::clone(&registry);
        tokio::spawn(async move { registry.refresh_tick(&CancellationToken::new()).await })
    };
    new_started.notified().await;
    new_gate.notify_one();
    new_tick.await.unwrap();
    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0].account.as_deref(), Some("NEW"));
}

struct EnumerationProvider {
    handles: Arc<Mutex<Vec<CredentialHandle>>>,
    fail_enumeration: Arc<Mutex<bool>>,
    calls: Arc<Mutex<HashMap<String, usize>>>,
}

#[async_trait]
impl UsageProvider for EnumerationProvider {
    fn name(&self) -> &str {
        "enumerated"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        if *self.fail_enumeration.lock().unwrap() {
            Err(HandlesError::new("temporary parse failure"))
        } else {
            Ok(self.handles.lock().unwrap().clone())
        }
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        *self
            .calls
            .lock()
            .unwrap()
            .entry(handle.stable_id().to_string())
            .or_default() += 1;
        FetchAttempt::success(observed(Some(handle.stable_id())), "test", Usage::default())
    }
}

#[tokio::test]
async fn enumeration_error_retains_active_set_and_new_handle_is_immediately_due() {
    let handles = Arc::new(Mutex::new(vec![handle("H1")]));
    let fail_enumeration = Arc::new(Mutex::new(false));
    let calls = Arc::new(Mutex::new(HashMap::new()));
    let registry = Registry::new(vec![Box::new(EnumerationProvider {
        handles: Arc::clone(&handles),
        fail_enumeration: Arc::clone(&fail_enumeration),
        calls: Arc::clone(&calls),
    })]);
    tick(&registry).await;

    *fail_enumeration.lock().unwrap() = true;
    handles.lock().unwrap().clear();
    tick(&registry).await;
    assert_eq!(registry.get_usage(None).await.len(), 1);
    assert_eq!(calls.lock().unwrap()["H1"], 1);

    *fail_enumeration.lock().unwrap() = false;
    *handles.lock().unwrap() = vec![handle("H1"), handle("H2")];
    tick(&registry).await;
    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 2);
    assert_eq!(calls.lock().unwrap()["H1"], 1);
    assert_eq!(calls.lock().unwrap()["H2"], 1);
}

struct SlowManyProvider {
    gate: Arc<Semaphore>,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl UsageProvider for SlowManyProvider {
    fn name(&self) -> &str {
        "slow"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok((0..12)
            .map(|index| handle(&format!("H{index:02}")))
            .collect())
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let permit = self.gate.acquire().await.unwrap();
        permit.forget();
        FetchAttempt::success(None, "test", Usage::default())
    }
}

struct QuickProvider {
    called: Arc<Notify>,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl UsageProvider for QuickProvider {
    fn name(&self) -> &str {
        "quick"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.called.notify_one();
        FetchAttempt::success(None, "test", Usage::default())
    }
}

#[tokio::test]
async fn round_robin_admission_and_turn_heartbeat_prevent_large_provider_starvation() {
    let gate = Arc::new(Semaphore::new(0));
    let slow_calls = Arc::new(AtomicUsize::new(0));
    let quick_calls = Arc::new(AtomicUsize::new(0));
    let quick_called = Arc::new(Notify::new());
    let registry = Arc::new(Registry::new(vec![
        Box::new(SlowManyProvider {
            gate: Arc::clone(&gate),
            calls: Arc::clone(&slow_calls),
        }),
        Box::new(QuickProvider {
            called: Arc::clone(&quick_called),
            calls: Arc::clone(&quick_calls),
        }),
    ]));
    registry
        .store
        .lock()
        .unwrap()
        .mark_tick(Instant::now() - STALL_HORIZON - Duration::from_secs(1));

    let running = {
        let registry = Arc::clone(&registry);
        tokio::spawn(async move { registry.refresh_tick(&CancellationToken::new()).await })
    };
    tokio::time::timeout(Duration::from_millis(200), quick_called.notified())
        .await
        .expect("the later provider was starved behind slow handles");
    assert_eq!(quick_calls.load(Ordering::SeqCst), 1);
    // Bound against a LITERAL, not against the constant under test. Comparing
    // to `CONCURRENCY_CAP` scales the assertion with the value it is meant to
    // bound: widening the cap to 1000 admits every one of this provider's 12
    // handles and the comparison still holds, so the test passes at any cap and
    // proves only that the number is finite.
    //
    // 8 is the shipped cap and the reason it is the right literal: this
    // provider offers 12 handles, so a cap that admits all of them starves the
    // second provider entirely -- which is the behaviour this test exists to
    // catch, and it is invisible to a self-referential bound.
    assert!(
        slow_calls.load(Ordering::SeqCst) < 8,
        "one provider's handles must not fill the whole turn"
    );
    assert!(!registry.health().refresher_stalled);

    gate.add_permits(refresh::CONCURRENCY_CAP);
    running.await.unwrap();
}

struct MixedHealthProvider;

#[async_trait]
impl UsageProvider for MixedHealthProvider {
    fn name(&self) -> &str {
        "mixed"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![handle("healthy"), handle("degraded")])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.stable_id() == "healthy" {
            FetchAttempt::success(observed(Some("A")), "test", Usage::default())
        } else {
            FetchAttempt::failure(
                observed(Some("B")),
                None,
                FetchError::NoSession("logged out".into()),
            )
        }
    }
}

/// A provider counted as healthy can still be publishing a dead account.
///
/// The health buckets count providers and take the best account: one healthy
/// handle keeps the whole provider out of `degraded`. The array carries one
/// entry per account. So a consumer reading a provider out of the `fresh`
/// bucket and concluding its accounts are all usable skips a failed one
/// silently -- the failure is in the array the whole time, and health is not the
/// place to look for it. Both halves are asserted here: the health rule, and
/// the consequence a consumer acts on.
///
/// The state cannot be observed from this host's live output -- both
/// multi-account providers here are uniformly healthy -- so the disagreement has
/// to be constructed.
#[tokio::test]
async fn a_provider_in_the_fresh_bucket_can_still_publish_a_failed_account() {
    let registry = Registry::new(vec![Box::new(MixedHealthProvider)]);
    tick(&registry).await;

    // The health axis says this provider is fine.
    let health = registry.health();
    assert_eq!(health.fresh, 1);
    assert!(health.degraded.is_empty());

    // The array says one of its two accounts is not.
    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 2, "one entry per account: {usage:?}");

    let healthy = usage
        .iter()
        .find(|entry| entry.account.as_deref() == Some("A"))
        .expect("the healthy account is published");
    assert!(healthy.usage.is_some());
    assert!(healthy.error.is_none());

    let failed = usage
        .iter()
        .find(|entry| entry.account.as_deref() == Some("B"))
        .expect("the failed account is published rather than hidden by its healthy sibling");
    assert!(failed.usage.is_none());
    assert!(
        failed
            .error
            .as_deref()
            .is_some_and(|text| text.contains("logged out")),
        "the failed account states its own reason: {:?}",
        failed.error
    );
}

struct FlipProvider {
    calls: Mutex<usize>,
}

#[async_trait]
impl UsageProvider for FlipProvider {
    fn name(&self) -> &str {
        "codex"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let mut calls = self.calls.lock().unwrap();
        *calls += 1;
        if *calls == 1 {
            FetchAttempt::success(None, "test", Usage::default())
        } else {
            FetchAttempt::failure(None, None, FetchError::Upstream("503".into()))
        }
    }
}

/// A provider whose first fetch succeeds and whose later fetches return whatever
/// the real normalizer produces for an EMPTY response body. This drives the
/// classification through the actual refresher state machine rather than
/// asserting `classify()`'s return value, which would pass trivially.
struct EmptyBodyProvider {
    name: &'static str,
    calls: Mutex<usize>,
    empty_body_error: fn() -> FetchError,
}

#[async_trait]
impl UsageProvider for EmptyBodyProvider {
    fn name(&self) -> &str {
        self.name
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let mut calls = self.calls.lock().unwrap();
        *calls += 1;
        if *calls == 1 {
            let usage = Usage {
                primary: Some(RateWindow {
                    window_kind: None,
                    used_percent: 42.0,
                    raw_used_percent: None,
                    resets_at: Some("2026-08-01T00:00:00Z".to_string()),
                    window_minutes: Some(300),
                    used_count: None,
                    total_count: None,
                    regeneration: None,
                    breakdown: None,
                    model_scope: None,
                }),
                ..Usage::default()
            };
            FetchAttempt::success(None, "test", usage)
        } else {
            FetchAttempt::failure(None, None, (self.empty_body_error)())
        }
    }
}

/// An empty response body must not discard a known-good window.
///
/// This asserts the OBSERVABLE stale-serving behavior through a real refresh
/// cycle: after a healthy fetch, a fetch whose body is empty must keep serving
/// the last-healthy 42% window (status stale) instead of replacing it with a
/// degraded entry. Reverting either normalizer's empty-body branch to
/// `FetchError::Decode` makes this fail, because `classify` routes Decode to
/// NonTransient, which replaces the entry and drops the window.
#[tokio::test]
async fn empty_response_body_keeps_serving_the_last_healthy_window() {
    for (name, empty_body_error) in [
        (
            "alibaba",
            (|| crate::alibaba::normalize_usage(b"").expect_err("empty body must error"))
                as fn() -> FetchError,
        ),
        ("qwen-cloud", || {
            crate::qwen_cloud::normalize_usage(br#"{"successResponse":true}"#)
                .expect_err("empty envelope must error")
        }),
        ("grok", || {
            crate::grok::normalize_usage(b"").expect_err("empty frames must error")
        }),
    ] {
        let registry = Registry::new(vec![Box::new(EmptyBodyProvider {
            name,
            calls: Mutex::new(0),
            empty_body_error,
        })]);
        tick(&registry).await;

        let healthy = registry.get_usage(None).await;
        assert_eq!(healthy.len(), 1, "{name}: expected one entry after success");
        assert_eq!(
            healthy[0]
                .usage
                .as_ref()
                .and_then(|usage| usage.primary.as_ref())
                .map(|window| window.used_percent),
            Some(42.0),
            "{name}: first fetch should serve the real window"
        );

        force_due(&registry, name);
        tick(&registry).await;

        let after_empty = registry.get_usage(None).await;
        assert_eq!(after_empty.len(), 1, "{name}: expected one entry");
        assert!(
            after_empty[0].error.is_none(),
            "{name}: an empty body must not produce a degraded entry, got {:?}",
            after_empty[0].error
        );
        assert_eq!(
            after_empty[0]
                .usage
                .as_ref()
                .and_then(|usage| usage.primary.as_ref())
                .map(|window| window.used_percent),
            Some(42.0),
            "{name}: the last-healthy window must still be served"
        );
        assert_eq!(
            registry.health().stale,
            1,
            "{name}: the slot should be stale-serving, not degraded"
        );
    }
}

/// The boundary that makes the rule above safe: a parse failure on a NON-EMPTY
/// body stays non-transient and DOES degrade, because real bytes that will not
/// parse may be a permanent contract break.
#[tokio::test]
async fn malformed_non_empty_body_still_degrades() {
    let registry = Registry::new(vec![Box::new(EmptyBodyProvider {
        name: "alibaba",
        calls: Mutex::new(0),
        empty_body_error: || {
            crate::alibaba::normalize_usage(b"{not json").expect_err("garbage must error")
        },
    })]);
    tick(&registry).await;
    force_due(&registry, "alibaba");
    tick(&registry).await;

    let after_garbage = registry.get_usage(None).await;
    assert_eq!(after_garbage.len(), 1);
    assert!(
        after_garbage[0].error.is_some(),
        "a malformed non-empty body must degrade, not stale-serve"
    );
    assert_eq!(registry.health().stale, 0);
}

#[tokio::test]
async fn transient_failure_keeps_serving_last_good_window() {
    let registry = Registry::new(vec![Box::new(FlipProvider {
        calls: Mutex::new(0),
    })]);
    tick(&registry).await;
    force_due(&registry, "codex");
    tick(&registry).await;

    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 1);
    assert!(usage[0].error.is_none());
    assert_eq!(registry.health().stale, 1);
}

/// A provider that replays a scripted sequence of fetch outcomes, one per call.
///
/// `Ok` yields a healthy entry; `Err(Transient)` yields an upstream failure that
/// stale-serves a prior window; `Err(NonTransient)` yields a failure that
/// degrades. Driving the counter through the real refresher state machine rather
/// than asserting `enters_stale_transient`'s return value directly is what makes
/// the tests below non-vacuous: they observe the published metric, not the
/// helper.
struct ScriptedProvider {
    name: &'static str,
    script: Mutex<VecDeque<Result<(), FetchError>>>,
}

#[async_trait]
impl UsageProvider for ScriptedProvider {
    fn name(&self) -> &str {
        self.name
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let outcome = self.script.lock().unwrap().pop_front().unwrap();
        match outcome {
            Ok(()) => FetchAttempt::success(None, "test", Usage::default()),
            Err(error) => FetchAttempt::failure(None, None, error),
        }
    }
}

fn scripted(name: &'static str, script: Vec<Result<(), FetchError>>) -> Registry {
    Registry::new(vec![Box::new(ScriptedProvider {
        name,
        script: Mutex::new(script.into()),
    })])
}

#[tokio::test(start_paused = true)]
async fn slot_failure_run_logs_changes_and_recovery_without_repeating() {
    const CHILD: &str = "INSULA_TEST_SLOT_FAILURE_STDERR_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let long_detail = "x".repeat(200);
        let network_error = || FetchError::Upstream(format!("DNS\n   unavailable {long_detail}"));
        let registry = scripted(
            "test-lane",
            vec![
                Ok(()),
                Err(network_error()),
                Err(network_error()),
                Err(FetchError::Upstream("connection refused".into())),
                Ok(()),
            ],
        );
        tick(&registry).await;
        for delay in [60, 60, 120, 240] {
            tokio::time::advance(Duration::from_secs(delay)).await;
            tick(&registry).await;
        }
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::slot_failure_run_logs_changes_and_recovery_without_repeating",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    let lines: Vec<_> = stderr.lines().collect();
    let [start, change, recovery] = lines.as_slice() else {
        panic!("expected exactly three stderr lines, got {stderr:?}");
    };
    assert!(start.starts_with(concat!(
        "[insula] test-lane account=\"<unattributed>\" slot failure started: ",
        "class=upstream_failed retry_count=1 next_attempt_in_secs=60 message=upstream error: DNS unavailable "
    )));
    let (_, message) = start.split_once("message=").unwrap();
    assert_eq!(
        message,
        format!(
            "upstream error: DNS unavailable {}… [72 more bytes]",
            "x".repeat(128)
        )
    );
    assert_eq!(
        *change,
        concat!(
            "[insula] test-lane account=\"<unattributed>\" slot failure changed: ",
            "class=upstream_failed retry_count=3 next_attempt_in_secs=240 ",
            "message=upstream error: connection refused"
        )
    );
    assert_eq!(
        *recovery,
        concat!(
            "[insula] test-lane account=\"<unattributed>\" slot recovered: ",
            "class=upstream_failed retry_count=3 next_attempt_in_secs=60 ",
            "failing_for_secs=420 message=upstream error: connection refused"
        )
    );
}

/// Like [`ScriptedProvider`], but each step also names the account the fetch
/// observed, so a test can replace the credential behind one slot.
struct ScriptedIdentityProvider {
    script: Mutex<VecDeque<(&'static str, Result<(), FetchError>)>>,
}

#[async_trait]
impl UsageProvider for ScriptedIdentityProvider {
    fn name(&self) -> &str {
        "test-lane"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let (account, outcome) = self.script.lock().unwrap().pop_front().unwrap();
        match outcome {
            Ok(()) => FetchAttempt::success(observed(Some(account)), "test", Usage::default()),
            Err(error) => FetchAttempt::failure(observed(Some(account)), None, error),
        }
    }
}

/// A recovery line names the account whose failure run ended. When the slot's
/// credential is replaced and the new one succeeds, nothing checked the
/// replaced account, so no recovery may be logged for it (insula#48). The same
/// sequence on an unchanged account is the control: it must log the recovery.
#[tokio::test(start_paused = true)]
async fn slot_recovery_is_logged_only_for_the_account_that_failed() {
    const CHILD: &str = "INSULA_TEST_SLOT_RECOVERY_IDENTITY_CHILD";
    if let Some(second) = std::env::var_os(CHILD) {
        let second: &'static str = if second == "replaced" {
            "acct-new"
        } else {
            "acct-old"
        };
        let registry = Registry::new(vec![Box::new(ScriptedIdentityProvider {
            script: Mutex::new(
                vec![
                    ("acct-old", Ok(())),
                    (
                        "acct-old",
                        Err(FetchError::Upstream("connection refused".into())),
                    ),
                    (second, Ok(())),
                ]
                .into(),
            ),
        })]);
        tick(&registry).await;
        for delay in [60, 60] {
            tokio::time::advance(Duration::from_secs(delay)).await;
            tick(&registry).await;
        }
        return;
    }
    let run = |case: &str| {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::slot_recovery_is_logged_only_for_the_account_that_failed",
                "--nocapture",
            ])
            .env(CHILD, case)
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        stderr
    };

    let unchanged = run("unchanged");
    assert!(
        unchanged.contains("account=\"acct-old\" slot recovered:"),
        "the same account succeeding again must log its recovery: {unchanged:?}"
    );

    let replaced = run("replaced");
    assert!(
        replaced.contains("account=\"acct-old\" slot failure started:"),
        "the failure must still be logged: {replaced:?}"
    );
    assert!(
        !replaced.contains("slot recovered"),
        "a different account's success must not log the replaced account as recovered: {replaced:?}"
    );
}

#[test]
fn stale_slots_bound_cold_transient_failures_and_identify_vault_credentials() {
    let registry = scripted("test-lane", vec![]);
    let now = scheduler_now();
    let handles: Vec<_> = (0..34)
        .map(|index| CredentialHandle::scoped(format!("oauth:test-lane:test-{index:02}"), "oauth"))
        .collect();
    {
        let mut store = registry.store.lock().unwrap();
        store.insert_known("test-lane", &handles, now);
        for (index, handle) in handles.iter().enumerate() {
            let error = if index == 0 {
                FetchError::NoSession("not configured".into())
            } else {
                FetchError::Upstream("DNS unavailable".into())
            };
            let key = SlotKey::new("test-lane", handle.clone());
            let prev = store.get(&key).unwrap();
            let next = next_slot_after_attempt(
                prev,
                "test-lane",
                FetchAttempt::failure(None, None, error),
                now,
                now,
            );
            assert!(store.publish_if_current(&key, next.incarnation, next.attempt_sequence, next));
        }
    }

    let snapshot = registry.health();
    assert_eq!(snapshot.stale_slots.len(), 32);
    assert!(snapshot.stale_slots_truncated);
    assert_eq!(
        snapshot.stale_slots[0].account.as_deref(),
        Some("oauth:test-lane:test-01")
    );
    assert_eq!(
        snapshot.stale_slots[31].account.as_deref(),
        Some("oauth:test-lane:test-32")
    );

    registry.store.lock().unwrap().reconcile_batch(
        &AuthoritativeHandles::new([("test-lane", &handles[..33])]),
        now,
    );
    let snapshot = registry.health();
    assert_eq!(snapshot.stale_slots.len(), 32);
    assert!(!snapshot.stale_slots_truncated);
}

/// A slot that fails transiently while holding a healthy entry increments the
/// stale-episode counter by exactly one.
#[tokio::test]
async fn a_transient_failure_entering_stale_serving_counts_one_episode() {
    let registry = scripted(
        "codex",
        vec![Ok(()), Err(FetchError::Upstream("503".into()))],
    );
    tick(&registry).await;
    force_due(&registry, "codex");
    tick(&registry).await;

    assert_eq!(registry.health().stale, 1, "the slot is stale-serving");
    assert_eq!(
        registry.health().stale_episodes,
        1,
        "one entry into stale-serving must count one episode"
    );
}

/// A slot that stays stale across THREE consecutive refresh turns still shows
/// one episode.
///
/// This is the load-bearing distinction: an episode is a slot ENTERING
/// stale-serving, not a slot being stale on a given turn. Counting per turn
/// would measure refresh cadence rather than failure incidence, and a single
/// dead provider would dominate the number entirely.
#[tokio::test]
async fn a_slot_stale_across_three_turns_counts_one_episode() {
    let registry = scripted(
        "codex",
        vec![
            Ok(()),
            Err(FetchError::Upstream("503".into())),
            Err(FetchError::Upstream("503".into())),
            Err(FetchError::Upstream("503".into())),
        ],
    );
    tick(&registry).await;
    for _ in 0..3 {
        force_due(&registry, "codex");
        tick(&registry).await;
    }

    assert_eq!(registry.health().stale, 1, "the slot is stale-serving");
    assert_eq!(
        registry.health().stale_episodes,
        1,
        "staying stale across turns is a continuation, not a new episode"
    );
}

/// Recovering and then failing transiently again shows two episodes.
#[tokio::test]
async fn recover_then_fail_again_counts_two_episodes() {
    let registry = scripted(
        "codex",
        vec![
            Ok(()),
            Err(FetchError::Upstream("503".into())),
            Ok(()),
            Err(FetchError::Upstream("503".into())),
        ],
    );
    tick(&registry).await;
    force_due(&registry, "codex");
    tick(&registry).await;
    force_due(&registry, "codex");
    tick(&registry).await;
    force_due(&registry, "codex");
    tick(&registry).await;

    assert_eq!(registry.health().stale_episodes, 2);
}

/// Two episodes on ONE provider report as a count of two against that provider.
///
/// This pair is the whole reason the per-provider figures exist. `staleEpisodes:
/// 2` is the same number whether one lane flapped twice or two lanes flapped
/// once, and those are a marginal upstream and an ordinary night respectively. I
/// wanted that distinction twice from live health output and could not get it:
/// once the episode resolves, `stale` is back to zero and nothing else on the
/// wire records which lane it was.
///
/// The first version of this recorded NAMES, and this is the case that outgrew
/// it: a name set is identical for one-lane-twice and one-lane-once, so it
/// answered the question only while every lane had flapped at most once.
#[tokio::test]
async fn two_episodes_on_one_provider_report_one_name() {
    let registry = scripted(
        "codex",
        vec![
            Ok(()),
            Err(FetchError::Upstream("503".into())),
            Ok(()),
            Err(FetchError::Upstream("503".into())),
        ],
    );
    for _ in 0..4 {
        tick(&registry).await;
        force_due(&registry, "codex");
    }

    let health = registry.health();
    assert_eq!(health.stale_episodes, 2, "two entries into stale-serving");
    assert_eq!(
        health.stale_episodes_by_provider,
        std::collections::BTreeMap::from([("codex".to_string(), 2)]),
        "one lane flapping twice must not read as two lanes flapping once"
    );
}

/// One episode each on two providers, against the same total.
///
/// The twin of the test above, and the reason it is a separate case rather than
/// an extra assertion: with only one of them, a map that always held exactly the
/// first provider, or one that counted every registered name, would pass. It is
/// also the case a name set could not tell apart from its twin, which is why
/// this pair now asserts counts.
#[tokio::test]
async fn one_episode_on_each_of_two_providers_reports_both_names() {
    let registry = Registry::new(vec![
        Box::new(ScriptedProvider {
            name: "codex",
            script: Mutex::new(vec![Ok(()), Err(FetchError::Upstream("503".into()))].into()),
        }),
        Box::new(ScriptedProvider {
            name: "claude",
            script: Mutex::new(vec![Ok(()), Err(FetchError::Upstream("503".into()))].into()),
        }),
    ]);
    tick(&registry).await;
    force_due(&registry, "codex");
    force_due(&registry, "claude");
    tick(&registry).await;

    let health = registry.health();
    assert_eq!(health.stale_episodes, 2, "same count as the test above");
    assert_eq!(
        health.stale_episodes_by_provider,
        std::collections::BTreeMap::from([("claude".to_string(), 1), ("codex".to_string(), 1)]),
        "two lanes flapping once must not read as one lane flapping twice"
    );
}

/// A provider that never flapped is absent, not present with a zero.
///
/// The control. Without it a map that counted every provider it ever ticked --
/// which is a plausible way to get this wrong, since the transition site sees
/// every unit -- would satisfy both tests above.
#[tokio::test]
async fn a_provider_that_never_flapped_is_not_named() {
    let registry = Registry::new(vec![
        Box::new(ScriptedProvider {
            name: "codex",
            script: Mutex::new(vec![Ok(()), Err(FetchError::Upstream("503".into()))].into()),
        }),
        Box::new(ScriptedProvider {
            name: "claude",
            script: Mutex::new(vec![Ok(()), Ok(())].into()),
        }),
    ]);
    tick(&registry).await;
    force_due(&registry, "codex");
    force_due(&registry, "claude");
    tick(&registry).await;

    let health = registry.health();
    assert_eq!(health.stale_episodes, 1);
    assert_eq!(
        health.stale_episodes_by_provider,
        std::collections::BTreeMap::from([("codex".to_string(), 1)]),
        "a healthy lane must not appear merely because it was polled"
    );
}

/// A lane that went `credential_unusable` recovers on the next successful fetch.
///
/// FILED AS A BUG AGAINST THIS MODULE (insula#8): after a vault re-seal replaced
/// a live Anthropic record, the claude lane kept publishing `credential unusable`
/// for over an hour and recovered only on `ck module restart`. The reporter's
/// inference was that unusable lanes are dropped from the probe cycle with no
/// clearing edge.
///
/// That inference is falsifiable here, and this test is the falsification: the
/// non-transient backoff is a flat 300s with no terminal state, so the lane is
/// re-probed indefinitely, and a success clears the entry with no restart
/// involved. If this passes, the latch is not in the refresher and the search
/// belongs upstream of it -- which is a materially different bug report to send
/// back than "we will add a retry".
///
/// Written because the recovery direction had NO test at all. Every existing
/// assertion about this class checks that the failure DEGRADES; nothing checked
/// that the degradation LIFTS. That asymmetry is the grant-audit shape one level
/// down: a refusal is visibly an outcome so someone tests it, while the
/// un-refusal produces no symptom to write a test about.
#[tokio::test]
async fn a_credential_unusable_lane_recovers_without_a_restart() {
    let registry = scripted(
        "codex",
        vec![
            Ok(()),
            Err(FetchError::CredentialUnusable(
                "credential requires authentication".into(),
            )),
            Ok(()),
        ],
    );

    tick(&registry).await;
    let healthy = registry.get_usage(Some("codex")).await;
    assert!(healthy[0].usage.is_some(), "the lane starts healthy");

    force_due(&registry, "codex");
    tick(&registry).await;
    let broken = registry.get_usage(Some("codex")).await;
    assert_eq!(
        broken[0].error_class.as_deref(),
        Some("credential_unusable"),
        "the re-seal window: the vault refuses and the lane degrades"
    );
    assert!(broken[0].usage.is_none(), "a degraded lane serves no usage");

    // The credential is replaced underneath. Nothing restarts; the lane simply
    // becomes due again and the next fetch succeeds.
    force_due(&registry, "codex");
    tick(&registry).await;
    let recovered = registry.get_usage(Some("codex")).await;
    assert!(
        recovered[0].usage.is_some(),
        "a replaced credential must lift the degradation on the next successful \
         fetch, with no restart: got error {:?}",
        recovered[0].error
    );
    assert_eq!(
        recovered[0].error_class, None,
        "a recovered lane must publish no error class"
    );
    assert_eq!(
        registry.health().degraded.len(),
        0,
        "health must stop naming a recovered provider as degraded"
    );
}

/// A non-transient failure does not increment the counter at all.
#[tokio::test]
async fn a_non_transient_failure_does_not_count_an_episode() {
    let registry = scripted(
        "codex",
        vec![Ok(()), Err(FetchError::Unauthorized("401".into()))],
    );
    tick(&registry).await;
    force_due(&registry, "codex");
    tick(&registry).await;

    assert_eq!(
        registry.health().stale,
        0,
        "the slot degraded, not stale-served"
    );
    assert_eq!(registry.health().stale_episodes, 0);
}

/// A stale episode records WHICH account failed and HOW, not just that one did.
///
/// The counters answer "whether" and could never answer "why": `stale: { since,
/// class }` is published only WHILE an entry is stale-serving, and nothing is
/// logged on that path, so once a run ends the reason is gone. Measured on this
/// host before adding it: eighteen episodes on one provider, and the only way to
/// learn the class was to poll `usage.get` for three minutes hoping to catch a
/// window.
///
/// Both fields are asserted because they fail differently. A missing CLASS leaves
/// an operator unable to tell a 429 from a transport error, which want different
/// responses. A missing ACCOUNT leaves them unable to tell one failing credential
/// from a provider-wide problem -- and on this host that distinction was the whole
/// diagnosis: two of four claude accounts stale while the other two polled
/// normally ruled out the endpoint, the network and the vault connection in one
/// reading.
#[tokio::test]
async fn a_stale_episode_records_the_account_and_the_class() {
    let registry = scripted(
        "codex",
        vec![
            Ok(()),
            Err(FetchError::Upstream("503 from upstream".into())),
        ],
    );
    tick(&registry).await;
    force_due(&registry, "codex");
    tick(&registry).await;

    let health = registry.health();
    assert_eq!(
        health.stale_episodes, 1,
        "precondition: one episode occurred"
    );

    let episode = health
        .last_stale_episode
        .as_ref()
        .expect("an episode occurred, so its detail must be recorded");
    assert_eq!(episode.provider, "codex");
    assert_eq!(
        episode.class,
        Some("upstream_failed"),
        "the class must name the failure that CAUSED the transition, not the \
         success still being served: got {:?}",
        episode.class
    );

    // THE CLASS IS COARSE BY DESIGN and the message is what separates its
    // members. `upstream_failed` covers a 429, a 5xx and a dropped connection,
    // which want different responses from an operator -- and a stale-serving
    // entry publishes no error of its own, so this record is the only place the
    // difference survives the episode.
    let message = episode
        .message
        .as_deref()
        .expect("a failure that caused a transition said something");
    assert!(
        message.contains("503 from upstream"),
        "the message must carry the upstream's own words, not a restatement of \
         the class: got {message:?}"
    );
}

/// The conservation identity still holds with the counter non-zero, so nobody
/// later folds it into the sum.
///
/// The identity consumers assert is `fresh + stale + pending + degraded +
/// unconfigured + withoutHandles == providersTotal`. `staleEpisodes` records
/// events over time rather than current provider membership, so it must not be
/// included in that sum -- this test pins that boundary while the counter is
/// non-zero, so a future change that folds it in reddens here.
#[tokio::test]
async fn conservation_identity_holds_with_stale_episodes_nonzero() {
    let registry = scripted(
        "codex",
        vec![Ok(()), Err(FetchError::Upstream("503".into()))],
    );
    tick(&registry).await;
    force_due(&registry, "codex");
    tick(&registry).await;

    let health = registry.health();
    assert_eq!(
        health.stale_episodes, 1,
        "precondition: the counter is non-zero"
    );
    assert_eq!(
        health.fresh
            + health.stale
            + health.pending
            + health.degraded.len()
            + health.unconfigured.len()
            + health.without_handles.len(),
        health.providers_total,
        "staleEpisodes is an event counter, not a population member, so it must \
         not participate in the conservation identity"
    );
}

#[test]
fn poisoned_store_reports_failing() {
    let registry = registry(&[("codex", false, true), ("cursor", true, true)]);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = registry.store.lock().unwrap();
        panic!("poison the slot store mutex");
    }));
    assert!(registry.health().is_failing());
}

#[test]
fn stalled_refresher_reports_degraded() {
    let registry = registry(&[("codex", false, true)]);
    registry
        .store
        .lock()
        .unwrap()
        .mark_tick(Instant::now() - STALL_HORIZON - Duration::from_secs(1));
    assert!(registry.health().is_degraded());
}

struct PanicProvider;

#[async_trait]
impl UsageProvider for PanicProvider {
    fn name(&self) -> &str {
        "boom"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        panic!("provider blew up mid-fetch");
    }
}

#[tokio::test]
async fn panicking_provider_is_contained_and_other_provider_resolves() {
    let registry = Registry::new(vec![
        Box::new(PanicProvider),
        Box::new(StubProvider {
            name: "codex",
            cookie: false,
            ok: true,
        }),
    ]);
    tick(&registry).await;

    let usage = registry.get_usage(None).await;
    assert!(usage
        .iter()
        .find(|entry| entry.provider == "boom")
        .expect("the panicking provider still produces an entry")
        .error
        .is_some());
    assert!(usage
        .iter()
        .find(|entry| entry.provider == "codex")
        .unwrap()
        .error
        .is_none());
}

/// A panic is this module's defect, and the published entry must say so.
///
/// Reporting it as a decode failure would state that the upstream sent a
/// payload we could not parse, sending anyone who acts on it to the provider's
/// API rather than to this codebase.
///
/// Separate from the containment test above even though the setup is
/// identical. That test is named for containment, so a later pass narrowing it
/// to its stated subject would delete this assertion without anything looking
/// wrong -- and an audit listing test names would report attribution as
/// untested while a mutation run reported it as covered.
#[tokio::test]
async fn a_contained_panic_is_attributed_to_this_module_not_the_upstream() {
    let registry = Registry::new(vec![Box::new(PanicProvider)]);
    tick(&registry).await;

    let usage = registry.get_usage(None).await;
    let text = usage[0]
        .error
        .as_deref()
        .expect("a contained panic still publishes an entry");
    assert!(
        text.starts_with("internal error:"),
        "panic attributed as {text:?}"
    );
    // Not vacuous: it is the panic being described, not some other failure that
    // happens to carry the same prefix.
    assert!(text.contains("panicked"), "unexpected: {text:?}");
}

#[tokio::test]
async fn cancelled_tick_leaves_slots_pending_without_hanging() {
    let registry = Registry::new(vec![Box::new(BlockingProvider {
        name: "codex",
        started: Arc::new(Notify::new()),
        gate: Arc::new(Notify::new()),
    })]);
    let cancel = CancellationToken::new();
    cancel.cancel();
    tokio::time::timeout(Duration::from_millis(200), registry.refresh_tick(&cancel))
        .await
        .expect("cancelled turn did not return promptly");
    assert!(registry.get_usage(None).await.is_empty());
    assert_eq!(
        slot(&registry, "codex", "implicit-local").status,
        SlotStatus::Pending
    );
}

struct OuterTimeoutSwapProvider {
    calls: AtomicUsize,
    current_account: Arc<Mutex<&'static str>>,
}

#[async_trait]
impl UsageProvider for OuterTimeoutSwapProvider {
    fn name(&self) -> &str {
        "outer-timeout"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if call == 0 {
            FetchAttempt::success(observed(Some("A")), "test", Usage::default())
        } else {
            *self.current_account.lock().unwrap() = "B";
            std::future::pending::<()>().await;
            unreachable!("the scheduler deadline must terminate this attempt")
        }
    }
}

/// A fetch that outruns the scheduler deadline is reported as an upstream
/// failure, and that attribution is load-bearing rather than cosmetic: it is
/// the only transient class among the three synthetic failures, so a slow
/// provider keeps serving its last healthy window instead of losing it.
///
/// Calling this our own defect -- as a panic correctly is -- would make it
/// non-transient, and a provider that merely answered slowly would have its
/// cached window replaced by a degraded entry.
#[tokio::test]
async fn a_deadline_overrun_is_attributed_to_the_upstream_and_stays_transient() {
    let registry = Registry::new(vec![Box::new(BlockingProvider {
        name: "codex",
        started: Arc::new(Notify::new()),
        gate: Arc::new(Notify::new()),
    })]);

    registry
        .refresh_tick_with_deadline(&CancellationToken::new(), Duration::from_millis(20))
        .await;

    let entry = &registry.get_usage(None).await[0];
    let text = entry
        .error
        .as_deref()
        .expect("the overrun degrades the slot");
    assert!(
        text.starts_with("upstream error:"),
        "deadline overrun attributed as {text:?}"
    );
    // Not vacuous: it is the overrun being described, not some other failure.
    assert!(text.contains("deadline"), "unexpected: {text:?}");

    // The consequence the attribution buys, asserted rather than implied.
    assert_eq!(
        crate::refresh::classify(&crate::provider::FetchError::Upstream(String::new())),
        crate::refresh::FetchClass::Transient,
    );
}

#[tokio::test]
async fn outer_timeout_after_credential_swap_fails_closed() {
    let current_account = Arc::new(Mutex::new("A"));
    let provider = OuterTimeoutSwapProvider {
        calls: AtomicUsize::new(0),
        current_account: Arc::clone(&current_account),
    };
    let registry = Registry::new(vec![Box::new(provider)]);
    tick(&registry).await;
    assert_eq!(
        registry.get_usage(None).await[0].account.as_deref(),
        Some("A")
    );

    force_due(&registry, "outer-timeout");
    registry
        .refresh_tick_with_deadline(&CancellationToken::new(), Duration::from_millis(20))
        .await;

    assert_eq!(*current_account.lock().unwrap(), "B");
    // The old account's USAGE is gone from the wire. The array is not EMPTY: the
    // failure publishes one unlabeled verdict, because an absent entry means "not
    // fetched yet" to a consumer following the contract, and this credential was
    // reached and found unusable (insula#8).
    let published = registry.get_usage(None).await;
    assert_eq!(published.len(), 1, "one unlabeled verdict, not silence");
    assert!(
        published[0].usage.is_none(),
        "no window crosses the identity"
    );
    assert!(published[0].account.is_none(), "and it attributes nothing");
    assert!(published[0].error.is_some(), "the failure is stated");
    let slot = slot(&registry, "outer-timeout", "implicit-local");
    assert!(slot.label_in_flux);
    assert!(slot.entry.as_ref().is_some_and(|e| e.usage.is_none()));
    assert!(slot.last_success_at.is_none());
    assert_eq!(slot.retry_count, 1);
}

struct PanickingNameProvider;

#[async_trait]
impl UsageProvider for PanickingNameProvider {
    fn name(&self) -> &str {
        panic!("provider name lookup panicked")
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        FetchAttempt::success(None, "test", Usage::default())
    }
}

#[tokio::test]
async fn panicking_provider_name_is_contained_at_registration() {
    let registry = Registry::new(vec![Box::new(PanickingNameProvider)]);
    assert_eq!(registry.provider_names(), vec!["invalid-provider-0"]);

    tick(&registry).await;

    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0].provider, "invalid-provider-0");
}

struct DropBomb;

impl Drop for DropBomb {
    fn drop(&mut self) {
        panic!("provider future panicked while being dropped")
    }
}

struct DropPanicProvider {
    started: Arc<Notify>,
}

#[async_trait]
impl UsageProvider for DropPanicProvider {
    fn name(&self) -> &str {
        "drop-panic"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let _bomb = DropBomb;
        self.started.notify_one();
        std::future::pending::<()>().await;
        unreachable!("cancellation must terminate this attempt")
    }
}

#[tokio::test]
async fn cancellation_contains_a_provider_future_drop_panic() {
    let started = Arc::new(Notify::new());
    let registry = Arc::new(Registry::new(vec![Box::new(DropPanicProvider {
        started: Arc::clone(&started),
    })]));
    let cancel = CancellationToken::new();
    let running = {
        let registry = Arc::clone(&registry);
        let cancel = cancel.clone();
        tokio::spawn(async move { registry.refresh_tick(&cancel).await })
    };
    started.notified().await;
    cancel.cancel();

    running
        .await
        .expect("provider teardown panic escaped the supervised task");
    assert_eq!(
        slot(&registry, "drop-panic", "implicit-local").status,
        SlotStatus::Pending
    );
}

struct CursorProvider {
    name: String,
    handles: usize,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl UsageProvider for CursorProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok((0..self.handles)
            .map(|index| handle(&format!("H{index}")))
            .collect())
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        self.calls.fetch_add(1, Ordering::SeqCst);
        FetchAttempt::success(None, "test", Usage::default())
    }
}

/// Every registered provider lands in exactly one health bucket, including one
/// whose first fetch has not run yet.
///
/// Consumers are told to assert `fresh + stale + pending + degraded +
/// unconfigured + withoutHandles == providersTotal` and alert on an imbalance,
/// so a state that breaks it without anything being wrong is worse than no
/// invariant at all: it fires after every restart and trains the reader to
/// ignore the alert.
///
/// The unbucketed state is ordinary rather than exotic. The refresher admits a
/// bounded number of fetch units per turn, so any registry with more units than
/// that cap has providers still queued after the first tick -- which is when the
/// documented precondition (`lastTickAgeSecs` is set) says the identity holds.
#[tokio::test]
async fn every_provider_lands_in_exactly_one_health_bucket() {
    let provider_count = refresh::CONCURRENCY_CAP + 1;
    let calls: Vec<_> = (0..provider_count)
        .map(|_| Arc::new(AtomicUsize::new(0)))
        .collect();
    // The providers before the cap take two handles each, so the cap is spent
    // before the last provider is reached and its slots stay Pending.
    let providers: Vec<Box<dyn UsageProvider>> = (0..provider_count)
        .map(|index| {
            Box::new(CursorProvider {
                name: format!("provider-{index:02}"),
                handles: if index < refresh::CONCURRENCY_CAP {
                    2
                } else {
                    1
                },
                calls: Arc::clone(&calls[index]),
            }) as Box<dyn UsageProvider>
        })
        .collect();
    let registry = Registry::new(providers);

    tick(&registry).await;

    let health = registry.health();
    // The precondition consumers gate on: the identity is only claimed once the
    // refresher has ticked.
    assert!(health.last_tick_age.is_some());

    // Not vacuous: this is the state that breaks the identity when Pending has
    // no bucket. Without it the assertion below would pass on any all-fresh run.
    assert_eq!(
        calls[provider_count - 1].load(Ordering::SeqCst),
        0,
        "the last provider must not have been fetched yet"
    );
    assert_eq!(health.pending, 1, "the unfetched provider is pending");

    assert_eq!(
        health.fresh
            + health.stale
            + health.pending
            + health.degraded.len()
            + health.unconfigured.len()
            + health.without_handles.len(),
        health.providers_total,
        "buckets: fresh {} stale {} pending {} degraded {:?} unconfigured {:?} withoutHandles {:?} total {}",
        health.fresh,
        health.stale,
        health.pending,
        health.degraded,
        health.unconfigured,
        health.without_handles,
        health.providers_total
    );

    // And it still balances once everything has been fetched, so the fix is not
    // simply moving the imbalance to a later turn.
    tick(&registry).await;
    let health = registry.health();
    assert_eq!(health.pending, 0);
    assert_eq!(
        health.fresh
            + health.stale
            + health.pending
            + health.degraded.len()
            + health.unconfigured.len()
            + health.without_handles.len(),
        health.providers_total
    );
}

#[tokio::test]
async fn persisted_round_robin_cursor_admits_provider_after_the_first_cap() {
    let provider_count = refresh::CONCURRENCY_CAP + 1;
    let calls: Vec<_> = (0..provider_count)
        .map(|_| Arc::new(AtomicUsize::new(0)))
        .collect();
    let providers: Vec<Box<dyn UsageProvider>> = (0..provider_count)
        .map(|index| {
            Box::new(CursorProvider {
                name: format!("provider-{index:02}"),
                handles: if index < refresh::CONCURRENCY_CAP {
                    2
                } else {
                    1
                },
                calls: Arc::clone(&calls[index]),
            }) as Box<dyn UsageProvider>
        })
        .collect();
    let registry = Registry::new(providers);

    tick(&registry).await;
    assert_eq!(calls[provider_count - 1].load(Ordering::SeqCst), 0);
    tick(&registry).await;

    assert_eq!(calls[provider_count - 1].load(Ordering::SeqCst), 1);
}

struct OverlappingAttemptProvider {
    calls: Arc<AtomicUsize>,
    old_started: Arc<Notify>,
    old_gate: Arc<Notify>,
}

#[async_trait]
impl UsageProvider for OverlappingAttemptProvider {
    fn name(&self) -> &str {
        "overlap"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if call == 0 {
            self.old_started.notify_one();
            self.old_gate.notified().await;
            FetchAttempt::success(observed(Some("A")), "test", Usage::default())
        } else {
            FetchAttempt::success(observed(Some("B")), "test", Usage::default())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn overlapping_tick_does_not_start_or_wait_for_an_already_running_key() {
    let old_started = Arc::new(Notify::new());
    let old_gate = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let registry = Arc::new(Registry::new(vec![Box::new(OverlappingAttemptProvider {
        calls: Arc::clone(&calls),
        old_started: Arc::clone(&old_started),
        old_gate: Arc::clone(&old_gate),
    })]));

    let old_tick = {
        let registry = Arc::clone(&registry);
        tokio::spawn(async move { registry.refresh_tick(&CancellationToken::new()).await })
    };
    old_started.notified().await;
    let incarnation = slot(&registry, "overlap", "implicit-local").incarnation;

    tokio::time::timeout(Duration::from_secs(1), tick(&registry))
        .await
        .expect("a tick only waits for requests that it started");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(registry.get_usage(None).await.is_empty());
    assert_eq!(
        slot(&registry, "overlap", "implicit-local").incarnation,
        incarnation
    );

    old_gate.notify_one();
    old_tick.await.unwrap();
    assert_eq!(
        registry.get_usage(None).await[0].account.as_deref(),
        Some("A")
    );
}

#[test]
fn unobserved_success_cannot_close_label_flux() {
    let now = Instant::now();
    let cold = ProviderSlot::due_now(now, Incarnation::from_counter(1));
    let account_a = next_slot_after_attempt(
        &cold,
        "flux",
        FetchAttempt::success(observed(Some("A")), "test", Usage::default()),
        now,
        now,
    );
    let account_b_failed = next_slot_after_attempt(
        &account_a,
        "flux",
        FetchAttempt::failure(
            observed(Some("B")),
            Some("test".into()),
            FetchError::Upstream("timeout".into()),
        ),
        now,
        now,
    );
    assert!(account_b_failed.label_in_flux);

    let unobserved_success = next_slot_after_attempt(
        &account_b_failed,
        "flux",
        FetchAttempt::success(None, "test", Usage::default()),
        now,
        now,
    );
    assert!(unobserved_success.label_in_flux);
    assert!(unobserved_success.entry.is_none());

    let observed_success = next_slot_after_attempt(
        &unobserved_success,
        "flux",
        FetchAttempt::success(observed(Some("B")), "test", Usage::default()),
        now,
        now,
    );
    assert!(!observed_success.label_in_flux);
    assert_eq!(observed_success.account_id(), Some("B"));
}

struct DuplicateAccountProvider;

#[async_trait]
impl UsageProvider for DuplicateAccountProvider {
    fn name(&self) -> &str {
        "duplicate"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![handle("A-degraded"), handle("B-fresh")])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle.stable_id() == "A-degraded" {
            FetchAttempt::failure(
                observed(Some("shared-account")),
                None,
                FetchError::NoSession("logged out".into()),
            )
        } else {
            FetchAttempt::success(observed(Some("shared-account")), "test", Usage::default())
        }
    }
}

#[tokio::test]
async fn duplicate_account_prefers_fresh_handle_over_earlier_degraded_handle() {
    let registry = Registry::new(vec![Box::new(DuplicateAccountProvider)]);
    tick(&registry).await;

    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0].account.as_deref(), Some("shared-account"));
    assert!(usage[0].error.is_none());
    assert!(usage[0].usage.is_some());
}

#[test]
fn adapter_distinguishes_absent_label_from_unavailable_observation() {
    let attempt = FetchAttempt::from_provider_usage(Ok(ProviderUsage::healthy(
        "unlabeled",
        None,
        "test",
        Usage::default(),
    )));
    assert!(attempt.observed.is_some());
    assert_eq!(attempt.observed.unwrap().account_id, None);
}

static RESET_TEMP_ID: AtomicUsize = AtomicUsize::new(0);

#[tokio::test]
async fn saved_reset_real_codex_registry_works_disarmed_and_rechecks_account_identity() {
    use crate::codex_resets::SavedResetError;
    let temp = ResetTempDir::new("manual-registry");
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = spawn_walled_usage_server(listener, 2);
    let home = temp.dir.join("codex-home");
    std::fs::create_dir_all(&home).unwrap();
    write_owner_only_test_file(
        &home.join("auth.json"),
        br#"{"tokens":{"access_token":"local-token","account_id":"shared-account"}}"#,
    );
    write_owner_only_test_file(
        &home.join("config.toml"),
        format!(
            "chatgpt_base_url = {:?}\n",
            format!("http://{address}/backend-api")
        )
        .as_bytes(),
    );
    let loader = VaultHandleLoader::default();
    loader.install_rows_for_test(&[("chatgpt:openai", "oauth")]);
    let source = Arc::new(SameAccountVaultSource {
        gets: AtomicUsize::new(0),
        account_id: "shared-account",
        token: b"vault-token",
    });
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Outcome(
        ConsumeOutcome::Reset,
    )));
    let coordinator = Arc::new(ResetCoordinator::new(temp.journal()).unwrap());
    let provider = crate::codex::CodexProvider::new_for_test(
        crate::config::CodexConfig {
            auto_use_resets: 0,
            ..crate::config::CodexConfig::default()
        },
        Some(source),
        transport.clone(),
        coordinator,
        loader,
        home.clone(),
    )
    .with_vault_base_for_test(format!("http://{address}/backend-api"));
    let registry = Registry::new(vec![Box::new(provider)]);
    tick(&registry).await;
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("both credential lanes must be read")
        .unwrap();
    assert_eq!(registry.get_usage(Some("codex")).await.len(), 1);
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "automatic spending is disabled"
    );
    // A press goes to the sign-in with the newest reading. Make that the local
    // login, whose account changes below.
    {
        let mut store = registry.store.lock().unwrap();
        let key = SlotKey::new("codex", CredentialHandle::implicit());
        let mut slot = store.get(&key).unwrap().clone();
        slot.last_success_wall = Some(chrono::Utc::now());
        assert!(store.publish_if_current(&key, slot.incarnation, slot.attempt_sequence, slot));
    }
    let first = registry
        .use_saved_reset("codex", "shared-account", None, "phone-request-0001", None)
        .await
        .unwrap();
    assert_eq!(first.0, ConsumeOutcome::Reset);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
    assert_eq!(
        *transport.consume_accounts.lock().unwrap(),
        vec!["shared-account".to_owned()]
    );
    {
        let store = registry.store.lock().unwrap();
        for handle in [
            CredentialHandle::implicit(),
            CredentialHandle::scoped("chatgpt:openai", "oauth"),
        ] {
            assert!(
                store
                    .get(&SlotKey::new("codex", handle))
                    .unwrap()
                    .next_due_at
                    <= Instant::now(),
                "every lane for the redeemed account must be due"
            );
        }
    }
    write_owner_only_test_file(
        &home.join("auth.json"),
        br#"{"tokens":{"access_token":"replacement-token","account_id":"rotated-account"}}"#,
    );
    // A stale row must not authorize a replacement identity. The vault's sign-in
    // still has the account, so the app has to keep the request.
    let kept = registry
        .use_saved_reset("codex", "shared-account", None, "phone-request-0002", None)
        .await;
    assert!(
        matches!(kept, Err(SavedResetError::ProviderUnavailable(_))),
        "{kept:?}"
    );
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
    // Without the vault's sign-in, nobody here has the account any more.
    {
        let local = [CredentialHandle::implicit()];
        let listing = crate::store::AuthoritativeHandles::new([("codex", local.as_slice())]);
        let mut store = registry.store.lock().unwrap();
        store.reconcile_batch(&listing, Instant::now());
    }
    assert_eq!(
        registry
            .use_saved_reset("codex", "shared-account", None, "phone-request-0002", None)
            .await,
        Err(SavedResetError::UnknownAccount)
    );
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
    // A completed retry is a journal read, even when the credential has rotated.
    assert_eq!(
        registry
            .use_saved_reset("codex", "shared-account", None, "phone-request-0001", None)
            .await,
        Ok(first)
    );
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
}

/// A scratch directory under the OS temp root that removes itself when dropped.
///
/// Shared by the unit tests across this crate (hence `pub(crate)`) so every
/// scratch-directory helper cleans up the same way instead of each keeping its
/// own copy. A test that forgets to remove its directory leaves one behind per
/// run in the temp root the whole host shares, and those accumulate.
///
/// The directory is KEPT when the dropping thread is panicking: a failed test's
/// files are the evidence for why it failed, and the directory name (prefix,
/// label, pid, sequence number) says which test left it.
pub(crate) struct ResetTempDir {
    pub(crate) dir: std::path::PathBuf,
}

impl ResetTempDir {
    fn new(label: &str) -> Self {
        Self::with_prefix("ck-quota-reset", label)
    }

    /// Create `<temp root>/<prefix>-<label>-<pid>-<sequence>`. The sequence
    /// number is unique within the process, so two tests passing the same label
    /// never share a directory.
    pub(crate) fn with_prefix(prefix: &str, label: &str) -> Self {
        let id = RESET_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("{prefix}-{label}-{}-{id}", std::process::id()));
        // A leftover from a crashed earlier run with the same pid would
        // otherwise leak its files into this test.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.dir
    }

    fn journal(&self) -> RedemptionJournal {
        RedemptionJournal::new(self.dir.join("redemptions.json"))
    }
}

impl Drop for ResetTempDir {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "keeping scratch directory of a failed test: {}",
                self.dir.display()
            );
            return;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn reset_now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 7, 14, 12, 0, 0)
        .single()
        .unwrap()
}

fn reset_request(bearer: &str) -> ResetRequest {
    ResetRequest {
        base_url: "https://example.invalid/backend-api".to_string(),
        bearer: bearer.to_string(),
        account_id: "acct-reset".to_string(),
        auth_failure: None,
    }
}

fn reset_facts(percent: f64, at_wall: bool) -> UsageFacts {
    UsageFacts {
        raw_percents: vec![percent],
        any_used_floor: percent >= 1.0,
        at_wall,
        wall_clear: !at_wall,
        limit_window_without_reset: false,
        wall_lifts_at: None,
    }
}

fn reset_tick_input(now: chrono::DateTime<Utc>, facts: UsageFacts) -> ResetTickInput {
    ResetTickInput {
        armed: true,
        now,
        earliest_expiry: Some(now + chrono::Duration::minutes(5)),
        credit_id: None,
        credits: crate::codex_resets::CreditsSnapshot {
            available: Vec::new(),
            reported_available_count: 0,
            available_expiries: Vec::new(),
        },
        auto_use_resets_secs: 10 * 60,
        account_wall_min_reset_secs: 0,
        account_wall_redemption_lift: None,
        facts,
        elapsed_since_attempt_start: Duration::from_secs(1),
    }
}

fn reset_test_stderr(test: &str, child_marker: &str) -> String {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("tests::{test}"), "--nocapture"])
        .env(child_marker, "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    stderr
}

#[derive(Clone, Copy)]
enum MockConsumeBehavior {
    Outcome(ConsumeOutcome),
    Error,
    Status(u16),
    Hang,
    Block(ConsumeOutcome),
}

struct MockResetTransport {
    behavior: MockConsumeBehavior,
    gets: AtomicUsize,
    posts: AtomicUsize,
    consume_accounts: Mutex<Vec<String>>,
    reservation_visible: AtomicBool,
    journal_path: Option<std::path::PathBuf>,
    credits_error: bool,
    no_credits: bool,
    account_credits: HashMap<String, CreditsHttpResponse>,
    started: Semaphore,
    release: Semaphore,
}

impl MockResetTransport {
    fn new(behavior: MockConsumeBehavior) -> Self {
        Self {
            behavior,
            gets: AtomicUsize::new(0),
            posts: AtomicUsize::new(0),
            consume_accounts: Mutex::new(Vec::new()),
            reservation_visible: AtomicBool::new(false),
            journal_path: None,
            credits_error: false,
            no_credits: false,
            account_credits: HashMap::new(),
            started: Semaphore::new(0),
            release: Semaphore::new(0),
        }
    }

    fn with_journal(mut self, journal: &RedemptionJournal) -> Self {
        self.journal_path = Some(journal.path().to_path_buf());
        self
    }

    fn credits_failure(mut self) -> Self {
        self.credits_error = true;
        self
    }

    /// Answer the credits endpoint the way a spent account does: a successful
    /// call carrying an empty list. NOT an error -- the distinction is the whole
    /// point, because a failed credits call and an account with none left take
    /// different paths and only one of them may relax.
    fn no_credits(mut self) -> Self {
        self.no_credits = true;
        self
    }

    fn with_account_credits(mut self, account_id: &str, body: Vec<u8>) -> Self {
        self.account_credits.insert(
            account_id.to_string(),
            CreditsHttpResponse {
                body,
                date_header: None,
            },
        );
        self
    }

    fn body(outcome: ConsumeOutcome) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "code": outcome.as_code(),
            "windows_reset": ["primary"]
        }))
        .unwrap()
    }
}

#[async_trait]
impl ResetTransport for MockResetTransport {
    async fn fetch_credits(
        &self,
        request: &ResetRequest,
    ) -> Result<CreditsHttpResponse, FetchError> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        if let Some(response) = self.account_credits.get(&request.account_id) {
            return Ok(CreditsHttpResponse {
                body: response.body.clone(),
                date_header: response.date_header.clone(),
            });
        }
        if self.credits_error {
            return Err(FetchError::Upstream("mock credits failure".into()));
        }
        if self.no_credits {
            return Ok(CreditsHttpResponse {
                body: br#"{"credits": [], "available_count": 0}"#.to_vec(),
                date_header: Some("Tue, 14 Jul 2026 12:00:00 +0000".to_string()),
            });
        }
        Ok(CreditsHttpResponse {
            body: br#"{
                "credits": [{
                    "id": "credit-1",
                    "status": "available",
                    "expires_at": "2026-07-15T12:00:00Z"
                }],
                "available_count": 1
            }"#
            .to_vec(),
            date_header: Some("Tue, 14 Jul 2026 12:00:00 +0000".to_string()),
        })
    }

    async fn consume(
        &self,
        request: &ResetRequest,
        redeem_request_id: &str,
        _credit_id: Option<&str>,
    ) -> Result<Vec<u8>, FetchError> {
        if let Some(path) = &self.journal_path {
            let records: Vec<crate::codex_resets::RedemptionRecord> =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            self.reservation_visible.store(
                records.iter().any(|record| {
                    record.redeem_request_id == redeem_request_id
                        && record.status == crate::codex_resets::JournalStatus::Pending
                        && record.last_attempt_at.is_some()
                        && record.attempt_count == 1
                }),
                Ordering::SeqCst,
            );
        }
        self.posts.fetch_add(1, Ordering::SeqCst);
        self.consume_accounts
            .lock()
            .unwrap()
            .push(request.account_id.clone());
        self.started.add_permits(1);
        match self.behavior {
            MockConsumeBehavior::Outcome(outcome) => Ok(Self::body(outcome)),
            MockConsumeBehavior::Error => Err(FetchError::Upstream("mock HTTP 503".into())),
            MockConsumeBehavior::Status(status) => {
                Err(FetchError::ProviderStatus(status, String::new()))
            }
            MockConsumeBehavior::Hang => {
                std::future::pending::<Result<Vec<u8>, FetchError>>().await
            }
            MockConsumeBehavior::Block(outcome) => {
                let permit = self.release.acquire().await.unwrap();
                permit.forget();
                Ok(Self::body(outcome))
            }
        }
    }
}

#[derive(Default)]
struct MockReportingCredentialSource {
    reports: Mutex<Vec<(u16, u64)>>,
}

#[async_trait]
impl CredentialSource for MockReportingCredentialSource {
    async fn get_scoped(
        &self,
        _credential_id: &str,
        _min_ttl_ms: u64,
    ) -> Result<VaultCredential, VaultGetError> {
        Err(VaultGetError::Permanent)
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

fn reporting_reset_request(
    source: Arc<MockReportingCredentialSource>,
    secret: &str,
) -> ResetRequest {
    let source: Arc<dyn CredentialSource> = source;
    ResetRequest {
        base_url: "https://example.invalid/backend-api".to_string(),
        bearer: secret.to_string(),
        account_id: "acct-reset".to_string(),
        auth_failure: Some(AuthFailureContext {
            source,
            handle: CredentialHandle::scoped("chatgpt:openai", "oauth"),
            record_version: 31,
        }),
    }
}

/// A rejected vault credential must reach the credential store as a reportable
/// failure, and that depends on which error the HTTP layer produces.
///
/// The reporting gate matches only `ProviderStatus`, so a 401 mapped to
/// `Unauthorized` is dropped silently: the store is never told the credential
/// is dead, no re-login is prompted, and the account stays dark until someone
/// investigates by hand. Which mapping happens is decided by a dispatch inside
/// the transport, and every other test in this area hands the gate a
/// pre-built error, so none of them exercise that decision.
///
/// This drives a real request at a loopback server answering 401.
#[tokio::test]
async fn a_rejected_vault_credential_surfaces_as_a_reportable_status() {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = vec![0; 8 * 1024];
        let _ = stream.read(&mut buffer).await.unwrap();
        let body = r#"{"error":"invalid_token"}"#;
        let response = format!(
            "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });

    let source = Arc::new(MockReportingCredentialSource::default());
    let request = ResetRequest {
        base_url: format!("http://{address}/backend-api"),
        ..reporting_reset_request(Arc::clone(&source), "reset-bearer-secret")
    };

    let transport = ReqwestResetTransport::new(reqwest::Client::new());
    let error = transport
        .fetch_credits(&request)
        .await
        .expect_err("a 401 must fail");

    // The gate's own condition, asserted against what the transport actually
    // produced rather than against a value constructed here.
    assert!(
        matches!(error, FetchError::ProviderStatus(401, _)),
        "a rejected credential produced {error:?}, which the reporting gate drops"
    );

    // And the consequence: the store is told, with the version that was served.
    request.report_auth_failure(&error);
    tokio::task::yield_now().await;
    assert_eq!(*source.reports.lock().unwrap(), vec![(401, 31)]);

    server.await.unwrap();
}

#[tokio::test]
async fn credits_and_consume_auth_failures_report_served_version() {
    let source = Arc::new(MockReportingCredentialSource::default());
    let request = reporting_reset_request(Arc::clone(&source), "reset-bearer-secret");

    request.report_auth_failure(&FetchError::ProviderStatus(401, String::new()));
    tokio::task::yield_now().await;

    let temp = ResetTempDir::new("consume-auth-report");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Status(401));
    coordinator
        .process_tick(
            "acct-reset",
            reset_tick_input(reset_now(), reset_facts(100.0, true)),
            &transport,
            &request,
        )
        .await;
    tokio::task::yield_now().await;

    let mut reports = source.reports.lock().unwrap().clone();
    reports.sort_unstable();
    assert_eq!(reports, vec![(401, 31), (401, 31)]);
}

#[test]
fn reset_request_debug_redacts_bearer() {
    let source = Arc::new(MockReportingCredentialSource::default());
    let request = reporting_reset_request(source, "reset-debug-secret");
    let debug = format!("{request:?}");
    assert!(!debug.contains("reset-debug-secret"));
    assert!(debug.contains("redacted"));
}

struct SameAccountVaultSource {
    gets: AtomicUsize,
    account_id: &'static str,
    token: &'static [u8],
}

impl SameAccountVaultSource {
    fn serve(&self, min_ttl_ms: u64) -> Result<VaultCredential, VaultGetError> {
        assert_eq!(min_ttl_ms, 120_000);
        self.gets.fetch_add(1, Ordering::SeqCst);
        Ok(VaultCredential {
            person_id: None,
            payload: self.token.to_vec(),
            expires_at_ms: None,
            record_version: 8,
            account_id: Some(self.account_id.to_string()),
            email: None,
            org_name: None,
            project_id: None,
        })
    }
}

#[async_trait]
impl CredentialSource for SameAccountVaultSource {
    async fn get_scoped(
        &self,
        credential_id: &str,
        min_ttl_ms: u64,
    ) -> Result<VaultCredential, VaultGetError> {
        assert_eq!(credential_id, "chatgpt:openai");
        self.serve(min_ttl_ms)
    }
}

pub(crate) fn write_owner_only_test_file(path: &std::path::Path, body: &[u8]) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).unwrap();
    std::io::Write::write_all(&mut file, body).unwrap();
}

/// An account with no banked credits left publishes its REAL usage.
///
/// THE JOIN THAT WAS MISSING. `zero_or_expiring_now_credits_cannot_arm` proves
/// two things separately: that an empty credit list yields no usable expiry, and
/// that `reporting_eligible` refuses when handed `armed: false`. It passes that
/// `false` as a hand-written literal, so nothing connected the two -- no test
/// established that a spent account actually PRODUCES an unrelaxed reading. Both
/// halves were tested and the join was not.
///
/// FOUND FROM LIVE STATE, not by reading: both production Codex accounts ran out
/// of credits, and the wire showed `usedPercent 82.0` with `rawUsedPercent`
/// absent -- correct, and the first time that transition had ever been observed.
/// Before this test, forcing the trigger to select a credit anyway did not make
/// any test fail.
///
/// The consequence of losing this guard is the worst this module can produce: an
/// account at 82% publishing `usedPercent: 0` while holding nothing that could
/// reset it. Consumers pace on the effective number, so a router would send work
/// to an account that is nearly exhausted and cannot recover.
///
/// The window here is deliberately AT THE WALL (`limit_reached: true`, 100%),
/// which is the exhaustion backstop -- the arm most likely to fire. A fixture
/// below the wall would pass even with the guard deleted.
#[tokio::test]
async fn an_account_with_no_credits_left_publishes_its_real_usage() {
    let temp = ResetTempDir::new("no-credits-publishes-real-usage");
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let http_server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 16 * 1024];
        let size = stream.read(&mut request).await.unwrap();
        let _ = String::from_utf8_lossy(&request[..size]);
        let body = serde_json::json!({
            "rate_limit": {
                "limit_reached": true,
                "primary_window": {
                    "used_percent": 82.0,
                    "reset_at": 1_900_000_000_i64,
                    "limit_window_seconds": 604_800
                }
            }
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });

    let codex_home = temp.dir.join("codex-home");
    std::fs::create_dir_all(&codex_home).unwrap();
    write_owner_only_test_file(
        &codex_home.join("auth.json"),
        br#"{"tokens":{"access_token":"spent-account-token","account_id":"spent-account"}}"#,
    );
    write_owner_only_test_file(
        &codex_home.join("config.toml"),
        format!(
            "chatgpt_base_url = {:?}\n",
            format!("http://{address}/backend-api")
        )
        .as_bytes(),
    );

    let transport = Arc::new(
        MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset)).no_credits(),
    );
    let reset_transport: Arc<dyn ResetTransport> = transport.clone();
    let provider = crate::codex::CodexProvider::new_for_test(
        // Armed as aggressively as the config allows, so nothing here is
        // declining for want of configuration.
        crate::config::CodexConfig {
            auto_use_resets: 172_800,
            ..crate::config::CodexConfig::default()
        },
        None,
        reset_transport,
        Arc::new(ResetCoordinator::new(temp.journal()).unwrap()),
        VaultHandleLoader::default(),
        codex_home,
    );
    let registry = Registry::new(vec![Box::new(provider)]);

    tick(&registry).await;
    http_server.await.unwrap();

    let usage = registry.get_usage(Some("codex")).await;
    assert_eq!(usage.len(), 1, "the account still publishes");
    let window = usage[0]
        .usage
        .as_ref()
        .expect("a spent account still reports usage")
        .primary
        .as_ref()
        .expect("a primary window");

    assert_eq!(
        window.used_percent, 82.0,
        "an account with nothing left to spend must publish what it really used"
    );
    assert_eq!(
        window.raw_used_percent, None,
        "no relaxation happened, so there is no divergence to disclose"
    );
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "there is nothing to consume, so no redemption may be attempted"
    );
}

#[tokio::test]
async fn i9_real_codex_provider_two_units_same_account_send_one_consume_post() {
    let temp = ResetTempDir::new("real-provider-two-unit-one-post");
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let http_server = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 16 * 1024];
            let size = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..size]);
            assert!(request.lines().any(|line| {
                line.eq_ignore_ascii_case("chatgpt-account-id: real-provider-account")
            }));
            assert!(request.lines().any(|line| {
                line.eq_ignore_ascii_case("authorization: Bearer real-provider-local-token")
                    || line.eq_ignore_ascii_case("authorization: Bearer real-provider-vault-token")
            }));
            let body = serde_json::json!({
                "rate_limit": {
                    "limit_reached": true,
                    "primary_window": {
                        "used_percent": 100.0,
                        "reset_at": 1_900_000_000_i64,
                        "limit_window_seconds": 604_800
                    }
                }
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(), body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });

    let codex_home = temp.dir.join("codex-home");
    std::fs::create_dir_all(&codex_home).unwrap();
    write_owner_only_test_file(
        &codex_home.join("auth.json"),
        br#"{"tokens":{"access_token":"real-provider-local-token","account_id":"real-provider-account"}}"#,
    );
    write_owner_only_test_file(
        &codex_home.join("config.toml"),
        format!(
            "chatgpt_base_url = {:?}\n",
            format!("http://{address}/backend-api")
        )
        .as_bytes(),
    );
    let handle_loader = VaultHandleLoader::default();
    handle_loader.install_rows_for_test(&[("chatgpt:openai", "oauth")]);

    let source = Arc::new(SameAccountVaultSource {
        gets: AtomicUsize::new(0),
        account_id: "real-provider-account",
        token: b"real-provider-vault-token",
    });
    let credential_source: Arc<dyn CredentialSource> = source.clone();
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Outcome(
        ConsumeOutcome::Reset,
    )));
    let reset_transport: Arc<dyn ResetTransport> = transport.clone();
    let coordinator = Arc::new(ResetCoordinator::new(temp.journal()).unwrap());
    let provider = crate::codex::CodexProvider::new_for_test(
        crate::config::CodexConfig {
            auto_use_resets: 172_800,
            ..crate::config::CodexConfig::default()
        },
        Some(credential_source),
        reset_transport,
        coordinator,
        handle_loader,
        codex_home,
    )
    .with_vault_base_for_test(format!("http://{address}/backend-api"));
    let registry = Registry::new(vec![Box::new(provider)]);

    tick(&registry).await;
    assert_eq!(source.gets.load(Ordering::SeqCst), 1);
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        1,
        "same-account real Codex lanes must spend at most once"
    );
    // Move past the independent ten-minute provider floor, but stay inside the
    // thirty-minute account bound. A same-tick fixture alone cannot distinguish
    // the durable bound from the shorter floor that also prevents a second POST.
    age_journal(&temp.journal(), 11 * 60);
    force_due(&registry, "codex");
    tokio::time::timeout(Duration::from_secs(15), tick(&registry))
        .await
        .expect("the second real-provider refresh must finish");
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        1,
        "the thirty-minute bound must outlive the provider floor on real Codex lanes"
    );
    tokio::time::timeout(Duration::from_secs(10), http_server)
        .await
        .expect("expected two usage requests per refresh, one from each real Codex lane")
        .unwrap();
    assert_eq!(
        *transport.consume_accounts.lock().unwrap(),
        vec!["real-provider-account".to_string()]
    );
    let usage = registry.get_usage(Some("codex")).await;
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0].account.as_deref(), Some("real-provider-account"));
}

#[tokio::test]
async fn real_codex_zero_credit_sibling_headroom_prevents_exhaustion_consume() {
    for roomy_walled in [false, true] {
        let temp = ResetTempDir::new("real-provider-sibling-headroom");
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let http_server = tokio::spawn(async move {
            let mut walled_reads = 0;
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 16 * 1024];
                let size = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..size]);
                let is_walled = request
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case("chatgpt-account-id: walled"));
                let is_roomy = request
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case("chatgpt-account-id: roomy"));
                assert!(is_walled || is_roomy, "unexpected usage request: {request}");
                assert!(request.lines().any(|line| {
                    line.eq_ignore_ascii_case(if is_walled {
                        "authorization: Bearer walled-token"
                    } else {
                        "authorization: Bearer roomy-token"
                    })
                }));
                if is_walled {
                    walled_reads += 1;
                }
                // The first refresh records the sibling while the credit-holding
                // account is below its rate limit. On the second refresh that
                // account reaches its limit, and the coordinator already knows
                // the sibling's status regardless of request completion order.
                let at_wall = if is_walled {
                    walled_reads == 2
                } else {
                    roomy_walled
                };
                let body = serde_json::json!({
                    "rate_limit": {
                        "limit_reached": at_wall,
                        "primary_window": {
                            "used_percent": if at_wall { 100.0 } else { 44.0 },
                            "reset_at": 1_900_000_000_i64,
                            "limit_window_seconds": 604_800
                        }
                    }
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(), body
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });

        let codex_home = temp.dir.join("codex-home");
        std::fs::create_dir_all(&codex_home).unwrap();
        write_owner_only_test_file(
            &codex_home.join("auth.json"),
            br#"{"tokens":{"access_token":"walled-token","account_id":"walled"}}"#,
        );
        write_owner_only_test_file(
            &codex_home.join("config.toml"),
            format!(
                "chatgpt_base_url = {:?}\n",
                format!("http://{address}/backend-api")
            )
            .as_bytes(),
        );
        let handle_loader = VaultHandleLoader::default();
        handle_loader.install_rows_for_test(&[("chatgpt:openai", "oauth")]);
        let source = Arc::new(SameAccountVaultSource {
            gets: AtomicUsize::new(0),
            account_id: "roomy",
            token: b"roomy-token",
        });
        let expiry = (Utc::now() + chrono::Duration::days(20)).to_rfc3339();
        let walled_credits = serde_json::json!({
            "credits": [{"id": "credit-1", "status": "available", "expires_at": expiry}],
            "available_count": 1
        });
        let transport = Arc::new(
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset))
                .with_account_credits("walled", walled_credits.to_string().into_bytes())
                .with_account_credits(
                    "roomy",
                    br#"{"credits": [], "available_count": 0}"#.to_vec(),
                ),
        );
        let reset_transport: Arc<dyn ResetTransport> = transport.clone();
        let provider = crate::codex::CodexProvider::new_for_test(
            crate::config::CodexConfig {
                auto_use_resets: 172_800,
                ..crate::config::CodexConfig::default()
            },
            Some(source.clone()),
            reset_transport,
            Arc::new(ResetCoordinator::new(temp.journal()).unwrap()),
            handle_loader,
            codex_home,
        )
        .with_vault_base_for_test(format!("http://{address}/backend-api"));
        let registry = Registry::new(vec![Box::new(provider)]);

        tick(&registry).await;
        assert_eq!(registry.get_usage(Some("codex")).await.len(), 2);
        assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
        force_due(&registry, "codex");
        tick(&registry).await;
        http_server.await.unwrap();
        assert_eq!(source.gets.load(Ordering::SeqCst), 2);
        assert_eq!(transport.gets.load(Ordering::SeqCst), 4);
        assert_eq!(registry.get_usage(Some("codex")).await.len(), 2);
        let expected_posts = usize::from(roomy_walled);
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            expected_posts,
            "a zero-credit sibling with room must prevent only the exhaustion consume (roomy_walled={roomy_walled})"
        );
        assert_eq!(
            *transport.consume_accounts.lock().unwrap(),
            if roomy_walled {
                vec!["walled".to_string()]
            } else {
                vec![]
            }
        );
    }
}

struct TwoUnitResetProvider {
    coordinator: Arc<ResetCoordinator>,
    transport: Arc<MockResetTransport>,
}

#[async_trait]
impl UsageProvider for TwoUnitResetProvider {
    fn name(&self) -> &str {
        "codex"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![
            CredentialHandle::implicit(),
            CredentialHandle::scoped("chatgpt:openai:gmail", "oauth"),
        ])
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let facts = reset_facts(100.0, true);
        self.coordinator
            .process_tick(
                "same-codex-account",
                reset_tick_input(reset_now(), facts),
                self.transport.as_ref(),
                &ResetRequest {
                    base_url: "https://example.invalid/backend-api".to_string(),
                    bearer: "same-account-token".to_string(),
                    account_id: "same-codex-account".to_string(),
                    auth_failure: None,
                },
            )
            .await;
        FetchAttempt::success(
            observed(Some("same-codex-account")),
            "test",
            full_usage(100.0),
        )
    }
}

#[tokio::test]
async fn registry_scheduler_two_codex_units_same_account_send_one_consume_post() {
    let temp = ResetTempDir::new("registry-two-unit-one-post");
    let coordinator = Arc::new(ResetCoordinator::new(temp.journal()).unwrap());
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Outcome(
        ConsumeOutcome::Reset,
    )));
    let registry = Registry::new(vec![Box::new(TwoUnitResetProvider {
        coordinator,
        transport: Arc::clone(&transport),
    })]);

    tick(&registry).await;

    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        1,
        "same-account scheduled Codex lanes must spend at most once"
    );
    let usage = registry.get_usage(Some("codex")).await;
    assert_eq!(usage.len(), 1, "same-account slots must deduplicate");
    assert_eq!(usage[0].account.as_deref(), Some("same-codex-account"));
    // This second refresh distinguishes the account spend bound from the shorter
    // provider-wide floor. Rewrite the journal's own timestamps, never wait for
    // wall time or derive the fixture from the constant being checked.
    age_journal(&temp.journal(), 11 * 60);
    force_due(&registry, "codex");
    tokio::time::timeout(Duration::from_secs(15), tick(&registry))
        .await
        .expect("the second scheduled refresh must finish");
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        1,
        "the thirty-minute bound must outlive the provider floor on scheduled Codex lanes"
    );
}

/// A walled account whose ONLY route to firing is the exhaustion trigger.
///
/// The shared `reset_tick_input` puts the credit five minutes from expiry, which
/// fires the expiry trigger on its own -- a sibling test built on it would pass
/// for the wrong reason, because expiry is deliberately not sibling-gated.
fn walled_tick_far_from_expiry(now: chrono::DateTime<Utc>) -> ResetTickInput {
    ResetTickInput {
        earliest_expiry: Some(now + chrono::Duration::days(20)),
        ..reset_tick_input(now, reset_facts(100.0, true))
    }
}

fn walled_account_request() -> ResetRequest {
    ResetRequest {
        base_url: "https://example.invalid/backend-api".to_string(),
        bearer: "walled-token".to_string(),
        account_id: "walled-account".to_string(),
        auth_failure: None,
    }
}

/// The 2026-09-20 incident: one account at 100%, another with room, and a fresh
/// banked reset landed on the walled one. It was consumed within a tick. It must
/// be kept -- work continues on the account that still has quota.
#[tokio::test]
async fn a_walled_account_keeps_its_banked_reset_while_a_sibling_has_room() {
    let temp = ResetTempDir::new("sibling-has-room");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    coordinator.observe_headroom(
        "roomy-account",
        &reset_facts(44.0, false),
        false,
        None,
        Instant::now(),
    );

    let result = coordinator
        .process_tick(
            "walled-account",
            walled_tick_far_from_expiry(reset_now()),
            &transport,
            &walled_account_request(),
        )
        .await;

    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "a banked reset was spent while another account had room"
    );
    assert!(!result.trigger.exhaustion_trigger);
}

/// Exhaustion requires a fresh wall reading, not merely absence of proven room.
#[tokio::test]
async fn a_walled_account_withholds_when_sibling_is_stale_or_unaffirmed() {
    for stale in [false, true] {
        let temp = ResetTempDir::new("sibling-no-proof");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        let handles = reset_test_handles(&coordinator, 2);
        coordinator.observe_handle(
            &handles[0],
            "walled-account",
            &reset_facts(100.0, true),
            true,
            None,
            Instant::now(),
        );
        let mut facts = reset_facts(40.0, false);
        facts.wall_clear = false;
        let at = if stale {
            Instant::now() - crate::codex_resets::SIBLING_HEADROOM_HORIZON - Duration::from_secs(1)
        } else {
            Instant::now()
        };
        coordinator.observe_handle(&handles[1], "other-account", &facts, false, None, at);
        reset_test_tick(&coordinator, &transport, "walled-account", false).await;
        assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    }
}

/// An account's own headroom is not a sibling's. Recording the walled account's
/// earlier roomy reading must not suppress its own reset.
#[test]
fn an_account_is_never_its_own_sibling() {
    let temp = ResetTempDir::new("own-sibling");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let now = Instant::now();
    coordinator.observe_headroom(
        "walled-account",
        &reset_facts(44.0, false),
        false,
        None,
        now,
    );
    assert_eq!(
        coordinator.sibling_with_headroom("walled-account", now),
        None
    );
    coordinator.observe_headroom("other-account", &reset_facts(44.0, false), false, None, now);
    assert_eq!(
        coordinator
            .sibling_with_headroom("walled-account", now)
            .as_deref(),
        Some("other-account")
    );
}

// ---- One banked reset at a time, by the account whose wall lifts latest ----
//
// The owner's rule for Codex accounts that hit their wall with auto-use on:
// never redeem two accounts' resets at once, and redeem on the account whose
// natural reset is furthest away. These drive the coordinator directly, one
// tick per account, and count consume POSTs.

const ACCOUNT_A: &str = "acct-a";
const ACCOUNT_B: &str = "acct-b";

fn lifts_in_days(days: i64) -> Option<chrono::DateTime<Utc>> {
    Some(reset_now() + chrono::Duration::days(days))
}

/// An account at its wall until `lifts`.
fn walled_until(lifts: Option<chrono::DateTime<Utc>>) -> UsageFacts {
    UsageFacts {
        wall_lifts_at: lifts,
        ..reset_facts(100.0, true)
    }
}

/// A walled account whose only route to firing is the exhaustion trigger.
fn exhaustion_tick(lifts: Option<chrono::DateTime<Utc>>) -> ResetTickInput {
    ResetTickInput {
        facts: walled_until(lifts),
        ..walled_tick_far_from_expiry(reset_now())
    }
}

fn request_for(account_id: &str) -> ResetRequest {
    ResetRequest {
        base_url: "https://example.invalid/backend-api".to_string(),
        bearer: format!("{account_id}-token"),
        account_id: account_id.to_string(),
        auth_failure: None,
    }
}

/// Record a fresh reading of a walled account holding a credit it would spend.
fn observe_walled(
    coordinator: &ResetCoordinator,
    account_id: &str,
    lifts: Option<chrono::DateTime<Utc>>,
) {
    coordinator.observe_headroom(account_id, &walled_until(lifts), true, None, Instant::now());
}

async fn tick_account(
    coordinator: &ResetCoordinator,
    transport: &MockResetTransport,
    account_id: &str,
    input: ResetTickInput,
) -> crate::codex_resets::ResetTickResult {
    coordinator
        .process_tick(account_id, input, transport, &request_for(account_id))
        .await
}

#[tokio::test]
async fn account_wall_policy_tests_only_the_latest_limited_window() {
    use crate::codex_resets::account_wall_redemption_lift;

    let now = reset_now();
    let day = 86_400_u64;
    for (case, first, second_percent, second, credit, min, expected) in [
        ("off", Some(2 * day), 50, Some(3 * day), 1, 0, false),
        ("long wall", Some(2 * day), 50, Some(3 * day), 1, day, true),
        (
            "at the threshold",
            Some(day),
            50,
            Some(3 * day),
            1,
            day,
            true,
        ),
        (
            "last limited window",
            Some(day / 2),
            100,
            Some(2 * day),
            1,
            day,
            true,
        ),
        (
            "roomy window cannot extend wall",
            Some(day - 1),
            50,
            Some(3 * day),
            1,
            day,
            false,
        ),
        (
            "unknown limited reset",
            None,
            100,
            Some(2 * day),
            1,
            day,
            false,
        ),
        ("unknown roomy reset", Some(2 * day), 50, None, 1, day, true),
        (
            "no reported reset credit",
            Some(2 * day),
            50,
            None,
            0,
            day,
            false,
        ),
        ("huge minimum", Some(2 * day), 50, None, 1, u64::MAX, false),
    ] {
        let reset = |secs: Option<u64>| secs.map(|secs| now.timestamp() + secs as i64);
        let body = serde_json::json!({"rate_limit": {
            "limit_reached": true,
            "primary_window": {"used_percent": 100, "reset_at": reset(first)},
            "secondary_window": {"used_percent": second_percent, "reset_at": reset(second)}
        }});
        let snapshot = crate::codex::normalize_usage_snapshot(body.to_string().as_bytes()).unwrap();
        let temp = ResetTempDir::new("wall-policy-conditions");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        coordinator.observe_headroom(
            ACCOUNT_B,
            &reset_facts(44.0, false),
            false,
            None,
            Instant::now(),
        );
        let result = tick_account(
            &coordinator,
            &transport,
            ACCOUNT_A,
            ResetTickInput {
                facts: UsageFacts::from_usage(&snapshot.usage, snapshot.limit_reached),
                account_wall_redemption_lift: account_wall_redemption_lift(&snapshot.usage, credit),
                account_wall_min_reset_secs: min,
                ..walled_tick_far_from_expiry(now)
            },
        )
        .await;
        assert!(!result.trigger.expiry_trigger, "{case}");
        assert_eq!(result.trigger.exhaustion_trigger, expected, "{case}");
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            usize::from(expected),
            "{case}"
        );
    }
}

#[test]
fn account_wall_policy_preserves_the_trigger_spending_guards() {
    let qualified = TriggerInput {
        armed: true,
        now: reset_now(),
        earliest_expiry: Some(reset_now() + chrono::Duration::days(20)),
        auto_use_resets_secs: 3600,
        any_used_floor: true,
        at_wall: true,
        pending: false,
        spend_bound_allows: true,
        before_post_cutoff: true,
        sibling_has_headroom: true,
        account_wall_redemption_allowed: true,
        exhaustion_deferred: false,
    };
    assert!(evaluate_trigger(&qualified).fire);
    for (guard, input) in [
        (
            "not armed",
            TriggerInput {
                armed: false,
                auto_use_resets_secs: 0,
                ..qualified.clone()
            },
        ),
        (
            "wall not affirmed",
            TriggerInput {
                at_wall: false,
                ..qualified.clone()
            },
        ),
        (
            "pending",
            TriggerInput {
                pending: true,
                ..qualified.clone()
            },
        ),
        (
            "spend bound",
            TriggerInput {
                spend_bound_allows: false,
                ..qualified.clone()
            },
        ),
        (
            "pre-POST cutoff",
            TriggerInput {
                before_post_cutoff: false,
                ..qualified.clone()
            },
        ),
        (
            "exhaustion deferred",
            TriggerInput {
                exhaustion_deferred: true,
                ..qualified
            },
        ),
    ] {
        assert!(!evaluate_trigger(&input).fire, "{guard}");
    }
}

fn account_wall_policy_tick(legacy_days: i64, strict_days: Option<i64>) -> ResetTickInput {
    ResetTickInput {
        account_wall_min_reset_secs: 86_400,
        account_wall_redemption_lift: strict_days.and_then(lifts_in_days),
        ..exhaustion_tick(lifts_in_days(legacy_days))
    }
}

#[tokio::test]
async fn account_wall_policy_orders_only_qualified_accounts_when_bypassing_siblings() {
    for (strict_a, expected) in [
        (Some(3), ACCOUNT_A),
        (Some(1), ACCOUNT_B),
        (None, ACCOUNT_B),
    ] {
        let temp = ResetTempDir::new("wall-policy-ranking");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let handles = reset_test_handles(&coordinator, 3);
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        let a = account_wall_policy_tick(7, strict_a);
        let b = account_wall_policy_tick(2, Some(2));
        for (handle, id, input) in [(&handles[0], ACCOUNT_A, &a), (&handles[1], ACCOUNT_B, &b)] {
            coordinator.observe_handle(
                handle,
                id,
                &input.facts,
                true,
                input.account_wall_redemption_lift,
                Instant::now(),
            );
        }
        // The third handle is still unread. The late-reset exception may spend
        // without it, but only after checking the other known walled candidate.
        let order = if expected == ACCOUNT_A {
            [(ACCOUNT_B, b), (ACCOUNT_A, a)]
        } else {
            [(ACCOUNT_A, a), (ACCOUNT_B, b)]
        };
        for (id, input) in order {
            tick_account(&coordinator, &transport, id, input).await;
        }
        assert_eq!(*transport.consume_accounts.lock().unwrap(), vec![expected]);
    }
}

#[tokio::test]
async fn account_wall_policy_and_legacy_exhaustion_share_one_candidate() {
    let temp = ResetTempDir::new("wall-policy-two-paths");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let handles = reset_test_handles(&coordinator, 2);
    let a = account_wall_policy_tick(7, Some(2));
    let b = account_wall_policy_tick(3, Some(3));
    for (handle, id, input) in [(&handles[0], ACCOUNT_A, &a), (&handles[1], ACCOUNT_B, &b)] {
        coordinator.observe_handle(
            handle,
            id,
            &input.facts,
            true,
            input.account_wall_redemption_lift,
            Instant::now(),
        );
    }
    // Both readings qualify for the opt-in, but it must not nominate a second
    // candidate when the legacy all-walled path already has one.
    let strict_winner = tick_account(&coordinator, &transport, ACCOUNT_B, b).await;
    assert!(!strict_winner.trigger.fire);
    tick_account(&coordinator, &transport, ACCOUNT_A, a).await;
    assert_eq!(*transport.consume_accounts.lock().unwrap(), vec![ACCOUNT_A]);
}

#[tokio::test]
async fn account_wall_policy_preserves_the_provider_floor_and_recent_redemption_hold() {
    for read_after_redemption in [false, true] {
        let temp = ResetTempDir::new("wall-policy-provider-fences");
        // A post-redemption read releases the cross-account hold, but not the
        // provider floor. With no such read and an older spend, only the hold remains.
        let redeemed_at =
            Utc::now() - chrono::Duration::minutes(if read_after_redemption { 2 } else { 11 });
        let journal = temp.journal().with_resolution_time(redeemed_at);
        journal
            .reserve_manual(ACCOUNT_B, "earlier-request", redeemed_at)
            .unwrap();
        journal
            .resolve(ACCOUNT_B, "earlier-request", ConsumeOutcome::Reset)
            .unwrap();
        let coordinator = ResetCoordinator::new(journal).unwrap();
        let handles = reset_test_handles(&coordinator, 2);
        if read_after_redemption {
            coordinator.observe_handle(
                &handles[1],
                ACCOUNT_B,
                &reset_facts(44.0, false),
                false,
                None,
                Instant::now(),
            );
        }
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        let result = tick_account(
            &coordinator,
            &transport,
            ACCOUNT_A,
            account_wall_policy_tick(2, Some(2)),
        )
        .await;
        assert_eq!(result.trigger.fire, read_after_redemption);
        assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
        let reason = if read_after_redemption {
            "at most one redemption"
        } else {
            "has not been read"
        };
        assert!(result.withheld.unwrap().contains(reason));
    }
}

/// Move every journal record `seconds` into the past, which is how these tests
/// let time pass: the journal reads the wall clock, not the tick's `now`.
fn age_journal(journal: &RedemptionJournal, seconds: i64) {
    let shift = |value: &str| {
        (chrono::DateTime::parse_from_rfc3339(value).unwrap() - chrono::Duration::seconds(seconds))
            .to_rfc3339()
    };
    let mut records = journal.records().unwrap();
    for record in &mut records {
        record.created_at = shift(&record.created_at);
        record.last_attempt_at = record.last_attempt_at.as_deref().map(shift);
    }
    std::fs::write(journal.path(), serde_json::to_vec_pretty(&records).unwrap()).unwrap();
}

fn journal_accounts(journal: &RedemptionJournal) -> Vec<String> {
    journal
        .records()
        .unwrap()
        .into_iter()
        .map(|record| record.account_id)
        .collect()
}

/// Both accounts walled with a credit each; tick them in `order`. Returns the
/// accounts that POSTed and each account's withheld line.
async fn tick_two_walled(
    a_lifts: Option<chrono::DateTime<Utc>>,
    b_lifts: Option<chrono::DateTime<Utc>>,
    order: [&str; 2],
) -> (Vec<String>, HashMap<String, Option<String>>) {
    let temp = ResetTempDir::new("two-walled");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    observe_walled(&coordinator, ACCOUNT_A, a_lifts);
    observe_walled(&coordinator, ACCOUNT_B, b_lifts);
    let mut withheld = HashMap::new();
    for account_id in order {
        let lifts = if account_id == ACCOUNT_A {
            a_lifts
        } else {
            b_lifts
        };
        let result =
            tick_account(&coordinator, &transport, account_id, exhaustion_tick(lifts)).await;
        withheld.insert(account_id.to_string(), result.withheld);
    }
    let posted = transport.consume_accounts.lock().unwrap().clone();
    (posted, withheld)
}

/// Asserts the rule for one pair of reset times, in BOTH tick orders: the
/// account ticked first must not win just by being first.
async fn assert_only_the_latest_lifting_account_redeems(
    a_lifts: Option<chrono::DateTime<Utc>>,
    b_lifts: Option<chrono::DateTime<Utc>>,
    chosen: &str,
    kept: &str,
) {
    for order in [[ACCOUNT_A, ACCOUNT_B], [ACCOUNT_B, ACCOUNT_A]] {
        let (posted, withheld) = tick_two_walled(a_lifts, b_lifts, order).await;
        assert_eq!(
            posted,
            vec![chosen.to_string()],
            "order {order:?}: exactly one POST, for the account whose wall lifts latest"
        );
        let line = withheld[kept]
            .as_deref()
            .unwrap_or_else(|| panic!("order {order:?}: {kept} must be reported withheld"));
        assert!(
            line.contains(&format!("account_id={chosen} ")),
            "order {order:?}: the withheld line must name {chosen}: {line}"
        );
        if order[0] == kept {
            // Ticked before anyone redeemed, so held back by the choice itself,
            // and the line says why: both reset times.
            for lifts in [a_lifts, b_lifts] {
                let lifts = crate::rfc3339_canonical(lifts.unwrap());
                assert!(
                    line.contains(&lifts),
                    "order {order:?}: {line} lacks {lifts}"
                );
            }
        }
        assert_eq!(withheld[chosen], None, "order {order:?}");
    }
}

#[tokio::test]
async fn both_walled_only_the_account_whose_wall_lifts_latest_redeems() {
    assert_only_the_latest_lifting_account_redeems(
        lifts_in_days(5),
        lifts_in_days(2),
        ACCOUNT_A,
        ACCOUNT_B,
    )
    .await;
}

/// The control: the same accounts with the reset times swapped. Without it the
/// test above would also pass for a choice made by account id.
#[tokio::test]
async fn both_walled_with_reset_times_swapped_the_other_account_redeems() {
    assert_only_the_latest_lifting_account_redeems(
        lifts_in_days(2),
        lifts_in_days(5),
        ACCOUNT_B,
        ACCOUNT_A,
    )
    .await;
}

/// After A redeems, its last reading still shows it walled until A is read
/// again. B must not take that as "nobody has room" and redeem as well -- not on
/// the same tick, and not on the next, even though B is now the account whose
/// wall lifts latest.
#[tokio::test]
async fn after_one_account_redeems_no_other_redeems_until_it_is_read_again() {
    let temp = ResetTempDir::new("after-redemption");
    let journal = temp.journal();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    observe_walled(&coordinator, ACCOUNT_A, lifts_in_days(2));
    tick_account(
        &coordinator,
        &transport,
        ACCOUNT_A,
        exhaustion_tick(lifts_in_days(2)),
    )
    .await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1, "A redeems");

    // Not aged between ticks: the reading table cannot be aged with the journal,
    // and A's pre-redemption reading would then look newer than its redemption.
    for tick_number in 0..2 {
        observe_walled(&coordinator, ACCOUNT_B, lifts_in_days(5));
        let result = tick_account(
            &coordinator,
            &transport,
            ACCOUNT_B,
            exhaustion_tick(lifts_in_days(5)),
        )
        .await;
        assert_eq!(
            *transport.consume_accounts.lock().unwrap(),
            vec![ACCOUNT_A.to_string()],
            "tick {tick_number}: B redeemed while A's redemption was unconfirmed"
        );
        assert!(result
            .withheld
            .is_some_and(|line| line.contains(&format!("account_id={ACCOUNT_A} "))));
    }
}

/// The cross-account fence must outlive the process: a restart between A's
/// redemption and A's next reading is exactly the window it exists for. A's
/// record is older than the provider-wide floor, so only this fence is left.
#[tokio::test]
async fn the_cross_account_bound_survives_a_restart() {
    let temp = ResetTempDir::new("cross-account-restart");
    let journal = temp.journal();
    {
        let before_restart = ResetCoordinator::new(journal.clone()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        observe_walled(&before_restart, ACCOUNT_A, lifts_in_days(2));
        tick_account(
            &before_restart,
            &transport,
            ACCOUNT_A,
            exhaustion_tick(lifts_in_days(2)),
        )
        .await;
        assert_eq!(transport.posts.load(Ordering::SeqCst), 1, "A redeems");
    }
    // Past the floor, inside the cross-account bound.
    age_journal(
        &journal,
        crate::codex_resets::PROVIDER_REDEMPTION_FLOOR_SECS + 5 * 60,
    );

    let restarted = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    observe_walled(&restarted, ACCOUNT_B, lifts_in_days(5));
    let result = tick_account(
        &restarted,
        &transport,
        ACCOUNT_B,
        exhaustion_tick(lifts_in_days(5)),
    )
    .await;

    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "after a restart B redeemed while A's redemption was still inside the bound"
    );
    assert!(result
        .withheld
        .is_some_and(|line| line.contains(&format!("account_id={ACCOUNT_A} "))));
    assert_eq!(journal_accounts(&journal), vec![ACCOUNT_A.to_string()]);
}

#[test]
fn the_cross_account_bound_releases_at_exactly_thirty_minutes() {
    let temp = ResetTempDir::new("cross-account-boundary");
    let journal = temp.journal();
    let now = reset_now();
    assert!(matches!(
        journal.reserve(ACCOUNT_A, now).unwrap(),
        Reservation::New(_)
    ));

    for (seconds, released) in [(1799, false), (1800, true)] {
        let at = now + chrono::Duration::seconds(seconds);
        let state = journal.inspect_account(ACCOUNT_B, at).unwrap();
        assert_eq!(state.recent_elsewhere.is_empty(), released, "{seconds}s");
    }
}

/// The fence is not permanent: once the bound has passed, a walled B whose
/// wall lifts later than A's redeems.
#[tokio::test]
async fn once_the_cross_account_bound_has_elapsed_the_chosen_account_redeems() {
    let temp = ResetTempDir::new("cross-account-elapsed");
    let journal = temp.journal();
    {
        let first = ResetCoordinator::new(journal.clone()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        observe_walled(&first, ACCOUNT_A, lifts_in_days(2));
        tick_account(
            &first,
            &transport,
            ACCOUNT_A,
            exhaustion_tick(lifts_in_days(2)),
        )
        .await;
        assert_eq!(transport.posts.load(Ordering::SeqCst), 1, "A redeems");
    }
    // The journal's own verdict on either side of the bound, so this test shows
    // the bound elapsing and not only A being read again.
    let bound = crate::codex_resets::CROSS_ACCOUNT_BOUND_SECS;
    age_journal(&journal, bound - 60);
    let inside = journal.inspect_account(ACCOUNT_B, Utc::now()).unwrap();
    assert_eq!(
        inside.recent_elsewhere.len(),
        1,
        "inside the bound A still fences"
    );
    age_journal(&journal, 61);
    let past = journal.inspect_account(ACCOUNT_B, Utc::now()).unwrap();
    assert!(
        past.recent_elsewhere.is_empty(),
        "past the bound A no longer fences"
    );

    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    observe_walled(&coordinator, ACCOUNT_A, lifts_in_days(2));
    observe_walled(&coordinator, ACCOUNT_B, lifts_in_days(5));
    tick_account(
        &coordinator,
        &transport,
        ACCOUNT_B,
        exhaustion_tick(lifts_in_days(5)),
    )
    .await;
    assert_eq!(
        *transport.consume_accounts.lock().unwrap(),
        vec![ACCOUNT_B.to_string()]
    );
}

/// A fresh reading of the redeemed account, taken after its redemption
/// resolved, releases the fence early. Here A is read again still walled (its
/// reset did not clear every window) and B's wall lifts later, so B redeems --
/// but only after that reading, never before it.
#[tokio::test]
async fn a_fresh_reading_of_the_redeemed_account_releases_the_cross_account_fence() {
    let temp = ResetTempDir::new("cross-account-release");
    let journal = temp.journal();
    redeem_on_a_then_restart(&journal, lifts_in_days(2)).await;
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    observe_walled(&coordinator, ACCOUNT_B, lifts_in_days(5));
    tick_account(
        &coordinator,
        &transport,
        ACCOUNT_B,
        exhaustion_tick(lifts_in_days(5)),
    )
    .await;
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "B redeemed before A was read again"
    );

    observe_walled(&coordinator, ACCOUNT_A, lifts_in_days(2));
    tick_account(
        &coordinator,
        &transport,
        ACCOUNT_B,
        exhaustion_tick(lifts_in_days(5)),
    )
    .await;
    assert_eq!(
        *transport.consume_accounts.lock().unwrap(),
        vec![ACCOUNT_B.to_string()]
    );
}

/// A redeems through one coordinator, which is then dropped, and the journal is
/// aged past the provider-wide floor but kept inside the cross-account bound.
/// Starting the next coordinator empty is the only way to have A's redemption
/// on record with no reading of A taken since: the table cannot be aged along
/// with the journal, so a reading kept from before would look newer than it is.
async fn redeem_on_a_then_restart(
    journal: &RedemptionJournal,
    a_lifts: Option<chrono::DateTime<Utc>>,
) {
    let first = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    observe_walled(&first, ACCOUNT_A, a_lifts);
    tick_account(&first, &transport, ACCOUNT_A, exhaustion_tick(a_lifts)).await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1, "A redeems");
    age_journal(
        journal,
        crate::codex_resets::PROVIDER_REDEMPTION_FLOOR_SECS + 60,
    );
}

/// An account with nothing it would spend is never the one chosen to spend:
/// choosing it would hold every other walled account back for nothing.
#[tokio::test]
async fn an_account_without_a_usable_credit_is_never_the_chosen_candidate() {
    let temp = ResetTempDir::new("no-credit-candidate");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    // A's wall lifts later, so A would be chosen -- but A holds no credit.
    coordinator.observe_headroom(
        ACCOUNT_A,
        &walled_until(lifts_in_days(5)),
        false,
        None,
        Instant::now(),
    );
    observe_walled(&coordinator, ACCOUNT_B, lifts_in_days(2));
    tick_account(
        &coordinator,
        &transport,
        ACCOUNT_B,
        exhaustion_tick(lifts_in_days(2)),
    )
    .await;
    assert_eq!(
        *transport.consume_accounts.lock().unwrap(),
        vec![ACCOUNT_B.to_string()]
    );
}

/// Use-it-or-lose-it: a credit about to expire is redeemed even while another
/// account is walled and chosen, or has just redeemed and not been read since.
/// Only the provider-wide floor spaces it, so A's redemption is placed past
/// that floor. Two cases, because one reading cannot show both: a fresh
/// reading of A after its redemption is what releases the cross-account fence.
#[tokio::test]
async fn an_expiring_credit_still_redeems_while_another_account_is_walled_and_chosen() {
    for a_read_again in [true, false] {
        let temp = ResetTempDir::new("expiry-ungated");
        let journal = temp.journal();
        redeem_on_a_then_restart(&journal, lifts_in_days(5)).await;
        let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        if a_read_again {
            // Walled with a later lift and a credit: A is the chosen account.
            observe_walled(&coordinator, ACCOUNT_A, lifts_in_days(5));
        }
        observe_walled(&coordinator, ACCOUNT_B, lifts_in_days(2));

        // B's credit expires in five minutes, inside its ten-minute window.
        let result = tick_account(
            &coordinator,
            &transport,
            ACCOUNT_B,
            ResetTickInput {
                facts: walled_until(lifts_in_days(2)),
                ..reset_tick_input(reset_now(), reset_facts(100.0, true))
            },
        )
        .await;
        assert!(result.trigger.expiry_trigger, "a_read_again={a_read_again}");
        assert!(
            !result.trigger.exhaustion_trigger,
            "a_read_again={a_read_again}: precondition: B's exhaustion trigger is held \
             back, so expiry alone fires"
        );
        assert_eq!(
            *transport.consume_accounts.lock().unwrap(),
            vec![ACCOUNT_B.to_string()],
            "a_read_again={a_read_again}"
        );
    }
}

/// Regression: one account walled, the other with room. Nobody redeems.
#[tokio::test]
async fn one_walled_account_and_one_with_room_redeem_nothing() {
    let temp = ResetTempDir::new("one-walled");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    observe_walled(&coordinator, ACCOUNT_A, lifts_in_days(2));
    coordinator.observe_headroom(
        ACCOUNT_B,
        &reset_facts(67.0, false),
        true,
        None,
        Instant::now(),
    );
    tick_account(
        &coordinator,
        &transport,
        ACCOUNT_A,
        exhaustion_tick(lifts_in_days(2)),
    )
    .await;
    tick_account(
        &coordinator,
        &transport,
        ACCOUNT_B,
        ResetTickInput {
            facts: reset_facts(67.0, false),
            ..walled_tick_far_from_expiry(reset_now())
        },
    )
    .await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
}

// ---- The provider-wide floor: one redemption per ten minutes, of any kind ----

/// The floor holds ON ITS OWN. Two walled accounts, ticked every minute for
/// the ten minutes after the first redemption: exactly one POST. With the
/// candidate choice and the cross-account fence both disabled this must still
/// pass, and removing the floor as well must fail it.
#[tokio::test]
async fn at_most_one_redemption_per_floor_across_all_accounts() {
    let temp = ResetTempDir::new("provider-floor");
    let journal = temp.journal();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let floor_minutes = crate::codex_resets::PROVIDER_REDEMPTION_FLOOR_SECS / 60;
    for minute in 0..floor_minutes {
        if minute > 0 {
            age_journal(&journal, 60);
        }
        for account_id in [ACCOUNT_A, ACCOUNT_B] {
            observe_walled(&coordinator, ACCOUNT_A, lifts_in_days(5));
            observe_walled(&coordinator, ACCOUNT_B, lifts_in_days(2));
            let lifts = if account_id == ACCOUNT_A {
                lifts_in_days(5)
            } else {
                lifts_in_days(2)
            };
            tick_account(&coordinator, &transport, account_id, exhaustion_tick(lifts)).await;
        }
    }
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        1,
        "two redemptions inside the provider-wide floor"
    );
    assert_eq!(
        journal_accounts(&journal).len(),
        1,
        "a refused redemption must leave no record behind"
    );
}

/// The floor is read from the journal, so a restart does not reopen it, and a
/// refusal names the account that redeemed last and when. An EXPIRING credit
/// is used here because the candidate choice and the cross-account fence do
/// not apply to it: only the floor stands between it and a POST.
#[tokio::test]
async fn the_provider_floor_survives_a_restart_and_names_the_last_redemption() {
    let temp = ResetTempDir::new("provider-floor-restart");
    let journal = temp.journal();
    {
        let before_restart = ResetCoordinator::new(journal.clone()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        observe_walled(&before_restart, ACCOUNT_A, lifts_in_days(2));
        tick_account(
            &before_restart,
            &transport,
            ACCOUNT_A,
            exhaustion_tick(lifts_in_days(2)),
        )
        .await;
        assert_eq!(transport.posts.load(Ordering::SeqCst), 1, "A redeems");
    }
    age_journal(
        &journal,
        crate::codex_resets::PROVIDER_REDEMPTION_FLOOR_SECS - 60,
    );
    let last_at = journal.records().unwrap()[0]
        .last_attempt_at
        .clone()
        .unwrap();
    let last_at = crate::rfc3339_canonical(
        chrono::DateTime::parse_from_rfc3339(&last_at)
            .unwrap()
            .with_timezone(&Utc),
    );

    let restarted = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let result = tick_account(
        &restarted,
        &transport,
        ACCOUNT_B,
        reset_tick_input(reset_now(), reset_facts(50.0, false)),
    )
    .await;

    assert!(
        result.trigger.fire,
        "precondition: B's expiring credit fires"
    );
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "after a restart B redeemed inside the provider-wide floor"
    );
    assert!(!result.pending, "a refusal is not a pending redemption");
    assert_eq!(
        journal_accounts(&journal),
        vec![ACCOUNT_A.to_string()],
        "a refused redemption must leave no record behind"
    );
    let line = result.withheld.expect("the refusal is reported");
    assert!(
        line.contains(&format!("account_id={ACCOUNT_A} ")) && line.contains(&last_at),
        "the refusal must name the last redemption and when: {line}"
    );
}

/// The provider-wide floor checked on the journal directly, with no coordinator
/// and so none of its account-selection rules: a second account's reservation
/// inside the floor is refused and writes nothing.
#[test]
fn the_journal_refuses_a_second_accounts_reservation_inside_the_floor() {
    let temp = ResetTempDir::new("journal-floor");
    let journal = temp.journal();
    let now = Utc::now();
    let Reservation::New(first) = journal.reserve(ACCOUNT_A, now).unwrap() else {
        panic!("the first reservation is new");
    };
    journal
        .resolve(ACCOUNT_A, &first, ConsumeOutcome::Reset)
        .unwrap();

    let refused = journal
        .reserve(ACCOUNT_B, now + chrono::Duration::seconds(599))
        .unwrap();
    let Reservation::ProviderFloor(last) = refused else {
        panic!("expected the floor to refuse, got {refused:?}");
    };
    assert_eq!(last.account_id, ACCOUNT_A);
    assert_eq!(
        journal.records().unwrap().len(),
        1,
        "refused, nothing written"
    );

    assert!(matches!(
        journal
            .reserve(ACCOUNT_B, now + chrono::Duration::seconds(10 * 60))
            .unwrap(),
        Reservation::New(_)
    ));
}

/// Two credits on different accounts expiring five minutes apart, with the
/// expiry trigger opening an hour out: the floor spaces them, and both are
/// still redeemed before they expire.
#[tokio::test]
async fn two_credits_expiring_close_together_are_both_redeemed_ten_minutes_apart() {
    let temp = ResetTempDir::new("expiry-spacing");
    let journal = temp.journal();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let start = reset_now();
    let expiries = [
        (ACCOUNT_A, start + chrono::Duration::minutes(60)),
        (ACCOUNT_B, start + chrono::Duration::minutes(65)),
    ];
    let mut redeemed_at: HashMap<&str, i64> = HashMap::new();
    for minute in 0..=70 {
        if minute > 0 {
            age_journal(&journal, 60);
        }
        let now = start + chrono::Duration::minutes(minute);
        for (account_id, expiry) in expiries {
            if redeemed_at.contains_key(account_id) || now >= expiry {
                continue;
            }
            let posts_before = transport.posts.load(Ordering::SeqCst);
            tick_account(
                &coordinator,
                &transport,
                account_id,
                ResetTickInput {
                    earliest_expiry: Some(expiry),
                    auto_use_resets_secs: 60 * 60,
                    ..reset_tick_input(now, reset_facts(50.0, false))
                },
            )
            .await;
            if transport.posts.load(Ordering::SeqCst) > posts_before {
                redeemed_at.insert(account_id, minute);
            }
        }
    }
    let (Some(&a), Some(&b)) = (redeemed_at.get(ACCOUNT_A), redeemed_at.get(ACCOUNT_B)) else {
        panic!("both credits must be redeemed before they expire: {redeemed_at:?}");
    };
    assert!(
        a < 60 && b < 65,
        "each before its own expiry: {redeemed_at:?}"
    );
    assert!(
        (b - a).abs() >= crate::codex_resets::PROVIDER_REDEMPTION_FLOOR_SECS / 60,
        "redemptions must be at least the floor apart: {redeemed_at:?}"
    );
}

#[test]
fn codex_reset_trigger_truth_table_is_fully_fenced() {
    let now = reset_now();
    let base = TriggerInput {
        armed: true,
        now,
        earliest_expiry: Some(now + chrono::Duration::minutes(5)),
        auto_use_resets_secs: 10 * 60,
        any_used_floor: true,
        at_wall: false,
        pending: false,
        spend_bound_allows: true,
        before_post_cutoff: true,
        sibling_has_headroom: false,
        account_wall_redemption_allowed: false,
        exhaustion_deferred: false,
    };
    let mut cases = Vec::new();
    cases.push(("expiry", base.clone(), true));

    // Use-it-or-lose-it: an expiring credit fires whatever a sibling holds.
    let mut expiry_despite_sibling = base.clone();
    expiry_despite_sibling.sibling_has_headroom = true;
    cases.push((
        "expiry-despite-sibling-headroom",
        expiry_despite_sibling,
        true,
    ));

    let mut unarmed = base.clone();
    unarmed.armed = false;
    cases.push(("unarmed", unarmed, false));

    let mut outside_expiry = base.clone();
    outside_expiry.earliest_expiry = Some(now + chrono::Duration::hours(1));
    cases.push(("outside-expiry", outside_expiry, false));

    let mut expiry_at_threshold = base.clone();
    expiry_at_threshold.earliest_expiry = Some(now + chrono::Duration::seconds(600));
    cases.push(("expiry-at-threshold", expiry_at_threshold, true));

    let mut no_floor = base.clone();
    no_floor.any_used_floor = false;
    cases.push(("no-used-floor", no_floor, false));

    let mut exhaustion = base.clone();
    exhaustion.any_used_floor = false;
    exhaustion.earliest_expiry = None;
    exhaustion.at_wall = true;
    cases.push(("exhaustion", exhaustion.clone(), true));

    // The 2026-09-20 incident: walled here, room on another account. Keep the
    // credit; work continues on the sibling.
    let mut exhaustion_with_sibling = exhaustion.clone();
    exhaustion_with_sibling.sibling_has_headroom = true;
    cases.push((
        "exhaustion-with-sibling-headroom",
        exhaustion_with_sibling,
        false,
    ));

    // Every account walled, and a different account is the one to redeem (its
    // wall lifts later, or it just redeemed): this account keeps its credit.
    let mut exhaustion_deferred = exhaustion;
    exhaustion_deferred.exhaustion_deferred = true;
    cases.push(("exhaustion-deferred", exhaustion_deferred, false));

    // Use-it-or-lose-it again: `exhaustion_deferred` holds back the exhaustion
    // trigger only, so an expiring credit still fires.
    let mut expiry_despite_deferral = base.clone();
    expiry_despite_deferral.at_wall = true;
    expiry_despite_deferral.exhaustion_deferred = true;
    cases.push(("expiry-despite-deferral", expiry_despite_deferral, true));

    let mut pending = base.clone();
    pending.pending = true;
    cases.push(("pending", pending, false));

    let mut spend_bound = base.clone();
    spend_bound.spend_bound_allows = false;
    cases.push(("spend-bound", spend_bound, false));

    let mut cutoff = base;
    cutoff.before_post_cutoff = false;
    cases.push(("pre-post-cutoff", cutoff, false));

    for (name, input, expected) in cases {
        assert_eq!(evaluate_trigger(&input).fire, expected, "case {name}");
    }
}

#[test]
fn redemption_journal_reuses_pending_id_after_restart() {
    let temp = ResetTempDir::new("restart");
    let now = reset_now();
    let journal = temp.journal();
    let id = match journal.reserve("acct", now).unwrap() {
        Reservation::New(id) => id,
        other => panic!("expected a new reservation, got {other:?}"),
    };

    let parsed_id = uuid::Uuid::parse_str(&id).expect("journal id is a UUID");
    assert_eq!(parsed_id.get_version_num(), 4);

    let restarted = RedemptionJournal::new(journal.path().to_path_buf());
    assert_eq!(
        restarted.reserve("acct", now + chrono::Duration::minutes(1)),
        Ok(Reservation::ExistingPending(id.clone()))
    );
    let records = restarted.records().unwrap();
    assert_eq!(records.len(), 1, "restart must not mint a second id");
    assert_eq!(records[0].redeem_request_id, id);
}

#[tokio::test]
async fn restarted_coordinator_reposts_the_same_pending_id_without_a_new_trigger() {
    let temp = ResetTempDir::new("restart-repost");
    let now = reset_now();
    let journal = temp.journal();
    let pending_id = match journal.reserve("acct-reset", now).unwrap() {
        Reservation::New(id) => id,
        other => panic!("expected reservation, got {other:?}"),
    };
    // It named a credit that the tick below no longer lists, so the repeat can't
    // use one. That's why it needs no trigger.
    let mut records: serde_json::Value =
        serde_json::from_slice(&std::fs::read(journal.path()).unwrap()).unwrap();
    records[0]["codex_credit_id"] = "credit-gone".into();
    std::fs::write(journal.path(), records.to_string()).unwrap();
    let restarted =
        ResetCoordinator::new(RedemptionJournal::new(journal.path().to_path_buf())).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(
        ConsumeOutcome::AlreadyRedeemed,
    ));
    let mut input = reset_tick_input(now + chrono::Duration::minutes(1), reset_facts(0.0, false));
    input.earliest_expiry = Some(now + chrono::Duration::days(1));

    let result = restarted
        .process_tick("acct-reset", input, &transport, &reset_request("token"))
        .await;

    assert!(result.consume_attempted, "pending id was not retried");
    assert_eq!(result.outcome, Some(ConsumeOutcome::AlreadyRedeemed));
    let records = journal.records().unwrap();
    assert_eq!(records.len(), 1, "retry minted a second logical redemption");
    assert_eq!(records[0].redeem_request_id, pending_id);
    assert_eq!(records[0].outcome, Some(ConsumeOutcome::AlreadyRedeemed));
}

#[test]
fn f2_old_pending_redemption_is_reused_forever() {
    let temp = ResetTempDir::new("old-pending");
    let now = reset_now();
    let journal = temp.journal();
    let id = match journal
        .reserve("acct", now - chrono::Duration::hours(25))
        .unwrap()
    {
        Reservation::New(id) => id,
        other => panic!("expected a new pending id, got {other:?}"),
    };

    assert_eq!(
        journal.reserve("acct", now),
        Ok(Reservation::ExistingPending(id.clone()))
    );
    let records = journal.records().unwrap();
    assert_eq!(records.len(), 1, "old pending id was replaced");
    assert_eq!(records[0].redeem_request_id, id);
    assert_eq!(
        records[0].status,
        crate::codex_resets::JournalStatus::Pending
    );
    assert_eq!(records[0].outcome, None);
}

#[test]
fn f2_late_pending_attempt_starts_durable_spend_bound() {
    let temp = ResetTempDir::new("late-pending-bound");
    let now = reset_now();
    let journal = temp.journal();
    let id = match journal
        .reserve("acct", now - chrono::Duration::hours(1))
        .unwrap()
    {
        Reservation::New(id) => id,
        other => panic!("expected a new pending id, got {other:?}"),
    };
    journal.record_attempt("acct", &id, now).unwrap();
    journal.resolve("acct", &id, ConsumeOutcome::Reset).unwrap();

    let restarted = temp.journal();
    let bounded = restarted
        .inspect_account("acct", now + chrono::Duration::minutes(1))
        .unwrap();
    assert!(!bounded.spend_bound_allows);
    let records = restarted.records().unwrap();
    assert_eq!(records[0].last_attempt_at, Some(now.to_rfc3339()));
    assert_eq!(records[0].attempt_count, 1);
    assert_eq!(
        restarted
            .reserve("acct", now + chrono::Duration::minutes(1))
            .unwrap(),
        Reservation::SpendBound
    );
}

#[test]
fn f2_legacy_journal_records_default_attempt_metadata() {
    let temp = ResetTempDir::new("legacy-attempt-fields");
    let journal = temp.journal();
    std::fs::write(
        journal.path(),
        format!(
            r#"[{{"account_id":"acct","redeem_request_id":"legacy-id","created_at":"{}","status":"pending","outcome":null}}]"#,
            reset_now().to_rfc3339()
        ),
    )
    .unwrap();

    let records = journal.records().unwrap();
    assert_eq!(records[0].last_attempt_at, None);
    assert_eq!(records[0].attempt_count, 0);
}

/// Retention removes settled records and only settled ones.
///
/// Driven through `inspect_account`, which is the only door production opens:
/// pruning happens as a side effect of asking about an account, so a test
/// calling a prune entry point directly would exercise a path the module never
/// takes and could pass while the production one did nothing.
#[test]
fn redemption_journal_prunes_old_resolved_records_only() {
    let temp = ResetTempDir::new("prune");
    let now = reset_now();
    let journal = temp.journal();
    let old_id = match journal
        .reserve("old", now - chrono::Duration::days(8))
        .unwrap()
    {
        Reservation::New(id) => id,
        other => panic!("expected old reservation, got {other:?}"),
    };
    journal
        .resolve("old", &old_id, ConsumeOutcome::Reset)
        .unwrap();
    let recent_id = match journal
        .reserve("recent", now - chrono::Duration::days(1))
        .unwrap()
    {
        Reservation::New(id) => id,
        other => panic!("expected recent reservation, got {other:?}"),
    };
    journal
        .resolve("recent", &recent_id, ConsumeOutcome::NoCredit)
        .unwrap();

    journal.inspect_account("old", now).unwrap();

    let records = journal.records().unwrap();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].account_id, "recent");
}

#[test]
fn corrupt_redemption_journal_fails_closed() {
    let temp = ResetTempDir::new("corrupt");
    let journal = temp.journal();
    std::fs::write(journal.path(), b"not json").unwrap();
    assert!(journal.records().is_err());
    assert!(journal.inspect_account("acct", reset_now()).is_err());
}

#[test]
fn spend_bound_survives_a_journal_restart() {
    let temp = ResetTempDir::new("spend-bound");
    let now = reset_now();
    let journal = temp.journal();
    let id = match journal.reserve("acct", now).unwrap() {
        Reservation::New(id) => id,
        other => panic!("expected reservation, got {other:?}"),
    };
    journal
        .resolve("acct", &id, ConsumeOutcome::NothingToReset)
        .unwrap();

    let restarted = RedemptionJournal::new(journal.path().to_path_buf());
    assert_eq!(
        restarted.reserve("acct", now + chrono::Duration::minutes(29)),
        Ok(Reservation::SpendBound)
    );
    assert!(matches!(
        restarted
            .reserve("acct", now + chrono::Duration::minutes(31))
            .unwrap(),
        Reservation::New(_)
    ));
}

#[tokio::test]
async fn pre_post_cutoff_prevents_reservation_and_mutation() {
    const CHILD: &str = "INSULA_TEST_RESET_CUTOFF_STDERR_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let stderr = reset_test_stderr("pre_post_cutoff_prevents_reservation_and_mutation", CHILD);
        assert!(
            stderr.contains("codex reset withheld for account_id=acct-reset reason=cutoff:"),
            "{stderr}"
        );
        return;
    }
    let temp = ResetTempDir::new("pre-post-cutoff");
    let journal = temp.journal();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let mut input = reset_tick_input(reset_now(), reset_facts(100.0, true));
    input.elapsed_since_attempt_start = Duration::from_secs(20);

    let result = coordinator
        .process_tick("acct-reset", input, &transport, &reset_request("token"))
        .await;

    assert!(!result.consume_attempted);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    assert!(journal.records().unwrap().is_empty());
}

#[tokio::test]
async fn f2_redemption_and_attempt_metadata_are_durable_before_post() {
    let temp = ResetTempDir::new("reserve-before-post");
    let journal = temp.journal();
    let coordinator = ResetCoordinator::new(journal.clone()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset))
        .with_journal(&journal);
    let now = reset_now();

    let result = coordinator
        .process_tick(
            "acct-reset",
            reset_tick_input(now, reset_facts(100.0, true)),
            &transport,
            &reset_request("handle-a"),
        )
        .await;

    assert!(result.consume_attempted);
    assert!(transport.reservation_visible.load(Ordering::SeqCst));
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
}

async fn wait_for_mock_post(transport: &MockResetTransport) {
    let permit = transport.started.acquire().await.unwrap();
    permit.forget();
}

#[tokio::test]
async fn overlapping_fetches_for_one_account_send_exactly_one_post() {
    let temp = ResetTempDir::new("overlap-one-account");
    let coordinator = Arc::new(ResetCoordinator::new(temp.journal()).unwrap());
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Block(
        ConsumeOutcome::Reset,
    )));
    let now = reset_now();

    let first = {
        let coordinator = Arc::clone(&coordinator);
        let transport = Arc::clone(&transport);
        tokio::spawn(async move {
            coordinator
                .process_tick(
                    "shared-account",
                    reset_tick_input(now, reset_facts(100.0, true)),
                    transport.as_ref(),
                    &reset_request("same-handle"),
                )
                .await
        })
    };
    wait_for_mock_post(&transport).await;
    let second = coordinator
        .process_tick(
            "shared-account",
            reset_tick_input(now, reset_facts(100.0, true)),
            transport.as_ref(),
            &reset_request("same-handle"),
        )
        .await;

    assert!(!second.consume_attempted);
    assert!(second.pending);
    assert!(!second.relax_eligible);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
    transport.release.add_permits(1);
    assert!(first.await.unwrap().consume_attempted);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unresolved_post_is_not_retried_again_in_the_same_tick() {
    let temp = ResetTempDir::new("same-tick-pending");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Error);
    let now = reset_now();

    let first = coordinator
        .process_tick(
            "shared-account",
            reset_tick_input(now, reset_facts(100.0, true)),
            &transport,
            &reset_request("handle-a"),
        )
        .await;
    let second = coordinator
        .process_tick(
            "shared-account",
            reset_tick_input(now, reset_facts(100.0, true)),
            &transport,
            &reset_request("handle-b"),
        )
        .await;

    assert!(first.consume_attempted);
    assert!(!second.consume_attempted);
    assert!(second.pending);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn two_handles_resolving_same_account_send_exactly_one_post() {
    let temp = ResetTempDir::new("two-handles-one-account");
    let coordinator = Arc::new(ResetCoordinator::new(temp.journal()).unwrap());
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Block(
        ConsumeOutcome::AlreadyRedeemed,
    )));
    let now = reset_now();

    let handle_a = {
        let coordinator = Arc::clone(&coordinator);
        let transport = Arc::clone(&transport);
        tokio::spawn(async move {
            coordinator
                .process_tick(
                    "same-account-id",
                    reset_tick_input(now, reset_facts(99.0, true)),
                    transport.as_ref(),
                    &reset_request("handle-a-token"),
                )
                .await
        })
    };
    wait_for_mock_post(&transport).await;
    let handle_b = coordinator
        .process_tick(
            "same-account-id",
            reset_tick_input(now, reset_facts(99.0, true)),
            transport.as_ref(),
            &reset_request("handle-b-token"),
        )
        .await;

    assert!(!handle_b.consume_attempted);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
    transport.release.add_permits(1);
    handle_a.await.unwrap();
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
}

#[test]
fn model_scope_is_all_on_account_wide_fixture_windows() {
    let cases = [
        ("kimi", crate::kimi::tests::fixture_usage(), 4),
        ("muse", crate::muse::tests::fixture_usage(), 2),
        ("cursor", crate::cursor::tests::fixture_usage(), 1),
        ("opencodego", crate::opencodego::tests::fixture_usage(), 3),
        ("ollama", crate::ollama::tests::fixture_usage(), 2),
    ];
    for (provider, usage, count) in cases {
        let scopes: Vec<_> = crate::model::windows(&usage)
            .map(|window| window.model_scope.as_deref())
            .collect();
        assert_eq!(scopes, vec![Some("all"); count], "{provider}");
    }
}

fn primary_percent(entry: &ProviderUsage) -> f64 {
    entry
        .usage
        .as_ref()
        .and_then(|usage| usage.primary.as_ref())
        .expect("test usage has a primary window")
        .used_percent
}

fn full_usage(percent: f64) -> Usage {
    let window = |used_percent: f64, label: &str, minutes| RateWindow {
        window_kind: None,
        used_percent,
        raw_used_percent: None,
        resets_at: Some(format!("2026-07-15T{label}:00Z")),
        window_minutes: Some(minutes),
        used_count: None,
        total_count: None,
        regeneration: None,
        breakdown: None,
        model_scope: None,
    };
    Usage {
        unmetered_pools: None,
        primary: Some(window(percent, "01:00", 300)),
        secondary: Some(window(percent + 1.0, "02:00", 10_080)),
        tertiary: Some(window(percent + 2.0, "03:00", 43_200)),
        extra_rate_windows: Some(vec![ExtraWindow {
            title: Some("model pool".to_string()),
            id: Some("model-1".to_string()),
            window: Some(window(percent + 3.0, "04:00", 60)),
        }]),
    }
}

struct RelaxingProvider {
    name: &'static str,
    eligible: bool,
    usage: Usage,
}

#[async_trait]
impl UsageProvider for RelaxingProvider {
    fn name(&self) -> &str {
        self.name
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        FetchAttempt::success(None, "test", self.usage.clone()).with_relax_eligible(self.eligible)
    }
}

struct LabeledRelaxingProvider;

#[async_trait]
impl UsageProvider for LabeledRelaxingProvider {
    fn name(&self) -> &str {
        "codex-labeled"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        FetchAttempt::success(observed(Some("codex-account")), "test", full_usage(38.0))
            .with_relax_eligible(true)
    }
}

#[tokio::test]
async fn f8_labeled_emission_applies_fresh_relaxation_transform() {
    let registry = Registry::new(vec![Box::new(LabeledRelaxingProvider)]);
    tick(&registry).await;

    let served = registry.get_usage(Some("codex-labeled")).await;
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].account.as_deref(), Some("codex-account"));
    assert_eq!(primary_percent(&served[0]), 0.0);
    assert_eq!(
        slot(&registry, "codex-labeled", "implicit-local")
            .entry
            .as_ref()
            .and_then(|entry| entry.usage.as_ref())
            .and_then(|usage| usage.primary.as_ref())
            .unwrap()
            .used_percent,
        38.0
    );
}

#[tokio::test]
async fn relaxation_is_read_time_only_and_expires_at_the_freshness_horizon() {
    let mut usage = full_usage(41.0);
    usage.primary.as_mut().unwrap().model_scope = Some("all".into());
    let registry = Registry::new(vec![Box::new(RelaxingProvider {
        name: "codex",
        eligible: true,
        usage,
    })]);
    tick(&registry).await;

    let stored = slot(&registry, "codex", "implicit-local");
    let stored_usage = stored.entry.as_ref().unwrap().usage.as_ref().unwrap();
    assert_eq!(stored_usage.primary.as_ref().unwrap().used_percent, 41.0);
    assert_eq!(stored_usage.secondary.as_ref().unwrap().used_percent, 42.0);
    assert_eq!(
        stored_usage.extra_rate_windows.as_ref().unwrap()[0]
            .window
            .as_ref()
            .unwrap()
            .used_percent,
        44.0,
        "the slot must retain raw truth"
    );

    let fresh = registry.get_usage(None).await;
    let fresh_usage = fresh[0].usage.as_ref().unwrap();
    assert_eq!(fresh_usage.primary.as_ref().unwrap().used_percent, 0.0);
    assert_eq!(
        fresh_usage.primary.as_ref().unwrap().model_scope.as_deref(),
        Some("all")
    );
    assert_eq!(fresh_usage.secondary.as_ref().unwrap().used_percent, 0.0);
    assert_eq!(fresh_usage.tertiary.as_ref().unwrap().used_percent, 0.0);
    assert_eq!(
        fresh_usage.extra_rate_windows.as_ref().unwrap()[0]
            .window
            .as_ref()
            .unwrap()
            .used_percent,
        0.0
    );
    // The provider-reported truth rides beside the effective zero so human
    // UIs can display real usage.
    assert_eq!(
        fresh_usage.primary.as_ref().unwrap().raw_used_percent,
        Some(41.0)
    );
    assert_eq!(
        fresh_usage.secondary.as_ref().unwrap().raw_used_percent,
        Some(42.0)
    );
    assert_eq!(
        fresh_usage.tertiary.as_ref().unwrap().raw_used_percent,
        Some(43.0)
    );
    assert_eq!(
        fresh_usage.extra_rate_windows.as_ref().unwrap()[0]
            .window
            .as_ref()
            .unwrap()
            .raw_used_percent,
        Some(44.0)
    );
    assert_eq!(
        fresh_usage.primary.as_ref().unwrap().resets_at,
        stored_usage.primary.as_ref().unwrap().resets_at
    );
    assert_eq!(
        fresh_usage.primary.as_ref().unwrap().window_minutes,
        Some(300)
    );

    let key = SlotKey::new("codex", CredentialHandle::implicit());
    {
        let mut store = registry.store.lock().unwrap();
        let mut stale = store.get(&key).unwrap().clone();
        stale.last_success_at = Some(Instant::now() - FRESH_HORIZON - Duration::from_secs(1));
        let incarnation = stale.incarnation;
        let sequence = stale.attempt_sequence;
        assert!(store.publish_if_current(&key, incarnation, sequence, stale));
    }
    let stale = registry.get_usage(None).await;
    let stale_usage = stale[0].usage.as_ref().unwrap();
    assert_eq!(stale_usage.primary.as_ref().unwrap().used_percent, 41.0);
    assert_eq!(
        stale_usage.primary.as_ref().unwrap().raw_used_percent,
        None,
        "an unrelaxed window must not carry a raw annotation"
    );
    assert_eq!(stale_usage.secondary.as_ref().unwrap().used_percent, 42.0);
    assert_eq!(
        stale_usage.extra_rate_windows.as_ref().unwrap()[0]
            .window
            .as_ref()
            .unwrap()
            .used_percent,
        44.0,
        "a relaxed percentage survived beyond freshness"
    );
}

struct DegradingRelaxProvider {
    calls: AtomicUsize,
}

#[async_trait]
impl UsageProvider for DegradingRelaxProvider {
    fn name(&self) -> &str {
        "codex-degraded"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            FetchAttempt::success(None, "test", full_usage(55.0)).with_relax_eligible(true)
        } else {
            FetchAttempt::failure(None, None, FetchError::NoSession("signed out".to_string()))
        }
    }
}

struct TransientlyFailingRelaxProvider {
    calls: AtomicUsize,
}

#[async_trait]
impl UsageProvider for TransientlyFailingRelaxProvider {
    fn name(&self) -> &str {
        "codex-stale-transient"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            FetchAttempt::success(None, "test", full_usage(62.0)).with_relax_eligible(true)
        } else {
            FetchAttempt::failure(
                None,
                Some("test".to_string()),
                FetchError::Upstream("temporary credits outage".to_string()),
            )
        }
    }
}

#[tokio::test]
async fn timestamp_formatting_runs_after_store_unlock() {
    let registry = Arc::new(registry(&[("format-lock", false, true)]));
    tick(&registry).await;
    let hook_ran = Arc::new(AtomicBool::new(false));

    BEFORE_FETCHED_AT_FORMAT.with(|hook| {
        let registry = Arc::clone(&registry);
        let hook_ran = Arc::clone(&hook_ran);
        *hook.borrow_mut() = Some(Box::new(move || {
            assert!(
                registry.store.try_lock().is_ok(),
                "store lock held during fetched_at formatting"
            );
            hook_ran.store(true, Ordering::SeqCst);
        }));
    });

    let usage = registry.get_usage(Some("format-lock")).await;
    assert_eq!(usage.len(), 1);
    assert!(hook_ran.load(Ordering::SeqCst));
    BEFORE_FETCHED_AT_FORMAT.with(|hook| *hook.borrow_mut() = None);
}

#[tokio::test]
async fn fetched_at_is_stable_for_fresh_and_stale_slot_entries() {
    let registry = Registry::new(vec![Box::new(TransientlyFailingRelaxProvider {
        calls: AtomicUsize::new(0),
    })]);
    tick(&registry).await;

    let fresh = registry.get_usage(Some("codex-stale-transient")).await;
    assert_eq!(fresh.len(), 1);
    let fetched_at = fresh[0].fetched_at.clone().expect("fresh slot timestamp");
    let parsed = chrono::DateTime::parse_from_rfc3339(&fetched_at).unwrap();
    assert!(
        (Utc::now() - parsed.with_timezone(&Utc))
            .num_seconds()
            .abs()
            < 5
    );

    force_due(&registry, "codex-stale-transient");
    tick(&registry).await;
    let stale = registry.get_usage(Some("codex-stale-transient")).await;
    assert_eq!(stale[0].fetched_at.as_deref(), Some(fetched_at.as_str()));
}

/// A provider whose local source is not running keeps serving its last window.
///
/// Some providers read usage from a program on this machine rather than from a
/// stored credential. That program's absence tracks whether someone has an
/// application open, so it comes and goes on a cadence no consumer can see --
/// unlike an absent credential, which is a stable fact about the host and which
/// a consumer may reasonably read as "this provider does not exist here" and
/// act on by discarding what it knows.
///
/// Classifying the two the same way makes such a provider appear and disappear
/// as windows are opened and closed. Treating it as transient keeps the last
/// known window in place across the gap, which is both more useful and more
/// honest: the capacity did not change, only our ability to read it.
/// Succeeds once, then fails with whatever the test asks for.
struct SucceedsThenFailsProvider {
    calls: Mutex<usize>,
    then: fn() -> FetchError,
}

#[async_trait]
impl UsageProvider for SucceedsThenFailsProvider {
    fn name(&self) -> &str {
        "local-lane"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let mut calls = self.calls.lock().unwrap();
        *calls += 1;
        if *calls == 1 {
            FetchAttempt::success(None, "test", Usage::default())
        } else {
            FetchAttempt::failure(None, None, (self.then)())
        }
    }
}

#[tokio::test]
async fn a_provider_whose_local_source_stops_running_keeps_serving_its_window() {
    let registry = Registry::new(vec![Box::new(SucceedsThenFailsProvider {
        calls: Mutex::new(0),
        // The program goes away, as it does when someone closes the editor.
        then: || {
            FetchError::LocalSourceUnavailable(
                "no Antigravity language server or agy CLI process running".to_string(),
            )
        },
    })]);

    tick(&registry).await;
    assert!(
        registry.get_usage(None).await[0].usage.is_some(),
        "fixture must start healthy"
    );

    force_due(&registry, "local-lane");
    tick(&registry).await;

    let after = registry.get_usage(None).await;
    assert_eq!(after.len(), 1);
    assert!(
        after[0].usage.is_some(),
        "the cached window must survive: {:?}",
        after[0].error
    );
    assert!(
        after[0].error.is_none(),
        "a transient failure with a prior healthy window serves it stale rather \
         than replacing it with a degraded entry"
    );
}

/// The same fixture with an absent CREDENTIAL degrades instead.
///
/// This is the behaviour the local-source class deliberately does not share,
/// and asserting it here is what stops the test above from passing merely
/// because this fixture never degrades at all.
#[tokio::test]
async fn a_provider_whose_credential_is_absent_loses_its_window() {
    let registry = Registry::new(vec![Box::new(SucceedsThenFailsProvider {
        calls: Mutex::new(0),
        then: || FetchError::NoSession("no credential".to_string()),
    })]);

    tick(&registry).await;
    force_due(&registry, "local-lane");
    tick(&registry).await;

    let degraded = registry.get_usage(None).await;
    assert_eq!(
        degraded[0].error_class.as_deref(),
        Some("credential_absent"),
        "{:?}",
        degraded[0].error
    );
    assert!(degraded[0].usage.is_none());
}

/// A degraded entry carries the machine-readable class beside its prose.
///
/// The message is prose with no stability promise, and consumers are told not
/// to branch on it. Without the class travelling on the entry, a consumer that
/// needs to separate "nobody configured this provider" from "it is configured
/// and broken" has only the text to match on -- and that coupling breaks
/// silently whenever the wording is improved, in a direction neither side can
/// see: the producer experiences it as writing a clearer error, the consumer as
/// a user being told the wrong remedy.
///
/// Asserted at the wire, not on the slot. The class has been correct on the
/// slot for some time while never reaching a consumer, so "the value is
/// computed" and "the value is published" are separate claims and only the
/// second one matters here.
#[tokio::test]
async fn a_degraded_entry_publishes_its_error_class() {
    // Fails with NoSession, the class a consumer most needs to tell apart: it
    // means nobody logged in, not that anything broke.
    let registry = registry(&[("unconfigured", false, false)]);
    tick(&registry).await;

    let entries = registry.get_usage(None).await;
    assert_eq!(entries.len(), 1);
    assert!(entries[0].error.is_some(), "the fixture must be degraded");
    assert_eq!(
        entries[0].error_class.as_deref(),
        Some("credential_absent"),
        "a degraded entry must name its class, not only its prose"
    );

    // Also checks the wire spelling, which is camelCase and differs from the
    // Rust field name. Serialization skips the field when it is None, so a
    // class that failed to be set produces a response missing the key rather
    // than one carrying null -- and a consumer reading an absent key cannot
    // tell that from a producer too old to send it.
    let json = serde_json::to_value(&entries[0]).unwrap();
    assert_eq!(
        json.get("errorClass").and_then(|v| v.as_str()),
        Some("credential_absent"),
        "published JSON: {json}"
    );
}

/// A healthy entry publishes no class at all.
///
/// The field answers why an entry is degraded, so a healthy entry has nothing
/// to say. Emitting an "ok" sentinel would make every consumer branch on a
/// value that means "ignore me", and absence is already the honest statement.
#[tokio::test]
async fn a_healthy_entry_publishes_no_error_class() {
    let registry = registry(&[("working", false, true)]);
    tick(&registry).await;

    let entries = registry.get_usage(None).await;
    assert_eq!(entries.len(), 1);
    assert!(entries[0].error.is_none(), "the fixture must be healthy");
    assert_eq!(entries[0].error_class, None);

    let json = serde_json::to_value(&entries[0]).unwrap();
    assert!(
        json.get("errorClass").is_none(),
        "a healthy entry must omit the field entirely: {json}"
    );
}

#[tokio::test]
async fn entries_for_a_never_successful_slot_have_no_fetched_at() {
    // Only covers a slot that has NEVER succeeded. A degraded entry whose slot
    // succeeded earlier does carry a timestamp — see the test below, which is
    // the case a credential-poor host cannot produce.
    let registry = registry(&[("pending-or-degraded", false, false)]);
    assert!(registry.get_usage(None).await.is_empty());
    tick(&registry).await;
    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 1);
    assert!(usage[0].fetched_at.is_none());
}

/// A provider whose first fetch succeeds and whose later fetches fail
/// non-transiently, producing a degraded entry on a slot that has a recorded
/// success.
struct SucceedsThenAuthFailsProvider {
    calls: Mutex<usize>,
}

#[async_trait]
impl UsageProvider for SucceedsThenAuthFailsProvider {
    fn name(&self) -> &str {
        "codex"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let mut calls = self.calls.lock().unwrap();
        *calls += 1;
        if *calls == 1 {
            FetchAttempt::success(None, "test", Usage::default())
        } else {
            FetchAttempt::failure(None, None, FetchError::Unauthorized("401".into()))
        }
    }
}

#[tokio::test]
async fn a_degraded_entry_keeps_the_timestamp_of_its_last_success() {
    // The timestamp survives the failure that degrades the entry, so it reports
    // when the provider last SUCCEEDED — not when the error was observed, and not
    // when anything now in the entry was true. Consumers are told this, so it is
    // pinned here: presence of a timestamp says nothing about whether an entry is
    // usable, and the value must not be read as a failure time.
    //
    // This shape cannot be captured from a host lacking the credential, because
    // there every degraded provider has never succeeded and so carries no
    // timestamp at all — which is consistent with the opposite claim and is not
    // evidence for it. It has to be constructed.
    let registry = Registry::new(vec![Box::new(SucceedsThenAuthFailsProvider {
        calls: Mutex::new(0),
    })]);

    tick(&registry).await;
    let healthy = registry.get_usage(Some("codex")).await;
    let first_seen = healthy[0]
        .fetched_at
        .clone()
        .expect("a successful fetch stamps its entry");
    assert!(healthy[0].usage.is_some());

    force_due(&registry, "codex");
    tick(&registry).await;

    let degraded = registry.get_usage(Some("codex")).await;
    assert_eq!(degraded.len(), 1);
    assert!(
        degraded[0].error.is_some() && degraded[0].usage.is_none(),
        "the auth failure must degrade the entry"
    );
    assert_eq!(
        degraded[0].fetched_at.as_deref(),
        Some(first_seen.as_str()),
        "a degraded entry keeps its last success time, so the timestamp dates \
         content that is no longer present and must not be read as usability \
         or as when the failure happened"
    );
}

#[tokio::test]
async fn f8_stale_transient_success_serves_raw_usage_after_failure() {
    let registry = Registry::new(vec![Box::new(TransientlyFailingRelaxProvider {
        calls: AtomicUsize::new(0),
    })]);
    tick(&registry).await;
    assert_eq!(primary_percent(&registry.get_usage(None).await[0]), 0.0);

    force_due(&registry, "codex-stale-transient");
    tick(&registry).await;
    let served = registry.get_usage(Some("codex-stale-transient")).await;
    assert_eq!(served.len(), 1);
    assert_eq!(primary_percent(&served[0]), 62.0);
    let stale = slot(&registry, "codex-stale-transient", "implicit-local");
    assert_eq!(stale.status, SlotStatus::StaleTransient);
    assert!(!stale.relax_eligible);
}

#[tokio::test]
async fn degraded_slots_and_other_providers_never_relax() {
    let registry = Registry::new(vec![
        Box::new(DegradingRelaxProvider {
            calls: AtomicUsize::new(0),
        }),
        Box::new(RelaxingProvider {
            name: "other-provider",
            eligible: false,
            usage: full_usage(31.0),
        }),
    ]);
    tick(&registry).await;
    let initial = registry.get_usage(None).await;
    assert_eq!(
        initial[1]
            .usage
            .as_ref()
            .unwrap()
            .primary
            .as_ref()
            .unwrap()
            .used_percent,
        31.0,
        "a provider that never opted in was transformed"
    );

    force_due(&registry, "codex-degraded");
    tick(&registry).await;
    let degraded = registry.get_usage(Some("codex-degraded")).await;
    assert_eq!(degraded.len(), 1);
    assert!(degraded[0].error.is_some());
    assert!(degraded[0].usage.is_none());
    assert!(!slot(&registry, "codex-degraded", "implicit-local").relax_eligible);
}

#[tokio::test]
async fn reporting_gate_keeps_wall_and_mutation_ticks_raw() {
    let temp = ResetTempDir::new("reporting-wall");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let now = reset_now();
    let facts = reset_facts(100.0, true);
    let result = coordinator
        .process_tick(
            "acct-reset",
            reset_tick_input(now, facts.clone()),
            &transport,
            &reset_request("token"),
        )
        .await;

    assert!(result.consume_attempted);
    assert!(!result.relax_eligible);
    assert!(!reporting_eligible(true, &facts, true, false, true));
}

#[tokio::test]
async fn below_wall_expiry_mutation_tick_is_raw() {
    let temp = ResetTempDir::new("reporting-mutation");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let result = coordinator
        .process_tick(
            "acct-reset",
            reset_tick_input(reset_now(), reset_facts(20.0, false)),
            &transport,
            &reset_request("token"),
        )
        .await;

    assert!(result.trigger.expiry_trigger);
    assert!(result.consume_attempted);
    assert!(
        !result.relax_eligible,
        "mutation tick reported relaxed data"
    );
}

#[tokio::test]
async fn nothing_to_reset_storm_stays_raw_and_respects_spend_bound() {
    let temp = ResetTempDir::new("nothing-storm");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport =
        MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::NothingToReset));
    let now = reset_now();
    let first = coordinator
        .process_tick(
            "acct-reset",
            reset_tick_input(now, reset_facts(100.0, true)),
            &transport,
            &reset_request("token"),
        )
        .await;
    let second = coordinator
        .process_tick(
            "acct-reset",
            reset_tick_input(now + chrono::Duration::minutes(1), reset_facts(100.0, true)),
            &transport,
            &reset_request("token"),
        )
        .await;

    assert_eq!(first.outcome, Some(ConsumeOutcome::NothingToReset));
    assert!(!first.relax_eligible);
    assert!(!second.consume_attempted);
    assert!(!second.relax_eligible);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn spend_bound_delays_mutation_but_not_below_wall_truth_relaxation() {
    let temp = ResetTempDir::new("bound-not-reporting");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let now = reset_now();
    coordinator
        .process_tick(
            "acct-reset",
            reset_tick_input(now, reset_facts(100.0, true)),
            &transport,
            &reset_request("token"),
        )
        .await;

    let mut below_wall =
        reset_tick_input(now + chrono::Duration::minutes(1), reset_facts(20.0, false));
    below_wall.earliest_expiry = Some(now + chrono::Duration::days(1));
    let result = coordinator
        .process_tick(
            "acct-reset",
            below_wall,
            &transport,
            &reset_request("token"),
        )
        .await;
    assert!(!result.consume_attempted);
    assert!(result.relax_eligible);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
}

#[test]
fn corrupt_journal_prevents_reset_coordinator_construction() {
    let temp = ResetTempDir::new("corrupt-process");
    let journal = temp.journal();
    std::fs::write(journal.path(), b"{").unwrap();

    assert!(ResetCoordinator::new(journal).is_err());
}

#[cfg(unix)]
#[test]
fn f5_read_only_journal_parent_disarms_before_reporting_can_relax() {
    use std::os::unix::fs::PermissionsExt;

    let temp = ResetTempDir::new("read-only-journal");
    let parent = temp.journal().path().parent().unwrap().to_path_buf();
    let original = std::fs::metadata(&parent).unwrap().permissions();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o555)).unwrap();
    let result = ResetCoordinator::new(temp.journal());
    std::fs::set_permissions(&parent, original).unwrap();

    assert!(result.is_err());
}

struct CreditsFailurePathProvider {
    transport: MockResetTransport,
}

#[async_trait]
impl UsageProvider for CreditsFailurePathProvider {
    fn name(&self) -> &str {
        "codex-credits-failure"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        let usage_snapshot = crate::codex::normalize_usage_snapshot(
            br#"{"rate_limit":{"primary_window":{"used_percent":73.0},"limit_reached":false}}"#,
        )
        .unwrap();
        let credits = self.transport.fetch_credits(&reset_request("token")).await;
        match crate::codex::normalize_credits_tick(credits, Utc::now()) {
            Ok(_) => panic!("the mock credits request unexpectedly armed the provider"),
            Err(_) => crate::codex::unarmed_usage_attempt(
                observed(Some("acct-reset")),
                "oauth",
                usage_snapshot,
                Utc::now(),
            ),
        }
    }
}

#[tokio::test]
async fn f8_credits_get_failure_follows_provider_path_and_keeps_raw_percentages() {
    let registry = Registry::new(vec![Box::new(CreditsFailurePathProvider {
        transport: MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset))
            .credits_failure(),
    })]);
    tick(&registry).await;
    let served = registry.get_usage(None).await;
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].account.as_deref(), Some("acct-reset"));
    assert_eq!(primary_percent(&served[0]), 73.0);
    assert!(!slot(&registry, "codex-credits-failure", "implicit-local").relax_eligible);
}

#[tokio::test]
async fn f6_missing_limit_reached_never_relaxes_even_at_low_usage() {
    let snapshot = crate::codex::normalize_usage_snapshot(
        br#"{"rate_limit":{"primary_window":{"used_percent":10.0,"reset_at":1900000000,"limit_window_seconds":3600}}}"#,
    )
    .unwrap();
    assert_eq!(snapshot.limit_reached, None);
    let facts = UsageFacts::from_usage(&snapshot.usage, snapshot.limit_reached);
    assert!(!facts.at_wall);
    assert!(!facts.below_wall());

    let temp = ResetTempDir::new("missing-wall-evidence");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let mut input = reset_tick_input(reset_now(), facts);
    input.earliest_expiry = Some(input.now + chrono::Duration::days(20));
    let result = coordinator
        .process_tick("acct-reset", input, &transport, &reset_request("token"))
        .await;
    assert!(!result.relax_eligible);
    assert!(!result.consume_attempted);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
}

#[test]
fn f3_trigger_uses_earliest_credit_outside_the_safety_margin() {
    let now = reset_now();
    let credit = |id: &str, expiry: chrono::DateTime<Utc>| {
        format!(
            r#"{{"id":"{id}","reset_type":"codex_rate_limits","status":"available","expires_at":"{}"}}"#,
            expiry.to_rfc3339()
        )
    };
    let mixed = normalize_credits(
        format!(
            r#"{{"credits":[{},{}],"available_count":2}}"#,
            credit("inside-margin", now + chrono::Duration::seconds(30)),
            credit("healthy", now + chrono::Duration::days(20))
        )
        .as_bytes(),
    )
    .unwrap();
    let mixed_expiry =
        crate::codex::reset_trigger_credit(&mixed, now).map(|credit| credit.expires_at);
    let mixed_trigger = evaluate_trigger(&TriggerInput {
        armed: mixed_expiry.is_some(),
        now,
        earliest_expiry: mixed_expiry,
        auto_use_resets_secs: 24 * 60 * 60,
        any_used_floor: true,
        at_wall: false,
        pending: false,
        spend_bound_allows: true,
        before_post_cutoff: true,
        sibling_has_headroom: false,
        account_wall_redemption_allowed: false,
        exhaustion_deferred: false,
    });
    assert!(!mixed_trigger.expiry_trigger);
    assert!(!mixed_trigger.fire);

    let near = normalize_credits(
        format!(
            r#"{{"credits":[{},{}],"available_count":2}}"#,
            credit("healthy-far", now + chrono::Duration::days(20)),
            credit("healthy-near", now + chrono::Duration::hours(12))
        )
        .as_bytes(),
    )
    .unwrap();
    let near_expiry =
        crate::codex::reset_trigger_credit(&near, now).map(|credit| credit.expires_at);
    assert!(
        evaluate_trigger(&TriggerInput {
            armed: near_expiry.is_some(),
            now,
            earliest_expiry: near_expiry,
            auto_use_resets_secs: 24 * 60 * 60,
            any_used_floor: true,
            at_wall: false,
            pending: false,
            spend_bound_allows: true,
            before_post_cutoff: true,
            sibling_has_headroom: false,
            account_wall_redemption_allowed: false,
            exhaustion_deferred: false,
        })
        .fire
    );
}

/// Every opaque upstream constant keeps its pinned upstream value. Values were
/// checked against CodexBar v0.74.0, and the expected values live here so a
/// public checkout needs no internal research to check the port.
///
/// A rotated constant can look like an upstream outage. Each is asserted by
/// name, so a rename fails to compile here rather than silently dropping a row.
/// The definitions carry an `OPAQUE-UPSTREAM-CONSTANT` note; a new one belongs
/// in this list.
#[test]
fn every_opaque_upstream_constant_keeps_its_pinned_value() {
    assert_eq!(
        crate::opencode::WORKSPACES_SERVER_ID,
        "def39973159c7f0483d8793a822b8dbb10d067e12c65455fcb4608459ba0234f"
    );
    assert_eq!(
        crate::opencode::SUBSCRIPTION_SERVER_ID,
        "7abeebee372f304e050aaaf92be863f4a86490e382f8c79db68fd94040d691b4"
    );
    assert_eq!(
        crate::opencode::BILLING_SERVER_ID,
        "c83b78a614689c38ebee981f9b39a8b377716db85c1fd7dbab604adc02d3313d"
    );
    assert_eq!(crate::anthropic::BETA_HEADER, "oauth-2025-04-20");
    assert_eq!(
        crate::stepfun::OASIS_WEB_ID,
        "c8a1002d2c457e758785a9979832217c7c0b884c"
    );
    assert_eq!(
        crate::opencodego::CONSOLE_WORKSPACES_PATH,
        "/console/api/orgs"
    );
    assert_eq!(
        crate::opencodego::CONSOLE_GO_STATUS_PATH,
        "/console/api/go/status"
    );
    assert_eq!(crate::opencodego::CONSOLE_WORKSPACE_HEADER, "x-org-id");
}

/// Spent and about-to-expire credit lists yield no usable expiry.
///
/// This checks `earliest_usable_expiry` only. What a spent account then
/// publishes is tested in
/// `an_account_with_no_credits_left_publishes_its_real_usage`.
#[test]
fn spent_and_expiring_credit_lists_yield_no_usable_expiry() {
    let now = reset_now();
    let zero = normalize_credits(br#"{"credits":[],"available_count":0}"#).unwrap();
    assert_eq!(zero.earliest_usable_expiry(now), None);

    let expiring = normalize_credits(
        br#"{
            "credits": [{
                "id": "credit-soon",
                "status": "available",
                "expires_at": "2026-07-14T12:00:30Z"
            }],
            "available_count": 1
        }"#,
    )
    .unwrap();
    assert_eq!(expiring.earliest_usable_expiry(now), None);
}

#[tokio::test]
async fn consume_response_codes_http_error_and_timeout_are_fail_closed() {
    for outcome in [
        ConsumeOutcome::Reset,
        ConsumeOutcome::NothingToReset,
        ConsumeOutcome::NoCredit,
        ConsumeOutcome::AlreadyRedeemed,
    ] {
        let temp = ResetTempDir::new(outcome.as_code());
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(outcome));
        let result = coordinator
            .process_tick(
                "acct-reset",
                reset_tick_input(reset_now(), reset_facts(100.0, true)),
                &transport,
                &reset_request("token"),
            )
            .await;
        assert_eq!(result.outcome, Some(outcome));
        assert!(!result.pending);
        assert!(!result.relax_eligible);
    }

    let error_temp = ResetTempDir::new("http-error");
    let error_coordinator = ResetCoordinator::new(error_temp.journal()).unwrap();
    let error_transport = MockResetTransport::new(MockConsumeBehavior::Error);
    let error_result = error_coordinator
        .process_tick(
            "acct-reset",
            reset_tick_input(reset_now(), reset_facts(100.0, true)),
            &error_transport,
            &reset_request("token"),
        )
        .await;
    assert!(error_result.consume_attempted);
    assert!(error_result.pending);
    assert_eq!(error_result.outcome, None);
    assert!(!error_result.relax_eligible);

    let timeout_temp = ResetTempDir::new("timeout");
    let timeout_coordinator = ResetCoordinator::new(timeout_temp.journal()).unwrap();
    let timeout_transport = MockResetTransport::new(MockConsumeBehavior::Hang);
    let timeout_result = timeout_coordinator
        .process_tick_with_timeout(
            "acct-reset",
            reset_tick_input(reset_now(), reset_facts(100.0, true)),
            &timeout_transport,
            &reset_request("token"),
            Duration::from_millis(10),
        )
        .await;
    assert!(timeout_result.consume_attempted);
    assert!(timeout_result.pending);
    assert_eq!(timeout_result.outcome, None);
    assert!(!timeout_result.relax_eligible);
}

#[test]
fn credits_date_header_is_the_arming_clock_when_valid() {
    let local = Utc.with_ymd_and_hms(2026, 7, 10, 1, 2, 3).single().unwrap();
    let server = response_now(Some("Tue, 14 Jul 2026 12:00:00 GMT"), local);
    assert_eq!(server, reset_now());
    assert_eq!(response_now(Some("not-a-date"), local), local);
}

#[test]
fn credits_normalizer_matches_live_captured_contract() {
    let credits = normalize_credits(
        br#"{
            "credits": [
                {
                    "id": "rc_01",
                    "reset_type": "codex_rate_limits",
                    "status": "available",
                    "granted_at": "2026-06-14T12:00:00Z",
                    "expires_at": "2026-07-14T13:00:01Z",
                    "redeem_started_at": null,
                    "redeemed_at": null,
                    "title": "Full reset",
                    "description": "Reset Codex rate limits"
                },
                {
                    "id": "rc_02",
                    "reset_type": "codex_rate_limits",
                    "status": "redeemed",
                    "granted_at": "2026-06-01T12:00:00Z",
                    "expires_at": "2026-07-01T12:00:00Z",
                    "redeem_started_at": "2026-06-20T12:00:00Z",
                    "redeemed_at": "2026-06-20T12:00:01Z",
                    "title": "Full reset",
                    "description": "Reset Codex rate limits"
                }
            ],
            "available_count": 1
        }"#,
    )
    .unwrap();

    assert_eq!(credits.reported_available_count, 1);
    assert_eq!(credits.available.len(), 1);
    assert_eq!(credits.available[0].id, "rc_01");
    assert_eq!(
        credits.available[0].expires_at,
        Utc.with_ymd_and_hms(2026, 7, 14, 13, 0, 1)
            .single()
            .unwrap()
    );
    assert_eq!(credits.saved_resets().available_count, 1);
    // Nine fractional digits even though this expiry is a whole second. The
    // captured payload is the evidence that the truncating default reaches real
    // data: upstream credit expiries land on whole seconds routinely, so under
    // `to_rfc3339` this string had no fractional part while a sibling with
    // non-zero nanoseconds carried nine digits, and one instant had two
    // spellings on the same response.
    assert_eq!(
        credits.saved_resets().soonest_expires_at.as_deref(),
        Some("2026-07-14T13:00:01.000000000+00:00")
    );
    assert_eq!(credits.saved_resets().credits.len(), 1);
}

#[tokio::test]
async fn a_saturated_provider_still_advances_its_later_handles() {
    // Enough due providers to fill the concurrency cap on the first pass, so each
    // provider gets roughly one admission per turn while holding two due handles.
    //
    // This is the pressure case: if admission order were fixed, the same handle
    // would be taken every turn and the second would never be reached, leaving it
    // permanently unattempted. An unattempted handle has no resolved account, and
    // the read path collapses a provider to a single unlabeled entry unless every
    // handle resolves one — so the visible cost is that the provider's accounts
    // stop being reported separately.
    let provider_count = refresh::CONCURRENCY_CAP + 1;
    let calls: Vec<_> = (0..provider_count)
        .map(|_| Arc::new(AtomicUsize::new(0)))
        .collect();
    let providers: Vec<Box<dyn UsageProvider>> = (0..provider_count)
        .map(|index| {
            Box::new(CursorProvider {
                name: format!("provider-{index:02}"),
                handles: 2,
                calls: Arc::clone(&calls[index]),
            }) as Box<dyn UsageProvider>
        })
        .collect();
    let registry = Registry::new(providers);

    // Sustained pressure: a handle that was just refreshed falls due again before
    // the next turn, which is what a refresh interval shorter than a full turn
    // looks like. Slots that have NOT been attempted keep their original due time,
    // because nothing has refreshed them — overwriting it would erase how long
    // they have been waiting, which is the signal fair admission depends on.
    for _ in 0..6 {
        tick(&registry).await;
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            if slot.last_success_at.is_none() {
                continue;
            }
            slot.next_due_at = Instant::now();
            let incarnation = slot.incarnation;
            let attempt_sequence = slot.attempt_sequence;
            assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
        }
    }

    let store = registry.store.lock().unwrap();
    let never_attempted: Vec<_> = store
        .snapshot()
        .into_iter()
        .filter(|(_, slot)| slot.status == SlotStatus::Pending)
        .map(|(key, _)| format!("{}/{}", key.provider, key.handle.stable_id()))
        .collect();

    assert!(
        never_attempted.is_empty(),
        "every handle must eventually be admitted under sustained pressure; \
         these were never attempted: {never_attempted:?}"
    );
}

/// Two handles resolving the same account, both serving stale data after their
/// own transient failures, with different observation ages.
struct StaleDuplicateProvider;

#[async_trait]
impl UsageProvider for StaleDuplicateProvider {
    fn name(&self) -> &str {
        "stale-dup"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        // Deliberately ordered so the handle carrying the OLDER snapshot sorts
        // first: if selection fell back to handle order, it would win.
        Ok(vec![handle("A-early"), handle("B-late")])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let used_percent = if handle.stable_id() == "A-early" {
            10.0
        } else {
            90.0
        };
        let usage = Usage {
            primary: Some(RateWindow {
                window_kind: None,
                used_percent,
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
        };
        FetchAttempt::success(observed(Some("shared")), "test", usage)
    }
}

/// The same two handles, but the newer snapshot reports LESS usage.
///
/// Reachable whenever a window resets between two fetches, which is the routine
/// case for a five-hour window on a duplicated account.
struct ResetDuplicateProvider;

#[async_trait]
impl UsageProvider for ResetDuplicateProvider {
    fn name(&self) -> &str {
        "reset-dup"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![handle("A-early"), handle("B-late")])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        // The older handle saw the window nearly full; the newer one saw it
        // after the reset.
        let used_percent = if handle.stable_id() == "A-early" {
            95.0
        } else {
            4.0
        };
        let usage = Usage {
            primary: Some(RateWindow {
                window_kind: None,
                used_percent,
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
        };
        FetchAttempt::success(observed(Some("shared")), "test", usage)
    }
}

/// Recency decides the duplicate, even when the newer snapshot reports less.
///
/// Two handles can resolve the same account, and when both are stale-serving
/// the tiebreak is which observation is more recent. It is tempting to justify
/// that by saying usage only grows within a window, so the older snapshot
/// understates pressure — but a window that resets between the two fetches
/// makes the newer snapshot lower, and it is still the one to serve, because
/// the older one describes a state the account has left.
///
/// Without this case a rule of "prefer the higher percent" passes every other
/// test, and it would pin an account at its pre-reset figure until the older
/// handle succeeded again.
#[tokio::test]
async fn duplicate_account_serves_the_newer_observation_after_a_reset() {
    let registry = Registry::new(vec![Box::new(ResetDuplicateProvider)]);
    tick(&registry).await;

    {
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            slot.status = SlotStatus::StaleTransient;
            let age_secs = if key.handle.stable_id() == "A-early" {
                600
            } else {
                5
            };
            slot.last_success_at = Some(Instant::now() - Duration::from_secs(age_secs));
            let incarnation = slot.incarnation;
            let attempt_sequence = slot.attempt_sequence;
            assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
        }
    }

    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 1, "one entry per account");
    assert_eq!(
        usage[0]
            .usage
            .as_ref()
            .and_then(|usage| usage.primary.as_ref())
            .map(|window| window.used_percent),
        Some(4.0),
        "the newer observation must win even when it reports less usage"
    );
}

#[tokio::test]
async fn duplicate_account_with_equal_status_serves_the_newer_observation() {
    let registry = Registry::new(vec![Box::new(StaleDuplicateProvider)]);
    tick(&registry).await;

    // Both slots end up stale-serving, but one observation is ten minutes older
    // than the other. The newer one wins because it is newer, not because of
    // what it reports: the older snapshot describes a state the account has
    // already left, and only the newer one can reflect a reset.
    {
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            slot.status = SlotStatus::StaleTransient;
            let age_secs = if key.handle.stable_id() == "A-early" {
                600
            } else {
                5
            };
            slot.last_success_at = Some(Instant::now() - Duration::from_secs(age_secs));
            let incarnation = slot.incarnation;
            let attempt_sequence = slot.attempt_sequence;
            assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
        }
    }

    let usage = registry.get_usage(None).await;
    assert_eq!(usage.len(), 1, "one entry per account");
    assert_eq!(
        usage[0]
            .usage
            .as_ref()
            .and_then(|usage| usage.primary.as_ref())
            .map(|window| window.used_percent),
        Some(90.0),
        "the newer observation must win; serving the older one understates usage"
    );
}

#[tokio::test]
async fn a_provider_that_resolves_no_handle_is_named_rather_than_skipped() {
    // A provider whose credential enumeration keeps failing holds no slots, so it
    // lands in none of the fresh/stale/degraded buckets while still counting
    // toward providers_total. Skipping it silently would let the buckets
    // under-sum, and "configured but never came up" would read as an absence
    // rather than as a problem worth acting on.
    let provider = EnumerationProvider {
        handles: Arc::new(Mutex::new(vec![handle("H1")])),
        fail_enumeration: Arc::new(Mutex::new(true)),
        calls: Arc::new(Mutex::new(HashMap::new())),
    };
    let registry = Registry::new(vec![Box::new(provider)]);

    // Before the first tick every provider legitimately has no slots yet, so
    // reporting then would name all of them for the first seconds after start.
    assert!(
        registry.health().without_handles.is_empty(),
        "a provider must not be reported as handle-less before the refresher runs"
    );

    tick(&registry).await;

    let health = registry.health();
    assert_eq!(
        health.without_handles,
        vec!["enumerated"],
        "a provider that resolved no handle must be visible by name"
    );
    assert_eq!(health.fresh + health.stale + health.degraded.len(), 0);
    assert_eq!(
        health.providers_total, 1,
        "it still counts in the total, which is why its absence must be reported"
    );
}

#[tokio::test]
async fn an_ineligible_slot_is_served_raw_even_when_fresh() {
    // The relaxation transform GRANTS a capacity claim: it reports 0% used while
    // the provider actually reported far more, so that a router treats the account
    // as having room. Two conditions must BOTH hold before that claim is made —
    // the slot opted in, and it is fresh.
    //
    // This pins the opt-in half directly. The freshness half has its own test, but
    // dropping the eligibility check reddened only unrelated happy-path tests,
    // which means the condition was defended by accident rather than on purpose.
    // A grant that is only incidentally guarded is one refactor away from being
    // handed out unearned, and the failure is silent: the wire would assert spare
    // capacity that does not exist.
    let registry = Registry::new(vec![Box::new(RelaxingProvider {
        name: "never-opted-in",
        eligible: false,
        usage: full_usage(88.0),
    })]);
    tick(&registry).await;

    let entries = registry.get_usage(Some("never-opted-in")).await;
    let primary = entries[0]
        .usage
        .as_ref()
        .expect("a healthy window")
        .primary
        .as_ref()
        .expect("primary window");

    assert_eq!(
        primary.used_percent, 88.0,
        "a slot that never opted in must be served exactly as the provider reported"
    );
    assert_eq!(
        primary.raw_used_percent, None,
        "the raw annotation marks a relaxed window, so an untransformed one must \
         not carry it"
    );
}

struct LabeledIneligibleProvider;

#[async_trait]
impl UsageProvider for LabeledIneligibleProvider {
    fn name(&self) -> &str {
        "codex-labeled-ineligible"
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        FetchAttempt::success(observed(Some("codex-account")), "test", full_usage(73.0))
    }
}

#[tokio::test]
async fn an_ineligible_labeled_slot_is_served_raw() {
    // The labeled path is where banked resets actually operate, since arming
    // requires a resolved account. It has a test proving it DOES relax when the
    // slot opted in; this pins the other side, that it does not otherwise.
    //
    // Both emission paths grant the same claim and each needs its own guard: a
    // test on one says nothing about the other, and the labeled branch is the one
    // that matters most, because a router reads a labeled entry as a specific
    // account's spare capacity.
    let registry = Registry::new(vec![Box::new(LabeledIneligibleProvider)]);
    tick(&registry).await;

    let served = registry.get_usage(Some("codex-labeled-ineligible")).await;
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].account.as_deref(), Some("codex-account"));
    assert_eq!(
        primary_percent(&served[0]),
        73.0,
        "a labeled slot that never opted in must report the provider's own number"
    );
}

#[tokio::test]
async fn a_labeled_entry_is_withheld_while_its_identity_is_in_flux() {
    // Attaching an account to an entry GRANTS a claim: it says this usage
    // belongs to that account, and a consumer routes and meters on it. The claim
    // must be withheld while identity is unconfirmed, because the alternative is
    // attributing one account's usage to another — the most expensive thing this
    // module can get wrong, and undetectable downstream.
    //
    // The unlabeled path has its own test for this. The labeled path is the one
    // that carries an account on the wire, so it needs its own: the guards are
    // separate expressions and a test on one proves nothing about the other.
    let registry = Registry::new(vec![Box::new(LabeledRelaxingProvider)]);
    tick(&registry).await;
    assert_eq!(
        registry.get_usage(Some("codex-labeled")).await.len(),
        1,
        "precondition: the account resolved and is served"
    );

    let key = SlotKey::new("codex-labeled", CredentialHandle::implicit());
    {
        let mut store = registry.store.lock().unwrap();
        let mut slot = store.get(&key).unwrap().clone();
        assert!(
            slot.entry.is_some(),
            "a cached entry is what makes this a risk"
        );
        assert!(
            slot.account_id().is_some(),
            "precondition: an account label exists to be withheld"
        );
        slot.label_in_flux = true;
        let incarnation = slot.incarnation;
        let attempt_sequence = slot.attempt_sequence;
        assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
    }

    assert!(
        registry.get_usage(Some("codex-labeled")).await.is_empty(),
        "a cached entry whose identity is unconfirmed must not be served under \
         its previous account label"
    );
}

/// Two lanes of one provider, both healthy, publishing different window sets.
///
/// The windows are named so the selected lane is identifiable. Two lanes can
/// describe the same account at different granularities: `antigravity` reads
/// per-pool detail from a local process and pooled summaries from its cloud API,
/// folding a flat per-model response back into pools, so the two do not publish
/// an identical set of windows.
struct TwoLaneProvider;

fn named_window(id: &str) -> Usage {
    Usage {
        extra_rate_windows: Some(vec![crate::model::ExtraWindow {
            id: Some(id.to_string()),
            title: Some(id.to_string()),
            window: Some(crate::model::RateWindow {
                window_kind: None,
                used_percent: 10.0,
                raw_used_percent: None,
                resets_at: None,
                window_minutes: None,
                used_count: None,
                total_count: None,
                regeneration: None,
                breakdown: None,
                model_scope: None,
            }),
        }]),
        ..Usage::default()
    }
}

#[async_trait]
impl UsageProvider for TwoLaneProvider {
    fn name(&self) -> &str {
        "two-lane"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![
            CredentialHandle::implicit(),
            CredentialHandle::scoped("remote:lane", "oauth"),
        ])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        // Neither lane resolves an account id, which is the case for a provider
        // whose upstream does not identify the account -- so both entries are
        // unlabeled and the read path must pick exactly one.
        let lane = if handle.is_local() { "local" } else { "remote" };
        FetchAttempt::success(observed(None), "test", named_window(lane))
    }
}

/// When both lanes of one provider are healthy, the local lane is served.
///
/// Two handles that resolve no account are indistinguishable to a consumer, so
/// exactly one entry is published and something has to choose it. Freshness and
/// health decide first; when those tie -- which is the ordinary case once both
/// lanes are working -- the tie is broken toward the local one.
///
/// This became observable only once a provider gained two lanes that report
/// DIFFERENT window sets. While every provider's lanes published the same shape,
/// the choice could not be seen from the wire and any order looked correct. Now
/// the winner decides which windows a consumer receives, so leaving it to handle
/// ordering would make the published shape depend on an incidental detail.
///
/// Local is preferred because it does not spend a credential: it reads a process
/// or file on this machine, where the other lane costs a vault lookup and a
/// network round trip to learn the same thing.
#[tokio::test]
async fn the_local_lane_wins_when_both_lanes_of_a_provider_are_healthy() {
    let registry = Registry::new(vec![Box::new(TwoLaneProvider)]);
    tick(&registry).await;

    let entries = registry.get_usage(Some("two-lane")).await;

    // Exactly one entry: two unlabeled entries for one provider are
    // indistinguishable to anything keying on (provider, account).
    assert_eq!(entries.len(), 1, "{entries:#?}");

    let ids: Vec<&str> = entries[0]
        .usage
        .as_ref()
        .and_then(|usage| usage.extra_rate_windows.as_ref())
        .map(|extras| extras.iter().filter_map(|x| x.id.as_deref()).collect())
        .unwrap_or_default();
    assert_eq!(
        ids,
        vec!["local"],
        "the remote lane won a tie against local"
    );
}

/// The provider count stated in the matrix is the count the registry builds.
///
/// A number restated in prose drifts silently: the registry gains a provider,
/// the sentence does not, and nothing disagrees. This one was already wrong by
/// one -- written by counting `Box::new` lines in the registry source, which
/// also matches a `Box::new` that wraps a fetch outcome and registers nothing.
///
/// Checked here rather than noted, because a claim about another file is a
/// comment pretending to be a guarantee until something compares the two. The
/// assertion names both sides so a failure says which to change: adding a
/// provider should update the sentence, not this test.
#[test]
fn the_documented_provider_count_matches_the_registry() {
    let registered = Registry::with_defaults(crate::config::QuotaConfig::default(), None)
        .provider_names()
        .len();

    let matrix = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/provider-matrix.md"),
    )
    .expect("provider-matrix.md must be readable from the crate directory");

    let stated: usize = matrix
        .split_once(" providers registered")
        .and_then(|(before, _)| {
            before
                .rsplit(|c: char| !c.is_ascii_digit())
                .find(|token| !token.is_empty())
                .and_then(|token| token.parse().ok())
        })
        .expect("the matrix must state a provider count as `<N> providers registered`");

    assert_eq!(
        stated, registered,
        "docs/provider-matrix.md states {stated} providers and the registry builds \
         {registered}; update the matrix sentence when adding or removing a provider"
    );
}

/// A credential reaching no account is named in health, not just in the array.
///
/// The provider serves normally, so it lands in `fresh` and every count on the
/// snapshot reads healthy. The only other evidence is its absence from
/// `completeProviders` on `usage.get` — a signal a reader has to know to look
/// for, on a different call. This is the surface an operator sees without
/// asking for anything.
///
/// The state is the one a handle enters when its credential is deleted while
/// the handle stays configured: it can never resolve again and nothing about it
/// changes on its own.
#[tokio::test]
async fn a_credential_reaching_no_account_is_named_in_health() {
    // Vault handles: the metric is about an enumerated credential, so a
    // fixture built only from implicit local lanes would exercise the wrong shape and
    // pass for the wrong reason.
    let provider =
        CompletenessProvider::new(&["H1", "H2"], &[("H1", Some("A")), ("H2", Some("B"))]);
    *provider.handles.lock().unwrap() = Ok(vec![
        CredentialHandle::new("H1"),
        CredentialHandle::scoped("H2", "oauth"),
    ]);
    let fail = Arc::clone(&provider.fail);
    let labels = Arc::clone(&provider.labels);
    let registry = Registry::new(vec![Box::new(provider)]);

    fail.lock().unwrap().insert("H2".to_string());
    labels.lock().unwrap().insert("H2".into(), None);
    tick(&registry).await;

    let health = registry.health();
    assert_eq!(
        health.handles_without_account,
        vec!["complete".to_string()],
        "a credential reaching no account must be named"
    );
    // Still counted exactly once in the buckets: this line sits beside the
    // conservation identity rather than inside it.
    assert_eq!(
        health.fresh, 1,
        "the provider is serving and counts as fresh"
    );
    assert!(health.degraded.is_empty(), "and is not a fault");

    // Silent when every handle resolves, or the line would name every
    // multi-account provider and stop being a signal.
    //
    // A second registry rather than repairing this one: a non-transient failure
    // puts the slot on a fixed multi-minute backoff, so another tick here would
    // not re-fetch it and the control would be testing the backoff instead of
    // the metric.
    let healthy = Registry::new(vec![Box::new(CompletenessProvider::new(
        &["H1", "H2"],
        &[("H1", Some("A")), ("H2", Some("B"))],
    ))]);
    tick(&healthy).await;
    assert!(
        healthy.health().handles_without_account.is_empty(),
        "a provider whose credentials all resolve must not be named"
    );

    // Silent for an implicit local lane that resolves nothing. Most providers
    // ship one -- an environment variable or a file path -- and it exists
    // whether or not anyone uses it. An unconfigured local lane may fail without
    // an identity while another enumerated handle from the provider still serves;
    // that is not an account-identity fault.
    let mixed = CompletenessProvider::new(&["V1", "L1"], &[("V1", Some("A")), ("L1", None)]);
    *mixed.handles.lock().unwrap() =
        Ok(vec![CredentialHandle::scoped("V1", "oauth"), handle("L1")]);
    mixed.fail.lock().unwrap().insert("L1".to_string());
    let with_local = Registry::new(vec![Box::new(mixed)]);
    tick(&with_local).await;
    let local_health = with_local.health();
    assert!(
        local_health.handles_without_account.is_empty(),
        "an unconfigured local lane beside a serving vault handle must not be named"
    );
    assert_eq!(
        local_health.fresh, 1,
        "and the provider is serving, so the control is not vacuous"
    );

    // Silent for a provider that serves usage while resolving no identity. Many
    // upstreams return no account id at all, so their entries are healthy and
    // permanently unlabeled — naming those would put most of the registry on
    // this line on every host and make it noise. The line is about a credential
    // that FAILED to reach an account, not one whose upstream has no account to
    // name.
    let anonymous = Registry::new(vec![Box::new(CompletenessProvider::new(
        &["H1"],
        &[("H1", None)],
    ))]);
    tick(&anonymous).await;
    let anonymous_health = anonymous.health();
    assert!(
        anonymous_health.handles_without_account.is_empty(),
        "a healthy provider that reports no account id must not be named"
    );
    assert_eq!(
        anonymous_health.fresh, 1,
        "and it is serving, so the control is not vacuous"
    );

    // NAMED when a vault handle SERVES while resolving nothing and a sibling
    // resolves fine. This arm was missing until an antigravity record lost its
    // identity: the metric stayed empty through that whole incident, because it
    // required a FAILURE and the handle was serving perfectly.
    //
    // Serving is the more damaging half. An identity-less handle that carries
    // usage trips the emission gate, which collapses every sibling for the
    // provider into ONE UNLABELLED ROW so that two handles cannot publish the
    // same account twice. One record without an account id therefore strips the
    // label off a sibling that resolved its own identity, and withholds the
    // provider from `complete_providers` so no consumer may prune its accounts.
    // Nothing else on the snapshot says so: the provider is fresh, degraded is
    // empty, and the wire looks like a provider that simply has one account.
    let anonymising = CompletenessProvider::new(&["V1", "H2"], &[("V1", None), ("H2", Some("B"))]);
    *anonymising.handles.lock().unwrap() =
        Ok(vec![CredentialHandle::scoped("V1", "oauth"), handle("H2")]);
    let collapsing = Registry::new(vec![Box::new(anonymising)]);
    tick(&collapsing).await;
    let collapsing_health = collapsing.health();
    assert_eq!(
        collapsing_health.handles_without_account,
        vec!["complete".to_string()],
        "a serving handle that anonymises a labelled sibling must be named"
    );
    assert_eq!(
        collapsing_health.fresh, 1,
        "and the provider is serving, so nothing else on the snapshot reports it"
    );
    assert!(
        collapsing_health.degraded.is_empty(),
        "and it is not a fault, which is why it needs its own line"
    );

    // Named also when the sibling that resolves is another vault sign-in, whether
    // the unnamed one serves or fails.
    for fails in [false, true] {
        let siblings = CompletenessProvider::new(&["V1", "V2"], &[("V1", None), ("V2", Some("B"))]);
        *siblings.handles.lock().unwrap() = Ok(vec![
            CredentialHandle::scoped("V1", "oauth"),
            CredentialHandle::scoped("V2", "oauth"),
        ]);
        if fails {
            siblings.fail.lock().unwrap().insert("V1".to_string());
        }
        let registry = Registry::new(vec![Box::new(siblings)]);
        tick(&registry).await;
        assert_eq!(
            registry.health().handles_without_account,
            vec!["complete".to_string()],
            "a sign-in without an account beside a named one, failing: {fails}"
        );
    }

    // Silent for a VAULT handle that serves while resolving nothing when NO
    // sibling resolves either. This is the control for the serving arm above,
    // and it is the load-bearing one: it proves the arm does not fire on the
    // ordinary permanent state of a lane whose upstream has no account to name.
    //
    // The `anonymous` control below cannot do this job. `is_local()` is true for
    // every handle except a vault one, so a plain named handle returns false
    // before the arm is reached -- it is vacuous here, which is why widening the
    // arm to fire unconditionally reddened nothing until this case existed.
    //
    // Without the sibling gate this fires forever on every such lane, and a
    // number that is never zero when nothing is wrong stops being read.
    let all_anonymous = CompletenessProvider::new(&["V1", "V2"], &[("V1", None), ("V2", None)]);
    *all_anonymous.handles.lock().unwrap() = Ok(vec![
        CredentialHandle::scoped("V1", "oauth"),
        CredentialHandle::scoped("V2", "oauth"),
    ]);
    let anonymous_vault = Registry::new(vec![Box::new(all_anonymous)]);
    tick(&anonymous_vault).await;
    let anonymous_vault_health = anonymous_vault.health();
    assert!(
        anonymous_vault_health.handles_without_account.is_empty(),
        "a provider whose handles all resolve nothing destroys no label, so it must not be named"
    );
    assert_eq!(
        anonymous_vault_health.fresh, 1,
        "and it is serving, so the control is not vacuous"
    );

    // Silent when NO account resolves, which is a different fault with its own
    // line. Without this the metric would repeat every provider already named
    // by `unconfigured` or `degraded` — on a host where most adapters have no
    // credential that is most of the registry, and the case nothing else
    // reports would be buried in a list nobody reads.
    let all_failing = CompletenessProvider::new(&["H1", "H2"], &[("H1", None), ("H2", None)]);
    all_failing.fail.lock().unwrap().insert("H1".to_string());
    all_failing.fail.lock().unwrap().insert("H2".to_string());
    let dark = Registry::new(vec![Box::new(all_failing)]);
    tick(&dark).await;
    let dark_health = dark.health();
    assert!(
        dark_health.handles_without_account.is_empty(),
        "a provider with no serving account is reported elsewhere, not here"
    );
    assert!(
        !dark_health.degraded.is_empty() || !dark_health.unconfigured.is_empty(),
        "and it must be reported by one of those lines, or it vanishes entirely"
    );
}

/// A preserved reading says it is preserved, and says since when.
///
/// Without this an entry served through an ongoing failure is byte-identical to
/// a fresh one apart from `fetchedAt`, so a consumer cannot separate "old
/// because the provider is unreachable" from "old because nothing polled". The
/// two have opposite remedies, and a consumer with only a timestamp has to guess
/// with a wall-clock threshold that denies fresh-enough data to catch stale
/// data.
#[tokio::test]
async fn a_reading_served_through_a_failure_says_so() {
    struct FlakyProvider {
        healthy: Arc<AtomicBool>,
    }

    #[async_trait]
    impl UsageProvider for FlakyProvider {
        fn name(&self) -> &str {
            "flaky"
        }
        async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
            if self.healthy.load(Ordering::SeqCst) {
                FetchAttempt::success(None, "api", Usage::default())
            } else {
                // Transient, so the prior window is preserved rather than
                // replaced by a degraded entry -- the state under test.
                FetchAttempt::failure(None, None, FetchError::Upstream("HTTP 503".into()))
            }
        }
    }

    let healthy = Arc::new(AtomicBool::new(true));
    let registry = Registry::new(vec![Box::new(FlakyProvider {
        healthy: Arc::clone(&healthy),
    })]);

    tick(&registry).await;
    let fresh = registry.get_usage(None).await;
    assert_eq!(fresh.len(), 1);
    assert!(
        fresh[0].stale.is_none(),
        "a successful read must not claim to be stale: {:?}",
        fresh[0].stale
    );

    // The upstream starts failing transiently, so the last good window keeps
    // being served rather than blanked.
    healthy.store(false, Ordering::SeqCst);
    force_due(&registry, "flaky");
    tick(&registry).await;

    let served = registry.get_usage(None).await;
    assert_eq!(served.len(), 1);
    assert!(
        served[0].usage.is_some(),
        "the preserved window is still served"
    );
    assert!(
        served[0].error.is_none(),
        "and it is not a degraded entry -- which is exactly why the disclosure is needed"
    );
    let stale = served[0]
        .stale
        .as_ref()
        .expect("a preserved reading must disclose that it is one");
    assert_eq!(
        stale.class.as_deref(),
        Some("upstream_failed"),
        "the failure class travels with the disclosure"
    );

    // `since` is the failure, `fetchedAt` is the reading. Conflating them is the
    // mistake the field exists to prevent, so they must not be equal.
    let fetched_at = served[0]
        .fetched_at
        .as_deref()
        .expect("a preserved reading carries the timestamp of the read it preserves");
    assert_ne!(
        stale.since, fetched_at,
        "the two timestamps answer different questions"
    );
    assert!(
        stale.since.as_str() > fetched_at,
        "the failure began after the reading was taken: since={} fetched_at={fetched_at}",
        stale.since
    );

    // A SECOND failure must not move `since`. This is the whole point of the
    // field: during an outage the last attempt is always seconds ago, so
    // reporting that would describe the entry as freshly checked at the moment
    // it is least trustworthy. One failure cannot show this, because the first
    // attempt and the run's start are the same instant.
    force_due(&registry, "flaky");
    tick(&registry).await;
    let still_failing = registry.get_usage(None).await;
    let later = still_failing[0]
        .stale
        .as_ref()
        .expect("still preserved after a second failure");
    assert_eq!(
        later.since, stale.since,
        "`since` marks the start of the failure run, not the latest attempt"
    );

    // Recovery clears it, or a provider that flapped once would look stale for
    // the rest of its life.
    healthy.store(true, Ordering::SeqCst);
    force_due(&registry, "flaky");
    tick(&registry).await;
    let recovered = registry.get_usage(None).await;
    assert!(
        recovered[0].stale.is_none(),
        "a recovered entry must stop claiming staleness: {:?}",
        recovered[0].stale
    );
}

/// One instant always renders as one string.
///
/// `to_rfc3339` picks precision from the value: a whole number of seconds
/// prints no fractional part, nanoseconds ending in three zeros print six
/// digits, everything else prints nine. All valid RFC 3339, all from the same
/// call, so the variation reads as a code path difference when it is
/// arithmetic.
///
/// Invisible while the timestamp is only a freshness hint, load-bearing the
/// moment a consumer keys on it: several spellings of one instant means string
/// equality is not instant equality, so a dedupe key on the raw string admits
/// duplicates a parsed comparison would catch. The values below are the two
/// that lose digits under the default.
#[test]
fn a_wire_timestamp_has_one_spelling_per_instant() {
    use chrono::TimeZone;

    let whole_second = chrono::Utc.timestamp_opt(1_760_000_000, 0).unwrap();
    let trailing_zeros = chrono::Utc
        .timestamp_opt(1_760_000_000, 98_805_000)
        .unwrap();
    let full_nanos = chrono::Utc
        .timestamp_opt(1_760_000_000, 98_805_042)
        .unwrap();

    assert_eq!(
        crate::rfc3339_canonical(whole_second),
        "2025-10-09T08:53:20.000000000+00:00",
        "a whole second must not drop the fractional part entirely"
    );
    assert_eq!(
        crate::rfc3339_canonical(trailing_zeros),
        "2025-10-09T08:53:20.098805000+00:00",
        "trailing zero nanoseconds must not shorten the string to microseconds"
    );
    assert_eq!(
        crate::rfc3339_canonical(full_nanos),
        "2025-10-09T08:53:20.098805042+00:00"
    );

    // Every spelling is the same length, which is the property a consumer keying
    // on the string depends on and the one the default formatter breaks.
    let lengths: std::collections::HashSet<usize> = [whole_second, trailing_zeros, full_nanos]
        .into_iter()
        .map(|timestamp| crate::rfc3339_canonical(timestamp).len())
        .collect();
    assert_eq!(
        lengths.len(),
        1,
        "one instant, one spelling: got {lengths:?} distinct lengths"
    );

    // And they still parse back to what they came from, so pinning the precision
    // did not trade a formatting bug for a correctness one.
    for timestamp in [whole_second, trailing_zeros, full_nanos] {
        let rendered = crate::rfc3339_canonical(timestamp);
        let parsed = chrono::DateTime::parse_from_rfc3339(&rendered)
            .expect("the canonical form must be valid RFC 3339");
        assert_eq!(parsed.with_timezone(&chrono::Utc), timestamp);
    }
}

/// A slot on backoff is not fetched until its deadline, and is fetched after it.
///
/// The ladder's values are asserted elsewhere, and that is only half the
/// property: every backoff duration could be correct while the scheduler
/// ignored `next_due_at` entirely, and the value assertions would all still
/// pass. What makes a deadline load-bearing is that it SUPPRESSES work before
/// it arrives, which no assertion about a stored number can show.
///
/// The pair matters as much as the negative. Proving only that nothing is
/// fetched before the deadline is satisfied by a scheduler that fetches
/// nothing at all, so the same slot must be shown to run once its deadline
/// passes.
#[tokio::test]
async fn a_slot_on_backoff_is_skipped_until_its_deadline() {
    struct CountingProvider {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl UsageProvider for CountingProvider {
        fn name(&self) -> &str {
            "counting"
        }
        async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // Transient, so the slot lands on the exponential ladder rather than
            // the fixed non-transient interval.
            FetchAttempt::failure(None, None, FetchError::Upstream("HTTP 503".into()))
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let registry = Registry::new(vec![Box::new(CountingProvider {
        calls: Arc::clone(&calls),
    })]);

    // First failure: puts the slot on a 60-second backoff.
    tick(&registry).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1, "the first fetch runs");

    // Ticking again immediately must NOT fetch. This is the assertion the value
    // tests cannot make: without it, a scheduler that ignored the deadline would
    // pass every other test in this suite.
    for _ in 0..3 {
        tick(&registry).await;
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "a slot inside its backoff window must not be fetched again"
    );

    // And once the deadline passes it runs, or the negative above would be
    // satisfied by a scheduler that never fetches anything.
    force_due(&registry, "counting");
    tick(&registry).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "a slot past its deadline must be fetched"
    );
}

/// The idle sleep is capped even when every handle is far from due.
///
/// The cap is what keeps discovery running: newly granted credentials are found
/// by the enumeration at the top of a tick, so the longest the loop may sleep is
/// also the longest a new account can go unnoticed. With every handle on a
/// fifteen-minute transient backoff, an uncapped sleep would wait the full
/// fifteen minutes before looking again.
///
/// Nothing else catches it. The stall horizon is derived from this bound, so
/// raising one silently raises the other and the heartbeat still looks healthy;
/// a refresher that had gone quiet for a quarter of an hour would report as
/// fine, because it is doing exactly what its own constants now permit.
#[tokio::test]
async fn the_idle_sleep_is_capped_so_discovery_keeps_running() {
    fn set_due_in(registry: &Registry, delay: Duration) {
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            slot.next_due_at = Instant::now() + delay;
            let incarnation = slot.incarnation;
            let attempt_sequence = slot.attempt_sequence;
            assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
        }
    }

    let registry = Registry::new(vec![Box::new(StubProvider {
        name: "stub",
        cookie: false,
        ok: true,
    })]);
    tick(&registry).await;

    // Push the only slot far into the future, the state reached when a provider
    // has been failing long enough to earn the maximum backoff.
    set_due_in(&registry, Duration::from_secs(15 * 60));

    let sleep_for = registry.sleep_until_next_due(Instant::now());
    assert!(
        sleep_for <= refresh::MAX_TICK_SLEEP,
        "the loop must wake within the cap even when nothing is due: slept {sleep_for:?}"
    );

    // Not vacuous: a slot due sooner than the cap must shorten the sleep rather
    // than always returning the cap.
    set_due_in(&registry, Duration::from_secs(1));
    let shorter = registry.sleep_until_next_due(Instant::now());
    assert!(
        shorter < refresh::MAX_TICK_SLEEP,
        "a slot due before the cap must shorten the sleep: slept {shorter:?}"
    );
}

/// Every document this repository points at from another document exists.
///
/// The README index and the public contract's cross-references are paths in prose. A rename
/// breaks them and nothing reports it: markdown has no build step here, so a
/// dangling doc link is invisible until a reader follows it and finds nothing.
///
/// Checked rather than verified once by hand, so the pointers are stable for a
/// structural reason instead of being right on the day someone looked.
///
/// **Scope: markdown targets only, and widening it needs care.** These documents
/// deliberately name paths that are not in this repository and never will be —
/// a user's `~/.codex/auth.json`, a provider tool's state file, the deployed
/// binary's install location. Those are subjects under discussion,
/// not links a reader follows, and a checker extended to all path-shaped tokens
/// would report every one as broken. The failures would look like findings and
/// the natural repair would be to delete the most useful sentences in the docs.
#[test]
fn every_doc_reference_between_documents_resolves() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let index = root.join("README.md");
    let mut sources: Vec<std::path::PathBuf> = vec![
        index.clone(),
        root.join("CONTRIBUTING.md"),
        root.join("SECURITY.md"),
    ];
    for entry in std::fs::read_dir(root.join("docs")).expect("docs/ must be readable") {
        let path = entry.expect("a readable dir entry").path();
        if path.extension().is_some_and(|ext| ext == "md") {
            sources.push(path);
        }
    }

    // The tracked set, which is what a fresh checkout actually contains.
    let tracked_docs: std::collections::HashSet<String> = String::from_utf8(
        std::process::Command::new("git")
            .args(["-C", &root.to_string_lossy(), "ls-files", "*.md"])
            .output()
            .expect("git must be available to list tracked files")
            .stdout,
    )
    .expect("git output is utf-8")
    .lines()
    .map(str::to_string)
    .collect();
    assert!(
        !tracked_docs.is_empty(),
        "no tracked markdown found; the resolver would call every reference broken"
    );

    let ignored: Vec<String> = std::fs::read_to_string(root.join(".gitignore"))
        .expect(".gitignore must be readable")
        .lines()
        .map(|line| line.trim().trim_start_matches('/').to_string())
        .filter(|line| line.ends_with(".md"))
        .collect();

    // The public documents are the tracked files directly under docs/, read
    // from git rather than listed here, so a new document is held to the index
    // rule below without anyone remembering to add it to this test.
    let public_docs: std::collections::BTreeSet<String> = tracked_docs
        .iter()
        .filter_map(|path| path.strip_prefix("docs/"))
        .filter(|name| !name.contains('/'))
        .map(str::to_string)
        .collect();
    assert!(
        public_docs.contains("consumer-contract.md") && public_docs.contains("provider-matrix.md"),
        "the tracked docs/ set lost a document other modules read by path: {public_docs:?}"
    );
    let mut referenced_public_docs = std::collections::BTreeSet::new();
    let mut missing: Vec<String> = Vec::new();
    for source in &sources {
        let text = std::fs::read_to_string(source).expect("a readable markdown file");
        let dir = source.parent().expect("a file has a parent");
        for token in text.split(|c: char| "()`  \n\t<>\"".contains(c)) {
            // Relative markdown targets only: a bare `foo.md` mention, a
            // `../README.md` hop, or a `docs/x.md` path. URLs and anchors are
            // somebody else's to keep alive.
            if !token.ends_with(".md") || token.starts_with("http") || token.contains(':') {
                continue;
            }
            let bare = token.strip_prefix("docs/").unwrap_or(token);
            if *source == index && public_docs.contains(bare) {
                referenced_public_docs.insert(bare.to_string());
            }
            // Three spellings are all legitimate here: a sibling reference from
            // inside docs/, a repo-relative path, and a bare filename in the
            // README's documentation table, which means the file in docs/.
            //
            // Resolved against TRACKED files rather than the filesystem, because
            // the two disagree exactly where it matters. A generated or
            // machine-local file is present on the machine that produced it and
            // absent from every fresh checkout, so a filesystem check passes for
            // the author and fails for everyone else -- and the author is the one
            // who cannot see it.
            let tracked = |candidate: &str| tracked_docs.contains(candidate);
            // `docs/../README.md` and `README.md` are the same file and git
            // lists only the second, so the parent hops are collapsed before
            // comparing rather than matched textually.
            let as_sibling = {
                let mut parts: Vec<String> = Vec::new();
                let rel = dir.strip_prefix(&root).unwrap_or(std::path::Path::new(""));
                for component in rel.join(token).components() {
                    match component {
                        std::path::Component::ParentDir => {
                            parts.pop();
                        }
                        std::path::Component::CurDir => {}
                        other => parts.push(other.as_os_str().to_string_lossy().into_owned()),
                    }
                }
                parts.join("/")
            };
            let resolves = tracked(token)
                || tracked(&as_sibling)
                || tracked(&format!("docs/{token}"))
                // A doc may deliberately NAME a generated artifact in order to
                // warn against writing into it. That is a mention rather than a
                // pointer, and `.gitignore` is the discriminator that already
                // exists: a path it lists is derived on purpose, not missing.
                || ignored.iter().any(|entry| entry == token);
            if !resolves {
                missing.push(format!(
                    "{} -> {token}",
                    source.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
        }
    }

    assert!(
        missing.is_empty(),
        "documents point at files that do not exist: {missing:?}"
    );
    // The README is the index: every public document must be reachable from it.
    assert_eq!(
        referenced_public_docs, public_docs,
        "the README documentation index must reference every document in docs/"
    );
}

struct RecordingStatusSource {
    calls: Mutex<Vec<String>>,
    result: Mutex<Result<CredentialStatus, VaultGetError>>,
}

#[async_trait]
impl CredentialSource for RecordingStatusSource {
    async fn status_scoped(&self, credential_id: &str) -> Result<CredentialStatus, VaultGetError> {
        self.calls.lock().unwrap().push(credential_id.to_string());
        self.result.lock().unwrap().clone()
    }
}

struct StatusPollProvider {
    healthy_vault: CredentialHandle,
    degraded_vault: CredentialHandle,
    local: CredentialHandle,
}

impl StatusPollProvider {
    fn new() -> Self {
        Self {
            healthy_vault: CredentialHandle::scoped("oauth:codex:healthy", "oauth"),
            degraded_vault: CredentialHandle::scoped("oauth:codex:degraded", "oauth"),
            local: CredentialHandle::implicit(),
        }
    }
}

#[async_trait]
impl UsageProvider for StatusPollProvider {
    fn name(&self) -> &str {
        "codex"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![
            self.healthy_vault.clone(),
            self.degraded_vault.clone(),
            self.local.clone(),
        ])
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        if handle == &self.local {
            return FetchAttempt::failure(None, None, FetchError::NoSession("no local".into()));
        }
        if handle == &self.degraded_vault {
            return FetchAttempt::failure(
                Some(AccountObservation::new(Some("A".to_string()), Some(7))),
                None,
                FetchError::ProviderStatus(401, String::new()),
            );
        }
        FetchAttempt::success(
            Some(AccountObservation::new(Some("A".to_string()), Some(7))),
            "vault",
            Usage::default(),
        )
    }
}

fn status_poll_fixture(
    result: Result<CredentialStatus, VaultGetError>,
) -> (Registry, Arc<RecordingStatusSource>, StatusPollProvider) {
    let provider = StatusPollProvider::new();
    let source = Arc::new(RecordingStatusSource {
        calls: Mutex::new(Vec::new()),
        result: Mutex::new(result),
    });
    let mut registry = Registry::new(vec![Box::new(StatusPollProvider::new())]);
    registry.attach_credential_source(Arc::clone(&source) as Arc<dyn CredentialSource>);
    (registry, source, provider)
}

fn age_slot_into_status_poll(registry: &Registry, handle: &CredentialHandle) {
    let origin = Instant::now()
        .checked_sub(BASE_INTERVAL)
        .expect("monotonic clock has been up for a minute");
    let mut store = registry.store.lock().unwrap();
    for (key, mut slot) in store.snapshot() {
        if &key.handle != handle {
            continue;
        }
        slot.last_attempt_at = Some(origin);
        slot.last_status_poll_at = None;
        slot.next_due_at = Instant::now() + Duration::from_secs(240);
        let incarnation = slot.incarnation;
        let attempt_sequence = slot.attempt_sequence;
        assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
    }
}

fn slot_for(registry: &Registry, handle: &CredentialHandle) -> ProviderSlot {
    registry
        .store
        .lock()
        .unwrap()
        .snapshot()
        .into_iter()
        .find(|(key, _)| &key.handle == handle)
        .map(|(_, slot)| slot)
        .expect("handle must have a slot")
}

/// A status poll that errors must not condemn the credential or clear backoff.
///
/// Permanent is the class that would replace a 401's `credential_rejected` if
/// the error were fed into slot transition. The poll is an accelerator; an
/// accelerator that can make things worse is a defect.
#[tokio::test]
async fn a_status_call_that_errors_does_not_condemn_the_slot() {
    let (registry, source, provider) = status_poll_fixture(Err(VaultGetError::Permanent));
    tick(&registry).await;
    assert!(
        source.calls.lock().unwrap().is_empty(),
        "the opening fetch is not a status poll"
    );

    let before = slot_for(&registry, &provider.degraded_vault);
    assert_eq!(before.error_class, Some("credential_rejected"));

    age_slot_into_status_poll(&registry, &provider.degraded_vault);
    age_slot_into_status_poll(&registry, &provider.healthy_vault);
    age_slot_into_status_poll(&registry, &provider.local);
    let due_before = slot_for(&registry, &provider.degraded_vault).next_due_at;
    tick(&registry).await;

    assert_eq!(
        source.calls.lock().unwrap().as_slice(),
        &["oauth:codex:degraded"],
        "the erroring poll must still have been issued, or this would not be testing it"
    );
    let after = slot_for(&registry, &provider.degraded_vault);
    assert_eq!(
        after.error_class,
        Some("credential_rejected"),
        "a status error must not condemn the credential under a different class"
    );
    assert_eq!(after.status, before.status);
    assert_eq!(
        after.next_due_at, due_before,
        "a status error must not accelerate the backoff"
    );
    assert_eq!(after.observation, before.observation);
}

/// Healthy lanes and local-lane slots issue no status calls at all.
///
/// The degraded vault slot is the control: without a call that DOES fire, a
/// wiring that never polled anyone would satisfy the absences and look correct.
#[tokio::test]
async fn healthy_and_local_slots_issue_no_status_call() {
    let (registry, source, provider) = status_poll_fixture(Ok(CredentialStatus {
        ready: true,
        record_version: Some(8),
        stale_pending: None,
    }));
    tick(&registry).await;
    source.calls.lock().unwrap().clear();

    age_slot_into_status_poll(&registry, &provider.degraded_vault);
    age_slot_into_status_poll(&registry, &provider.healthy_vault);
    age_slot_into_status_poll(&registry, &provider.local);
    tick(&registry).await;

    assert_eq!(
        source.calls.lock().unwrap().as_slice(),
        &["oauth:codex:degraded"],
        "only the vault-backed non-transient slot may be polled"
    );
}

/// Every credential id the vault can hand us routes to a provider that reads it.
///
/// THE JOIN IS BETWEEN TWO SELF-CONSISTENT LISTS, which is why reading either
/// one finds nothing. `CREDENTIAL_FAMILIES` is coherent; the vault's ids are
/// coherent; only the mapping between them can be wrong, and it was wrong in a
/// way nothing observed: the retired handle map was written by hand, while scoped
/// ids arrive from the vault and must match this table exactly.
///
/// The measured instance: the vault canonicalises static keys under `apikey:`,
/// so it holds `apikey:kimi-for-coding` while this table had only the bare
/// `kimi-for-coding`. That lane is SERVING on this host, and at cutover it would
/// have gone dark with no error -- present, granted, unrouted.
///
/// Literals rather than values derived from the table, because a test that asks
/// the table whether it contains what the table contains cannot fail.
#[test]
fn the_vaults_canonical_credential_ids_route_to_a_provider() {
    for id in [
        "apikey:kimi-for-coding",
        "apikey:kimi-code-plan-cn",
        "kimi-for-coding",
        "oauth:kimi",
        "oauth:kimi:fixture",
        "oauth:anthropic",
        "oauth:anthropic:ufuk2",
        "chatgpt:openai",
        "antigravity:google",
        "oauth:xai",
        "apikey:deepseek",
        "apikey:openrouter",
        "apikey:neuralwatt",
        "apikey:zai",
        "apikey:zhipu-coding-plan",
        "apikey:openai-session",
        "apikey:openai-session:fixture",
        "apikey:opencode-go",
        "apikey:ollama-cloud",
        "apikey:minimax-coding-plan",
        "apikey:minimax-code",
        "apikey:minimax-code-cn",
        "apikey:vercel",
        "apikey:vercel-ai-gateway",
        "apikey:vercel-budget",
        "apikey:soniox",
        "apikey:elevenlabs",
        "apikey:elevenlabs:fixture",
        "apikey:abliteration",
        "apikey:litellm",
        "apikey:litellm:fixture",
        "apikey:cline-pass",
        "apikey:chatbox",
        "apikey:sakana",
        "apikey:sakana:fixture",
    ] {
        assert!(
            crate::vault_handles::CREDENTIAL_FAMILIES
                .iter()
                .any(|(prefix, _)| crate::vault_handles::handle_id_names_family(id, prefix)),
            "no family claims {id}, so a granted credential would be silently unrouted"
        );
    }

    for id in ["copilot:github", "copilot:github:fixture"] {
        let providers: Vec<_> = crate::vault_handles::CREDENTIAL_FAMILIES
            .iter()
            .filter(|(prefix, _)| crate::vault_handles::handle_id_names_family(id, prefix))
            .map(|(_, provider)| *provider)
            .collect();
        assert_eq!(providers, ["copilot"], "{id}");
    }

    // Browser session keys read billing credits, never ChatGPT subscription usage.
    for id in ["apikey:openai-session", "apikey:openai-session:fixture"] {
        let providers: Vec<_> = crate::vault_handles::CREDENTIAL_FAMILIES
            .iter()
            .filter(|(prefix, _)| crate::vault_handles::handle_id_names_family(id, prefix))
            .map(|(_, provider)| *provider)
            .collect();
        assert_eq!(providers, ["openai-platform"], "{id}");
    }
    for id in [
        "apikey:openai",
        "apikey:openai:fixture",
        "apikey:openai-admin",
        "apikey:openai-admin:fixture",
        "apikey:cerebras",
        "apikey:fireworks-ai",
        "copilot:github-other",
    ] {
        assert!(
            !crate::vault_handles::CREDENTIAL_FAMILIES
                .iter()
                .any(|(prefix, _)| crate::vault_handles::handle_id_names_family(id, prefix)),
            "{id} must stay unclaimed: no provider here reads it"
        );
    }
}

#[derive(Clone, Copy)]
enum ScopedAccessor {
    Anthropic,
    Cookie(&'static str),
    Grok,
    DeepSeek,
}

struct ScopedLoaderProvider {
    name: &'static str,
    loader: Arc<VaultHandleLoader>,
    accessor: ScopedAccessor,
    enumerate_twice: bool,
    enumerations: Arc<Mutex<Vec<Vec<CredentialHandle>>>>,
    fetches: Arc<AtomicUsize>,
    fetch_record_version: Arc<AtomicUsize>,
    local_sibling: bool,
    identify_vault: bool,
}

impl ScopedLoaderProvider {
    fn installed_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        match self.accessor {
            ScopedAccessor::Anthropic => self.loader.anthropic_handles(),
            ScopedAccessor::Cookie(family) => self.loader.cookie_handles(family),
            ScopedAccessor::Grok => self.loader.grok_handles(),
            ScopedAccessor::DeepSeek => self.loader.deepseek_handles(),
        }
    }
}

#[async_trait]
impl UsageProvider for ScopedLoaderProvider {
    fn name(&self) -> &str {
        self.name
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        let first = self.installed_handles()?;
        self.enumerations.lock().unwrap().push(first.clone());
        if self.enumerate_twice {
            let second = self.installed_handles()?;
            assert_eq!(first, second, "one turn must expose one immutable snapshot");
            self.enumerations.lock().unwrap().push(second);
        }
        let mut handles = first;
        if self.local_sibling {
            handles.push(CredentialHandle::new("local-sibling"));
        }
        Ok(handles)
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let account_id = if handle.is_local() || self.identify_vault {
            Some(format!("account:{}", handle.stable_id()))
        } else {
            None
        };
        FetchAttempt::success(
            Some(AccountObservation::new(
                account_id,
                handle
                    .is_vault()
                    .then(|| self.fetch_record_version.load(Ordering::SeqCst) as u64),
            )),
            if handle.is_vault() { "vault" } else { "local" },
            Usage::default(),
        )
    }
}

struct ScriptedScopedSource {
    replies: Mutex<VecDeque<Result<ScopedSnapshot, VaultGetError>>>,
    list_calls: AtomicUsize,
}

impl ScriptedScopedSource {
    fn new(replies: Vec<Result<ScopedSnapshot, VaultGetError>>) -> Self {
        Self {
            replies: Mutex::new(replies.into()),
            list_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl CredentialSource for ScriptedScopedSource {
    async fn list_scoped(&self) -> Result<ScopedSnapshot, VaultGetError> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(VaultGetError::Transient))
    }
}

fn scoped_row(
    credential_id: &str,
    credential_type: &str,
    record_version: u64,
    state: &str,
) -> ScopedRowState {
    ScopedRowState {
        same_key: None,
        incarnation: None,
        person_id: None,
        credential_id: credential_id.to_string(),
        credential_type: credential_type.to_string(),
        record_version,
        state: state.to_string(),
        account_id: None,
    }
}

/// An active scoped row the vault reports as belonging to `account_id`.
fn scoped_row_for_account(
    credential_id: &str,
    credential_type: &str,
    account_id: &str,
) -> ScopedRowState {
    ScopedRowState {
        person_id: None,
        account_id: Some(account_id.to_string()),
        ..scoped_row(credential_id, credential_type, 1, "active")
    }
}

fn scoped_snapshot(grants: u64, rows: Vec<ScopedRowState>) -> ScopedSnapshot {
    ScopedSnapshot { grants, rows }
}

#[tokio::test(start_paused = true)]
async fn the_wake_probe_installs_a_new_list_without_a_watch_reply() {
    let row = || scoped_row_for_account("oauth:anthropic:one", "oauth", "one");
    let source = Arc::new(ScriptedScopedSource::new(vec![
        Ok(scoped_snapshot(1, vec![])),
        Ok(scoped_snapshot(1, vec![row()])),
    ]));
    let loader = Arc::new(VaultHandleLoader::default());
    let registry = scoped_registry(vec![], loader.clone(), source.clone());
    let cancel = CancellationToken::new();
    registry.refresh_tick(&cancel).await;
    assert!(loader.snapshot().unwrap().rows.is_empty());
    registry.last_turn.lock().unwrap().as_mut().unwrap().wall -=
        chrono::Duration::from_std(crate::refresh::SLEPT + Duration::from_secs(1)).unwrap();
    registry.refresh_tick(&cancel).await;
    let installed = loader.snapshot().unwrap();
    assert_eq!(installed.rows.len(), 1);
    assert_eq!(installed.rows[0].credential_id, row().credential_id);
    assert_eq!(source.list_calls.load(Ordering::SeqCst), 2);
}

fn scoped_registry(
    providers: Vec<Box<dyn UsageProvider>>,
    loader: Arc<VaultHandleLoader>,
    source: Arc<dyn CredentialSource>,
) -> Registry {
    let mut registry = Registry::new(providers);
    registry.attach_vault_handle_loader(loader);
    registry.attach_credential_source(source);
    registry
}

const TIMEOUT_TEST_CREDENTIAL: &str = "oauth:anthropic";

fn timeout_test_listing(version: u64) -> ScopedSnapshot {
    scoped_snapshot(
        1,
        vec![scoped_row(
            TIMEOUT_TEST_CREDENTIAL,
            "oauth",
            version,
            "active",
        )],
    )
}

async fn timeout_after_listing(
    handle: CredentialHandle,
    observed_version: Option<u64>,
    next_listing: Result<ScopedSnapshot, VaultGetError>,
) -> crate::UsageSnapshot {
    struct Lane {
        handle: CredentialHandle,
        observed_version: Option<u64>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl UsageProvider for Lane {
        fn name(&self) -> &str {
            "claude"
        }

        fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
            Ok(vec![self.handle.clone()])
        }

        async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                FetchAttempt::success(
                    Some(AccountObservation::new(
                        Some("test-account".into()),
                        self.observed_version,
                    )),
                    "test",
                    Usage::default(),
                )
            } else {
                std::future::pending().await
            }
        }
    }

    let registry = scoped_registry(
        vec![Box::new(Lane {
            handle,
            observed_version,
            calls: AtomicUsize::new(0),
        })],
        Arc::new(VaultHandleLoader::default()),
        Arc::new(ScriptedScopedSource::new(vec![
            Ok(timeout_test_listing(1)),
            next_listing,
        ])),
    );
    tick(&registry).await;
    let before = registry.usage_snapshot(None).await;
    assert_eq!(accounts_of(&before), vec![Some("test-account")]);
    assert_eq!(complete_set(&before), vec!["claude"]);

    tokio::time::advance(Duration::from_secs(180)).await;
    registry
        .refresh_tick_with_deadline(&CancellationToken::new(), Duration::from_secs(1))
        .await;
    let after = registry.usage_snapshot(None).await;
    assert_eq!(after.entries.len(), 1);
    after
}

fn assert_timeout_withholds_label(after: &crate::UsageSnapshot) {
    let entry = &after.entries[0];
    assert!(
        entry.account.is_none(),
        "timeout could not verify the account"
    );
    assert!(entry.usage.is_none());
    assert_eq!(
        entry.error.as_deref(),
        Some("upstream error: fetch exceeded 1000ms deadline")
    );
    assert_eq!(entry.error_class.as_deref(), Some("upstream_failed"));
    assert!(complete_set(after).is_empty());
}

#[tokio::test(start_paused = true)]
async fn vault_timeout_with_matching_listed_version_keeps_label_and_completeness() {
    assert_timeout_keeps_label(1).await;
}

/// The vault refreshed the token, and the slot read the new version. The vault
/// doesn't list again for that, so the listing still shows the version before.
#[tokio::test(start_paused = true)]
async fn vault_timeout_after_a_token_refresh_keeps_label_and_completeness() {
    assert_timeout_keeps_label(2).await;
}

async fn assert_timeout_keeps_label(observed_version: u64) {
    let after = timeout_after_listing(
        CredentialHandle::scoped(TIMEOUT_TEST_CREDENTIAL, "oauth"),
        Some(observed_version),
        Ok(timeout_test_listing(1)),
    )
    .await;
    assert_timeout_keeps_label_in(&after);
}

fn assert_timeout_keeps_label_in(after: &crate::UsageSnapshot) {
    let entry = &after.entries[0];
    assert_eq!(entry.account.as_deref(), Some("test-account"));
    assert!(entry.usage.is_some());
    assert!(entry.error.is_none());
    assert_eq!(
        entry
            .stale
            .as_ref()
            .and_then(|stale| stale.class.as_deref()),
        Some("upstream_failed")
    );
    assert_eq!(complete_set(after), vec!["claude"]);
}

#[tokio::test(start_paused = true)]
async fn vault_timeout_with_newer_listed_version_withholds_label() {
    let after = timeout_after_listing(
        CredentialHandle::scoped(TIMEOUT_TEST_CREDENTIAL, "oauth"),
        Some(1),
        Ok(timeout_test_listing(2)),
    )
    .await;
    assert!(after.entries[0].account.is_none());
    assert_timeout_withholds_label(&after);
}

#[tokio::test(start_paused = true)]
async fn timeout_without_vault_version_evidence_withholds_label() {
    let vault = CredentialHandle::scoped(TIMEOUT_TEST_CREDENTIAL, "oauth");
    for (handle, observed_version, listing) in [
        (vault.clone(), None, timeout_test_listing(1)),
        (vault, Some(1), scoped_snapshot(1, vec![])),
        // A named local handle may have the same spelling as a vault id.
        (
            CredentialHandle::new(TIMEOUT_TEST_CREDENTIAL),
            Some(1),
            timeout_test_listing(1),
        ),
        (CredentialHandle::implicit(), None, timeout_test_listing(1)),
    ] {
        let after = timeout_after_listing(handle, observed_version, Ok(listing)).await;
        assert_timeout_withholds_label(&after);
    }
}

#[tokio::test(start_paused = true)]
async fn vault_timeout_while_the_listing_fails_goes_by_the_last_good_one() {
    let after = timeout_after_listing(
        CredentialHandle::scoped(TIMEOUT_TEST_CREDENTIAL, "oauth"),
        Some(1),
        Err(VaultGetError::Transient),
    )
    .await;
    assert_timeout_keeps_label_in(&after);
}

fn defer_provider_slots(registry: &Registry, provider: &str, delay: Duration) {
    let due = Instant::now() + delay;
    let mut store = registry.store.lock().unwrap();
    for (key, mut slot) in store.snapshot() {
        if key.provider != provider {
            continue;
        }
        slot.next_due_at = due;
        let incarnation = slot.incarnation;
        let attempt_sequence = slot.attempt_sequence;
        assert!(store.publish_if_current(&key, incarnation, attempt_sequence, slot));
    }
}

fn provider_slot_ids(registry: &Registry, provider: &str) -> HashSet<String> {
    registry
        .store
        .lock()
        .unwrap()
        .snapshot()
        .into_iter()
        .filter(|(key, _)| key.provider == provider)
        .map(|(key, _)| key.handle.stable_id().to_string())
        .collect()
}

fn loader_provider(
    name: &'static str,
    loader: Arc<VaultHandleLoader>,
    accessor: ScopedAccessor,
) -> (Box<dyn UsageProvider>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let fetches = Arc::new(AtomicUsize::new(0));
    let fetch_record_version = Arc::new(AtomicUsize::new(1));
    (
        Box::new(ScopedLoaderProvider {
            name,
            loader,
            accessor,
            enumerate_twice: false,
            enumerations: Arc::new(Mutex::new(Vec::new())),
            fetches: Arc::clone(&fetches),
            fetch_record_version: Arc::clone(&fetch_record_version),
            local_sibling: false,
            identify_vault: true,
        }),
        fetches,
        fetch_record_version,
    )
}

#[tokio::test]
async fn one_turn_lists_once_before_every_provider_reads_the_same_snapshot() {
    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![Ok(scoped_snapshot(
        1,
        vec![scoped_row("cookie:opencode.ai", "cookie", 1, "active")],
    ))]));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let providers: Vec<Box<dyn UsageProvider>> = ["first", "second"]
        .into_iter()
        .map(|name| {
            Box::new(ScopedLoaderProvider {
                name,
                loader: Arc::clone(&loader),
                accessor: ScopedAccessor::Cookie("cookie:opencode.ai"),
                enumerate_twice: true,
                enumerations: Arc::clone(&observed),
                fetches: Arc::new(AtomicUsize::new(0)),
                fetch_record_version: Arc::new(AtomicUsize::new(1)),
                local_sibling: false,
                identify_vault: true,
            }) as Box<dyn UsageProvider>
        })
        .collect();
    let registry = scoped_registry(providers, loader, source.clone());

    tick(&registry).await;

    assert_eq!(source.list_calls.load(Ordering::SeqCst), 1);
    let enumerations = observed.lock().unwrap();
    assert_eq!(enumerations.len(), 4);
    assert!(enumerations.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(enumerations[0].len(), 1);
}

#[tokio::test]
async fn authoritative_rows_reap_ids_absent_from_the_next_snapshot() {
    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![
        Ok(scoped_snapshot(
            1,
            vec![
                scoped_row("oauth:anthropic:first", "oauth", 1, "active"),
                scoped_row("oauth:anthropic:second", "oauth", 1, "active"),
            ],
        )),
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic:second", "oauth", 1, "active")],
        )),
    ]));
    let (provider, _, _) =
        loader_provider("claude", Arc::clone(&loader), ScopedAccessor::Anthropic);
    let registry = scoped_registry(vec![provider], loader, source);
    tick(&registry).await;
    assert_eq!(provider_slot_ids(&registry, "claude").len(), 2);

    tick(&registry).await;

    assert_eq!(
        provider_slot_ids(&registry, "claude"),
        HashSet::from(["oauth:anthropic:second".to_string()])
    );
}

#[tokio::test]
async fn explicit_empty_inventory_with_a_grant_reaps_every_vault_lane() {
    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic", "oauth", 1, "active")],
        )),
        Ok(scoped_snapshot(1, Vec::new())),
    ]));
    let (provider, _, _) =
        loader_provider("claude", Arc::clone(&loader), ScopedAccessor::Anthropic);
    let registry = scoped_registry(vec![provider], loader, source);
    tick(&registry).await;
    assert_eq!(provider_slot_ids(&registry, "claude").len(), 1);

    tick(&registry).await;

    assert!(provider_slot_ids(&registry, "claude").is_empty());
    assert_eq!(
        registry.health().vault_mapping_warning.as_deref(),
        Some("scoped grant is empty")
    );
}

#[tokio::test]
async fn zero_grants_retains_snapshot_reports_failure_and_does_not_reap() {
    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic", "oauth", 1, "active")],
        )),
        Ok(scoped_snapshot(0, Vec::new())),
    ]));
    let (provider, _, _) =
        loader_provider("claude", Arc::clone(&loader), ScopedAccessor::Anthropic);
    let registry = scoped_registry(vec![provider], loader, source);
    tick(&registry).await;
    tick(&registry).await;

    assert_eq!(provider_slot_ids(&registry, "claude").len(), 1);
    let health = registry.health();
    assert_eq!(
        health.vault_enumeration_failure.as_deref(),
        Some("principal is not granted")
    );
    assert!(health.vault_denies_access() && health.is_degraded());
    assert!(health.retained_vault_snapshot_age.is_some());
}

#[tokio::test]
async fn list_error_serves_due_vault_and_local_lanes_then_authoritative_empty_reaps_vault_only() {
    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic", "oauth", 1, "active")],
        )),
        Err(VaultGetError::Transient),
        Ok(scoped_snapshot(1, Vec::new())),
    ]));
    let fetches = Arc::new(AtomicUsize::new(0));
    let versions = Arc::new(AtomicUsize::new(1));
    let provider: Box<dyn UsageProvider> = Box::new(ScopedLoaderProvider {
        name: "claude",
        loader: Arc::clone(&loader),
        accessor: ScopedAccessor::Anthropic,
        enumerate_twice: false,
        enumerations: Arc::new(Mutex::new(Vec::new())),
        fetches: Arc::clone(&fetches),
        fetch_record_version: Arc::clone(&versions),
        local_sibling: true,
        identify_vault: true,
    });
    let registry = scoped_registry(vec![provider], loader, source);
    tick(&registry).await;
    force_due(&registry, "claude");
    versions.store(2, Ordering::SeqCst);

    tick(&registry).await;

    assert_eq!(fetches.load(Ordering::SeqCst), 4);
    assert_eq!(provider_slot_ids(&registry, "claude").len(), 2);
    let health = registry.health();
    assert_eq!(
        health.vault_enumeration_failure.as_deref(),
        Some("Transient")
    );
    assert!(health.retained_vault_snapshot_age.is_some());
    assert_eq!(
        slot_for(
            &registry,
            &CredentialHandle::scoped("oauth:anthropic", "oauth"),
        )
        .observation
        .and_then(|observation| observation.record_version),
        Some(2)
    );

    tick(&registry).await;

    assert_eq!(
        provider_slot_ids(&registry, "claude"),
        HashSet::from(["local-sibling".to_string()])
    );
    assert!(registry.health().vault_enumeration_failure.is_none());
}

#[tokio::test]
async fn an_error_before_any_install_preserves_an_existing_vault_slot() {
    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![Err(
        VaultGetError::FailClosed,
    )]));
    let (provider, _, _) =
        loader_provider("claude", Arc::clone(&loader), ScopedAccessor::Anthropic);
    let registry = scoped_registry(vec![provider], loader, source);
    let existing = CredentialHandle::scoped("oauth:anthropic", "oauth");
    registry.store.lock().unwrap().insert_known(
        "claude",
        std::slice::from_ref(&existing),
        Instant::now(),
    );

    tick(&registry).await;

    assert!(provider_slot_ids(&registry, "claude").contains("oauth:anthropic"));
    assert_eq!(
        registry.health().vault_enumeration_failure.as_deref(),
        Some("FailClosed")
    );
}

#[tokio::test]
async fn external_audit_finding_8_latched_credentials_cannot_starve_an_eligible_fetch() {
    let loader = Arc::new(VaultHandleLoader::default());
    let mut rows: Vec<_> = (0..refresh::CONCURRENCY_CAP)
        .map(|index| {
            scoped_row(
                &format!("oauth:anthropic:blocked-{index:02}"),
                "oauth",
                1,
                "needs_reauth",
            )
        })
        .collect();
    rows.push(scoped_row("oauth:anthropic:eligible", "oauth", 1, "active"));
    let snapshot = scoped_snapshot(1, rows);
    let source = Arc::new(ScriptedScopedSource::new(vec![Ok(snapshot)]));
    let (provider, fetches, _) =
        loader_provider("claude", Arc::clone(&loader), ScopedAccessor::Anthropic);
    let registry = scoped_registry(vec![provider], loader, source);

    tick(&registry).await;

    let wake = registry.sleep_until_next_due(scheduler_now());
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        1,
        "the eligible credential must be admitted in the first turn; next wake {wake:?}"
    );
    assert!(
        wake > Duration::ZERO,
        "after the eligible fetch, latched rows alone must not keep the wake at zero"
    );
}

#[tokio::test(start_paused = true)]
async fn external_audit_finding_9_failed_rotation_fetch_preserves_retry_deadline() {
    struct RotationProvider {
        loader: Arc<VaultHandleLoader>,
        fail: Arc<AtomicBool>,
        fetches: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl UsageProvider for RotationProvider {
        fn name(&self) -> &str {
            "claude"
        }

        fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
            self.loader.anthropic_handles()
        }

        async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return FetchAttempt::unverified_vault_failure(VaultGetError::Transient);
            }
            FetchAttempt::success(
                Some(AccountObservation::new(
                    Some("rotating-account".to_string()),
                    Some(1),
                )),
                "vault",
                Usage::default(),
            )
        }
    }

    let loader = Arc::new(VaultHandleLoader::default());
    let listing = |record_version, state| {
        Ok(scoped_snapshot(
            1,
            vec![scoped_row(
                "oauth:anthropic",
                "oauth",
                record_version,
                state,
            )],
        ))
    };
    let source = Arc::new(ScriptedScopedSource::new(vec![
        listing(1, "active"),
        listing(2, "active"),
        listing(2, "active"),
        listing(3, "active"),
        listing(2, "active"),
        listing(3, "needs_reauth"),
        listing(3, "active"),
        listing(3, "active"),
    ]));
    let fail = Arc::new(AtomicBool::new(false));
    let fetches = Arc::new(AtomicUsize::new(0));
    let provider = RotationProvider {
        loader: Arc::clone(&loader),
        fail: Arc::clone(&fail),
        fetches: Arc::clone(&fetches),
    };
    let registry = scoped_registry(vec![Box::new(provider)], loader, source);

    tick(&registry).await;
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    fail.store(true, Ordering::SeqCst);
    tick(&registry).await;
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
    let handle = CredentialHandle::scoped("oauth:anthropic", "oauth");
    let backed_off = slot_for(&registry, &handle);
    assert!(backed_off.next_due_at > scheduler_now());
    assert_eq!(
        backed_off
            .observation
            .and_then(|observation| observation.record_version),
        Some(1),
        "an unverified fetch cannot advance the observed credential version"
    );

    tick(&registry).await;

    assert_eq!(
        fetches.load(Ordering::SeqCst),
        2,
        "an unchanged listed version must not clear the same retry deadline twice"
    );
    assert_eq!(
        slot_for(&registry, &handle).next_due_at,
        backed_off.next_due_at
    );

    tick(&registry).await;
    assert_eq!(fetches.load(Ordering::SeqCst), 3, "a newer version is due");
    let retry_deadline = slot_for(&registry, &handle).next_due_at;

    tick(&registry).await;
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        3,
        "an older listing is not due"
    );
    assert_eq!(slot_for(&registry, &handle).next_due_at, retry_deadline);

    tick(&registry).await;
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        3,
        "a latch suppresses fetch"
    );

    tick(&registry).await;
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        4,
        "reactivation is due even if its version already accelerated a fetch"
    );
    let retry_deadline = slot_for(&registry, &handle).next_due_at;

    tick(&registry).await;
    assert_eq!(fetches.load(Ordering::SeqCst), 4);
    assert_eq!(slot_for(&registry, &handle).next_due_at, retry_deadline);
}

#[tokio::test]
async fn enumeration_version_and_reactivation_accelerate_while_needs_reauth_suppresses_fetch() {
    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic", "oauth", 1, "active")],
        )),
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic", "oauth", 2, "active")],
        )),
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic", "oauth", 2, "needs_reauth")],
        )),
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic", "oauth", 2, "active")],
        )),
    ]));
    let (provider, fetches, versions) =
        loader_provider("claude", Arc::clone(&loader), ScopedAccessor::Anthropic);
    let registry = scoped_registry(vec![provider], loader, source);
    tick(&registry).await;
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    defer_provider_slots(&registry, "claude", Duration::from_secs(240));
    versions.store(2, Ordering::SeqCst);

    tick(&registry).await;
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        2,
        "record version change must fetch now"
    );
    defer_provider_slots(&registry, "claude", Duration::from_secs(240));

    tick(&registry).await;
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        2,
        "needs_reauth must suppress fetch"
    );
    let entries = registry.usage_snapshot(Some("claude")).await.entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].error_class.as_deref(),
        Some("credential_unusable"),
        "the last good reading must not outlive the sign-in"
    );
    assert!(entries[0].usage.is_none());

    tick(&registry).await;
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        3,
        "reactivation must fetch now"
    );
}

/// The vault may have ended a sign-in before this process started. It's never
/// fetched then, and still has its entry, beside a sibling that works.
#[tokio::test]
async fn a_sign_in_that_ended_before_the_start_has_its_entry_without_a_fetch() {
    let loader = Arc::new(VaultHandleLoader::default());
    let listing = |ended_state| {
        Ok(scoped_snapshot(
            2,
            vec![
                scoped_row("oauth:anthropic", "oauth", 1, ended_state),
                scoped_row("oauth:anthropic:second", "oauth", 1, "active"),
            ],
        ))
    };
    let source = Arc::new(ScriptedScopedSource::new(vec![
        listing("needs_reauth"),
        listing("needs_reauth"),
        listing("active"),
    ]));
    let (provider, fetches, _) =
        loader_provider("claude", Arc::clone(&loader), ScopedAccessor::Anthropic);
    let registry = scoped_registry(vec![provider], loader, source);
    for _ in 0..2 {
        tick(&registry).await;
        defer_provider_slots(&registry, "claude", Duration::from_secs(240));
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "only the sibling");
        let snapshot = registry.usage_snapshot(Some("claude")).await;
        let ended: Vec<_> = snapshot
            .entries
            .iter()
            .filter(|entry| entry.error_class.is_some())
            .collect();
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].error_class.as_deref(), Some("credential_unusable"));
        assert_eq!(ended[0].credential_ref.as_deref(), Some("oauth:anthropic"));
        assert_eq!(snapshot.entries.len(), 2, "the sibling keeps its entry");
        assert!(snapshot.complete_providers.is_empty());
    }

    tick(&registry).await;
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        2,
        "the repaired sign-in is fetched in the turn that lists it"
    );
}

/// Reuse the scoped listing and provider fixtures, with a previously rejected
/// credential whose five-minute backoff has already expired.
async fn overdue_reauth_registry(
    mut other_providers: Vec<Box<dyn UsageProvider>>,
) -> (Registry, Arc<ScriptedScopedSource>, Arc<AtomicUsize>) {
    let loader = Arc::new(VaultHandleLoader::default());
    let listing = |state| {
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic", "oauth", 1, state)],
        ))
    };
    let mut replies = vec![listing("active")];
    // Enough successful listings for the discovery budget; an exhausted script
    // retains the same latched snapshot, so a spin still remains observable.
    replies.extend((0..64).map(|_| listing("needs_reauth")));
    let source = Arc::new(ScriptedScopedSource::new(replies));
    let (provider, fetches, _) =
        loader_provider("claude", Arc::clone(&loader), ScopedAccessor::Anthropic);
    other_providers.insert(0, provider);
    let registry = scoped_registry(other_providers, loader, source.clone());
    tick(&registry).await;

    let rejected_at = scheduler_now() - refresh::NON_TRANSIENT_BACKOFF - Duration::from_secs(1);
    let mut store = registry.store.lock().unwrap();
    let (key, slot) = store
        .snapshot()
        .into_iter()
        .find(|(key, _)| key.provider == "claude")
        .unwrap();
    let rejected = refresh::next_slot_after_attempt(
        &slot,
        "claude",
        FetchAttempt::failure(
            slot.observation.clone(),
            Some("vault".to_string()),
            FetchError::Unauthorized("session expired".to_string()),
        ),
        rejected_at,
        rejected_at,
    );
    assert_eq!(rejected.status, SlotStatus::Degraded);
    assert!(rejected.next_due_at < scheduler_now());
    assert!(store.publish_if_current(&key, slot.incarnation, slot.attempt_sequence, rejected));
    drop(store);
    source.list_calls.store(0, Ordering::SeqCst);
    (registry, source, fetches)
}

/// Keep the test runnable while giving the loop and its fetch tasks a bounded
/// number of scheduling opportunities. A zero-sleep mutant can accumulate turns
/// here but cannot starve the test or hang it waiting for an idle runtime.
async fn settle_refresh_loop() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn refresh_loop_overdue_needs_reauth_is_bounded_by_discovery_interval() {
    let (registry, source, fetches) = overdue_reauth_registry(Vec::new()).await;
    let registry = Arc::new(registry);
    let handle = CredentialHandle::scoped("oauth:anthropic", "oauth");
    let slot_before = slot_for(&registry, &handle);
    let cancel = CancellationToken::new();
    let loop_task = {
        let registry = Arc::clone(&registry);
        let cancel = cancel.clone();
        tokio::spawn(async move { registry.refresh_loop(cancel).await })
    };
    settle_refresh_loop().await;
    let published_before = registry.usage_snapshot(Some("claude")).await.to_envelope();
    let mut turns = vec![source.list_calls.load(Ordering::SeqCst)];
    // Step through a minute in five-second increments, letting each timer fire
    // before advancing again rather than jumping over intermediate wake-ups.
    for _ in 0..12 {
        tokio::time::advance(Duration::from_secs(5)).await;
        settle_refresh_loop().await;
        turns.push(source.list_calls.load(Ordering::SeqCst));
    }
    cancel.cancel();
    loop_task.await.unwrap();

    let count = source.list_calls.load(Ordering::SeqCst);
    assert!(
        count <= 20,
        "an overdue needs_reauth slot must not spin: observed {count} list_scoped calls in 60s virtual time"
    );
    assert_eq!(
        turns,
        (1..=13).collect::<Vec<_>>(),
        "one discovery turn every 5s"
    );
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        1,
        "a latched handle is not fetched"
    );
    let slot_after = slot_for(&registry, &handle);
    assert_eq!(slot_after.next_due_at, slot_before.next_due_at);
    assert_eq!(slot_after.attempt_sequence, slot_before.attempt_sequence);
    assert_eq!(slot_after.status, SlotStatus::Degraded);
    assert_eq!(
        registry.usage_snapshot(Some("claude")).await.to_envelope(),
        published_before,
        "the degraded entry and completeProviders must not change while latched"
    );
}

#[tokio::test(start_paused = true)]
async fn refresh_loop_reactivated_handle_is_admitted_within_one_discovery_interval() {
    let (registry, source, fetches) = overdue_reauth_registry(Vec::new()).await;
    let registry = Arc::new(registry);
    let cancel = CancellationToken::new();
    let loop_task = {
        let registry = Arc::clone(&registry);
        let cancel = cancel.clone();
        tokio::spawn(async move { registry.refresh_loop(cancel).await })
    };
    settle_refresh_loop().await;
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    assert_eq!(source.list_calls.load(Ordering::SeqCst), 1);

    // Flip the row one second after discovery, without changing its version.
    tokio::time::advance(Duration::from_secs(1)).await;
    settle_refresh_loop().await;
    *source.replies.lock().unwrap() = VecDeque::from([Ok(scoped_snapshot(
        1,
        vec![scoped_row("oauth:anthropic", "oauth", 1, "active")],
    ))]);
    tokio::time::advance(Duration::from_secs(3)).await;
    settle_refresh_loop().await;
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        1,
        "no turn before the discovery wake"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    settle_refresh_loop().await;
    cancel.cancel();
    loop_task.await.unwrap();

    assert_eq!(source.list_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        2,
        "reactivation must fetch at the next discovery wake"
    );
    let slot = slot_for(
        &registry,
        &CredentialHandle::scoped("oauth:anthropic", "oauth"),
    );
    assert_eq!(slot.status, SlotStatus::Fresh);
    assert_eq!(slot.next_due_at, scheduler_now() + refresh::CLAUDE_INTERVAL);
}

#[tokio::test(start_paused = true)]
async fn refresh_loop_normal_slot_wakes_at_due_time_beside_overdue_reauth() {
    let (registry, source, _) = overdue_reauth_registry(vec![Box::new(StubProvider {
        name: "normal",
        cookie: false,
        ok: true,
    })])
    .await;
    let registry = Arc::new(registry);
    let start = scheduler_now();
    {
        let mut store = registry.store.lock().unwrap();
        for (key, mut slot) in store.snapshot() {
            if key.provider == "normal" {
                slot.next_due_at = start + Duration::from_secs(2);
                assert!(store.publish_if_current(
                    &key,
                    slot.incarnation,
                    slot.attempt_sequence,
                    slot
                ));
            }
        }
    }
    let cancel = CancellationToken::new();
    let loop_task = {
        let registry = Arc::clone(&registry);
        let cancel = cancel.clone();
        tokio::spawn(async move { registry.refresh_loop(cancel).await })
    };
    settle_refresh_loop().await;
    let mut turns = vec![source.list_calls.load(Ordering::SeqCst)];
    for _ in 0..2 {
        tokio::time::advance(Duration::from_secs(1)).await;
        settle_refresh_loop().await;
        turns.push(source.list_calls.load(Ordering::SeqCst));
    }
    cancel.cancel();
    loop_task.await.unwrap();

    let normal = registry
        .store
        .lock()
        .unwrap()
        .snapshot()
        .into_iter()
        .find(|(key, _)| key.provider == "normal")
        .unwrap()
        .1;
    assert_eq!(
        normal.last_attempt_at,
        Some(start + Duration::from_secs(2)),
        "an unlatched slot must wake at its own due time, not at the 5s discovery cap"
    );
    assert_eq!(
        normal.next_due_at,
        start + Duration::from_secs(2) + refresh::BASE_INTERVAL
    );
    assert_eq!(
        turns,
        vec![1, 1, 2],
        "only the due-time wake runs another turn"
    );
}

#[tokio::test]
async fn handles_without_account_uses_scoped_type_and_registry_provider_names() {
    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![Ok(scoped_snapshot(
        1,
        vec![
            scoped_row("oauth:xai", "oauth", 1, "active"),
            scoped_row("apikey:deepseek", "apikey", 1, "active"),
        ],
    ))]));
    let providers: Vec<Box<dyn UsageProvider>> = vec![
        Box::new(ScopedLoaderProvider {
            name: "grok",
            loader: Arc::clone(&loader),
            accessor: ScopedAccessor::Grok,
            enumerate_twice: false,
            enumerations: Arc::new(Mutex::new(Vec::new())),
            fetches: Arc::new(AtomicUsize::new(0)),
            fetch_record_version: Arc::new(AtomicUsize::new(1)),
            local_sibling: true,
            identify_vault: false,
        }),
        Box::new(ScopedLoaderProvider {
            name: "deepseek",
            loader: Arc::clone(&loader),
            accessor: ScopedAccessor::DeepSeek,
            enumerate_twice: false,
            enumerations: Arc::new(Mutex::new(Vec::new())),
            fetches: Arc::new(AtomicUsize::new(0)),
            fetch_record_version: Arc::new(AtomicUsize::new(1)),
            local_sibling: true,
            identify_vault: false,
        }),
    ];
    let registry = scoped_registry(providers, loader, source);

    tick(&registry).await;

    assert_eq!(registry.health().handles_without_account, vec!["grok"]);
    let scoped_types: HashSet<_> = registry
        .store
        .lock()
        .unwrap()
        .snapshot()
        .into_iter()
        .filter_map(|(key, _)| key.handle.vault_credential_type().map(str::to_string))
        .collect();
    assert_eq!(
        scoped_types,
        HashSet::from(["oauth".to_string(), "apikey".to_string()])
    );
}

struct DefaultListSource;

#[async_trait]
impl CredentialSource for DefaultListSource {}

#[tokio::test]
async fn default_fail_closed_list_does_not_condemn_or_reap_a_slot() {
    let loader = Arc::new(VaultHandleLoader::default());
    let (provider, _, _) =
        loader_provider("claude", Arc::clone(&loader), ScopedAccessor::Anthropic);
    let registry = scoped_registry(vec![provider], loader, Arc::new(DefaultListSource));
    let existing = CredentialHandle::scoped("oauth:anthropic", "oauth");
    registry.store.lock().unwrap().insert_known(
        "claude",
        std::slice::from_ref(&existing),
        Instant::now(),
    );

    tick(&registry).await;

    let retained = slot_for(&registry, &existing);
    assert_ne!(retained.error_class, Some("credential_rejected"));
    assert!(provider_slot_ids(&registry, "claude").contains("oauth:anthropic"));
    assert_eq!(
        registry.health().vault_enumeration_failure.as_deref(),
        Some("FailClosed")
    );
}

#[tokio::test]
async fn two_cookie_deposits_leave_registry_health_serving() {
    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![Ok(scoped_snapshot(
        1,
        vec![
            scoped_row("cookie:ampcode.com", "cookie", 1, "active"),
            scoped_row("cookie:ampcode.com:second", "cookie", 1, "active"),
        ],
    ))]));
    let (provider, _, _) = loader_provider(
        "amp",
        Arc::clone(&loader),
        ScopedAccessor::Cookie("cookie:ampcode.com"),
    );
    let registry = scoped_registry(vec![provider], loader, source);

    tick(&registry).await;

    assert!(registry.health().vault_mapping_warning.is_none());
    assert_eq!(registry.health().fresh, 1);
    assert_eq!(registry.get_usage(None).await.len(), 2);
}

#[tokio::test]
async fn scoped_non_transient_backoff_polls_status_once_per_base_interval() {
    let (registry, source, provider) = status_poll_fixture(Err(VaultGetError::FailClosed));
    tick(&registry).await;
    source.calls.lock().unwrap().clear();
    age_slot_into_status_poll(&registry, &provider.degraded_vault);

    tick(&registry).await;
    tick(&registry).await;
    assert_eq!(
        source.calls.lock().unwrap().as_slice(),
        &["oauth:codex:degraded"],
        "a second scheduler turn inside BASE_INTERVAL must not poll again"
    );

    age_slot_into_status_poll(&registry, &provider.degraded_vault);
    tick(&registry).await;
    assert_eq!(
        source.calls.lock().unwrap().as_slice(),
        &["oauth:codex:degraded", "oauth:codex:degraded"],
        "one more elapsed BASE_INTERVAL admits exactly one more poll"
    );
}

/// Anthropic's lane shape: vault handles when the vault lists any, otherwise
/// the one local credential file, which resolves no account label.
struct VaultOrLocalProvider {
    loader: Arc<VaultHandleLoader>,
}

#[async_trait]
impl UsageProvider for VaultOrLocalProvider {
    fn name(&self) -> &str {
        "claude"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        let vault = self.loader.anthropic_handles()?;
        if vault.is_empty() {
            return Ok(vec![CredentialHandle::new("local")]);
        }
        Ok(vault)
    }

    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let account_id = handle
            .is_vault()
            .then(|| format!("account:{}", handle.stable_id()));
        FetchAttempt::success(
            Some(AccountObservation::new(
                account_id,
                handle.is_vault().then_some(1),
            )),
            if handle.is_vault() { "vault" } else { "local" },
            Usage::default(),
        )
    }
}

fn vault_or_local_registry(source: Arc<ScriptedScopedSource>) -> Registry {
    let loader = Arc::new(VaultHandleLoader::default());
    // What `Registry::with_defaults` does when a real source is wired.
    loader.await_first_answer();
    let provider: Box<dyn UsageProvider> = Box::new(VaultOrLocalProvider {
        loader: Arc::clone(&loader),
    });
    scoped_registry(vec![provider], loader, source)
}

#[tokio::test]
async fn local_rows_do_not_certify_an_unanswered_vaults_inventory() {
    let source = Arc::new(ScriptedScopedSource::new(vec![
        Err(VaultGetError::Unavailable),
        Err(VaultGetError::Locked),
        Ok(scoped_snapshot(1, vec![])),
    ]));
    let loader = Arc::new(VaultHandleLoader::default());
    loader.await_first_answer();
    let registry = scoped_registry(
        vec![Box::new(
            crate::claude_console::ClaudeConsoleProvider::new_with_handle_loader(
                Some(source.clone()),
                loader.clone(),
            ),
        )],
        loader,
        source,
    );
    for _ in 0..2 {
        tick(&registry).await;
        let snapshot = registry.usage_snapshot(Some("claude-console")).await;
        assert!(snapshot.entries.is_empty());
        assert!(snapshot.complete_providers.is_empty());
    }
    tick(&registry).await;
    let snapshot = registry.usage_snapshot(Some("claude-console")).await;
    assert!(snapshot.entries.is_empty());
    assert_eq!(snapshot.complete_providers, ["claude-console"]);
}

/// A cold start whose first enumeration fails must publish nothing for a
/// vault-aware provider rather than its local fallback.
///
/// Measured on a real host: the vault answered `module_warming` on the first
/// turn after a restart, the empty mapping read as "no vault credentials", and
/// five labelled accounts collapsed into one unlabelled row -- which the
/// consumer contract tells a consumer to read as "this provider resolves no
/// identity now", licensing it to drop its stored accounts.
#[tokio::test]
async fn a_cold_start_whose_first_list_fails_publishes_no_local_fallback() {
    let source = Arc::new(ScriptedScopedSource::new(vec![
        Err(VaultGetError::Transient),
        Ok(scoped_snapshot(
            1,
            vec![
                scoped_row("oauth:anthropic:first", "oauth", 1, "active"),
                scoped_row("oauth:anthropic:second", "oauth", 1, "active"),
            ],
        )),
    ]));
    let registry = vault_or_local_registry(source);

    tick(&registry).await;

    assert!(
        provider_slot_ids(&registry, "claude").is_empty(),
        "an unanswered vault must leave the provider unfinished, not serve its local lane: {:?}",
        provider_slot_ids(&registry, "claude")
    );
    assert!(registry.get_usage(Some("claude")).await.is_empty());
    let health = registry.health();
    assert_eq!(
        health.vault_handle_state,
        Some(crate::vault_handles::VaultHandleState::Awaiting)
    );
    assert_eq!(health.without_handles, vec!["claude"]);
    // The conservation identity holds while waiting: the provider is counted
    // once, as handle-less.
    assert_eq!(
        health.fresh
            + health.stale
            + health.pending
            + health.degraded.len()
            + health.unconfigured.len()
            + health.without_handles.len(),
        health.providers_total
    );

    tick(&registry).await;

    assert_eq!(
        provider_slot_ids(&registry, "claude"),
        HashSet::from([
            "oauth:anthropic:first".to_string(),
            "oauth:anthropic:second".to_string(),
        ])
    );
    assert_eq!(registry.get_usage(Some("claude")).await.len(), 2);
    assert_eq!(
        registry.health().vault_handle_state,
        Some(crate::vault_handles::VaultHandleState::Answered)
    );
}

/// A vault that waits for its password, or never comes up, leaves every account
/// away. Health says so until the vault has answered.
#[tokio::test(start_paused = true)]
async fn health_tells_a_locked_vault_from_a_silent_one_until_it_answers() {
    let source = Arc::new(ScriptedScopedSource::new(vec![
        Err(VaultGetError::Transient),
        Err(VaultGetError::Locked),
        Err(VaultGetError::Transient),
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic", "oauth", 1, "active")],
        )),
    ]));
    let registry = vault_or_local_registry(source);
    let told = || {
        let health = registry.health();
        (
            health.vault_locked(),
            health.vault_silent,
            health.is_degraded(),
        )
    };

    tick(&registry).await;
    assert_eq!(told(), (false, false, false), "still starting");
    tick(&registry).await;
    assert_eq!(told(), (true, false, true));
    assert!(registry.get_usage(None).await.is_empty());
    tokio::time::advance(Duration::from_secs(61)).await;
    tick(&registry).await;
    assert_eq!(told(), (false, true, true));
    tick(&registry).await;
    assert_eq!(told(), (false, false, false));
}

/// What a scripted vault provider's upstream answers on the next fetch.
const SITE_SERVES: u8 = 0;
const SITE_REJECTS: u8 = 1;
const SITE_FAILS_TRANSIENTLY: u8 = 2;
const SITE_SENDS_UNREADABLE: u8 = 3;

/// A vault-lane provider whose upstream serves, rejects the credential the way
/// an expired login does, or fails transiently, as the test directs.
struct ScriptedSiteProvider {
    name: &'static str,
    family: &'static str,
    loader: Arc<VaultHandleLoader>,
    site: Arc<std::sync::atomic::AtomicU8>,
    fetches: Arc<AtomicUsize>,
}

#[async_trait]
impl UsageProvider for ScriptedSiteProvider {
    fn name(&self) -> &str {
        self.name
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        // `cookie_handles` routes any family id to its providers; used here for
        // an api-key family too, which is what the negative control needs.
        self.loader.cookie_handles(self.family)
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let error = match self.site.load(Ordering::SeqCst) {
            SITE_REJECTS => FetchError::Unauthorized("session expired".to_string()),
            SITE_FAILS_TRANSIENTLY => FetchError::Upstream("HTTP 503".to_string()),
            SITE_SENDS_UNREADABLE => FetchError::Decode("no usage windows".to_string()),
            _ => return FetchAttempt::success(None, "vault", Usage::default()),
        };
        FetchAttempt::failure(None, Some("vault".to_string()), error)
    }
}

/// The scheduler records a vault cookie's first rejection only after the cookie
/// has served at least once: that age is the site's session lifetime.
///
/// Driven through real refresh turns rather than `CookieLifetimes` alone, which
/// has its own tests. What those cannot see is the wiring in
/// `Registry::note_cookie_lifetime`: which fetches reach the record, and how a
/// slot's outcome is read as "served" or "rejected". The only output is a log
/// line, so broken wiring would print nothing and look like a quiet host.
///
/// Three controls:
/// - an api-key credential rejected in the same turns must not be recorded; a
///   static key's rejection is a revocation, not a session lifetime;
/// - a transient failure must not count as a rejection. It keeps serving the
///   last reading, so the slot still reads as served;
/// - an unreadable payload must not count as a rejection either. This is the
///   step that tells "rejected" from "not served": a decode failure takes the
///   slot out of service although the site said nothing about the session.
#[tokio::test]
async fn a_deposited_cookies_first_rejection_after_serving_is_recorded() {
    let loader = Arc::new(VaultHandleLoader::default());
    let source = Arc::new(ScriptedScopedSource::new(vec![Ok(scoped_snapshot(
        1,
        vec![
            scoped_row("cookie:ollama.com:ufuk", "cookie", 3, "active"),
            scoped_row("apikey:openrouter", "apikey", 1, "active"),
        ],
    ))]));
    let site = Arc::new(std::sync::atomic::AtomicU8::new(SITE_SERVES));
    let provider = |name, family| -> Box<dyn UsageProvider> {
        Box::new(ScriptedSiteProvider {
            name,
            family,
            loader: Arc::clone(&loader),
            site: Arc::clone(&site),
            fetches: Arc::new(AtomicUsize::new(0)),
        })
    };
    let providers = vec![
        provider("ollama", "cookie:ollama.com"),
        provider("openrouter", "apikey:openrouter"),
    ];
    let registry = scoped_registry(providers, Arc::clone(&loader), source);
    let reported = |id: &str| {
        registry
            .cookie_lifetimes
            .lock()
            .unwrap()
            .rejection_reported(id)
    };
    let turn = |state: u8| {
        site.store(state, Ordering::SeqCst);
        force_due(&registry, "ollama");
        force_due(&registry, "openrouter");
        tick(&registry)
    };

    tick(&registry).await;
    assert_eq!(
        reported("cookie:ollama.com:ufuk"),
        Some(false),
        "a served read of a deposited cookie must start its lifetime"
    );

    turn(SITE_FAILS_TRANSIENTLY).await;
    assert_eq!(
        reported("cookie:ollama.com:ufuk"),
        Some(false),
        "a transient failure is not the site rejecting the session"
    );

    turn(SITE_SENDS_UNREADABLE).await;
    assert_eq!(
        reported("cookie:ollama.com:ufuk"),
        Some(false),
        "a payload we cannot read is not the site rejecting the session"
    );

    turn(SITE_REJECTS).await;
    assert_eq!(
        reported("cookie:ollama.com:ufuk"),
        Some(true),
        "the site's first rejection of a served cookie must be recorded"
    );
    assert_eq!(
        reported("apikey:openrouter"),
        None,
        "only cookie credentials are session lifetimes; an api key must not be recorded"
    );
}

/// A vault slot whose observation carries no record version is not "replaced"
/// by the listing, so a failing one stays in its backoff.
///
/// After the scoped cutover the listing compared `observed != Some(row)`, which
/// is true on every turn when the observation holds no version -- as when no
/// record was ever read -- so a rejected credential was fetched every minute
/// instead of waiting out its five-minute backoff. Driven through real
/// turns: the listing reports the same row each turn, and the only thing that
/// may fetch the slot is the backoff expiring.
#[tokio::test]
async fn a_slot_with_no_observed_version_stays_in_backoff_across_listings() {
    let loader = Arc::new(VaultHandleLoader::default());
    let row = || {
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("cookie:ollama.com:ufuk", "cookie", 3, "active")],
        ))
    };
    let source = Arc::new(ScriptedScopedSource::new(vec![row(), row(), row(), row()]));
    let site = Arc::new(std::sync::atomic::AtomicU8::new(SITE_REJECTS));
    let fetches = Arc::new(AtomicUsize::new(0));
    let provider: Box<dyn UsageProvider> = Box::new(ScriptedSiteProvider {
        name: "ollama",
        family: "cookie:ollama.com",
        loader: Arc::clone(&loader),
        site: Arc::clone(&site),
        fetches: Arc::clone(&fetches),
    });
    let registry = scoped_registry(vec![provider], loader, source);

    tick(&registry).await;
    assert_eq!(fetches.load(Ordering::SeqCst), 1, "the first turn fetches");
    for turn in 2..=4 {
        tick(&registry).await;
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            1,
            "turn {turn}: an unchanged row with no observed version must not end the backoff"
        );
    }
}

/// A routine vault refresh of a HEALTHY credential fetches early and reports
/// nothing; the same bump on a credential whose last fetch failed reports the
/// backoff it cut.
///
/// Driven through real turns so the caller's "is this slot in backoff" input is
/// under test, not only the decision it feeds.
#[tokio::test]
async fn a_healthy_refresh_accelerates_silently_and_a_failed_one_reports() {
    let loader = Arc::new(VaultHandleLoader::default());
    let listing = |version| {
        Ok(scoped_snapshot(
            1,
            vec![scoped_row("oauth:anthropic", "oauth", version, "active")],
        ))
    };
    let source = Arc::new(ScriptedScopedSource::new(vec![
        listing(1),
        listing(2),
        listing(2),
        listing(3),
    ]));
    let (provider, fetches, versions) =
        loader_provider("claude", Arc::clone(&loader), ScopedAccessor::Anthropic);
    let registry = scoped_registry(vec![provider], loader, source);
    let reported = || registry.backoffs_cleared.load(Ordering::SeqCst);

    tick(&registry).await;
    defer_provider_slots(&registry, "claude", Duration::from_secs(42));
    versions.store(2, Ordering::SeqCst);
    tick(&registry).await;
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        2,
        "a routine refresh still fetches early"
    );
    assert_eq!(reported(), 0, "a healthy slot had no backoff to discard");

    // Now the last fetch failed and the slot is in backoff when the vault
    // re-seals.
    let handle = CredentialHandle::scoped("oauth:anthropic", "oauth");
    {
        let mut store = registry.store.lock().unwrap();
        let mut slot = store
            .snapshot()
            .into_iter()
            .find(|(key, _)| key.handle == handle)
            .unwrap()
            .1;
        slot.last_failure_class = Some(crate::refresh::FetchClass::NonTransient);
        slot.next_due_at = Instant::now() + Duration::from_secs(240);
        let (incarnation, sequence) = (slot.incarnation, slot.attempt_sequence);
        let key = store
            .snapshot()
            .into_iter()
            .find(|(key, _)| key.handle == handle)
            .unwrap()
            .0;
        assert!(store.publish_if_current(&key, incarnation, sequence, slot));
    }
    tick(&registry).await;
    versions.store(3, Ordering::SeqCst);
    tick(&registry).await;
    assert_eq!(reported(), 1, "a failed slot's cut backoff is reported");
}

/// The decision behind the listing's acceleration, both arms and the log gate.
#[test]
fn replaced_record_acceleration_needs_a_version_basis_and_reports_only_real_backoff() {
    use crate::refresh::{replaced_record_acceleration, ReplacedRecordAcceleration};
    let now = Instant::now();
    let backoff = now + Duration::from_secs(240);

    let interval = now + Duration::from_secs(42);

    assert_eq!(
        replaced_record_acceleration(Some(212), 213, "active", false, true, backoff, now),
        Some(ReplacedRecordAcceleration {
            reactivated: false,
            replacement_version: Some(213),
            discarded_backoff: Some(Duration::from_secs(240)),
        }),
        "a re-sealed record ends the backoff and says how much it discarded"
    );
    assert_eq!(
        replaced_record_acceleration(Some(215), 216, "active", false, false, interval, now),
        Some(ReplacedRecordAcceleration {
            reactivated: false,
            replacement_version: Some(216),
            discarded_backoff: None,
        }),
        "a healthy slot partway through its interval accelerates but discarded no backoff"
    );
    assert_eq!(
        replaced_record_acceleration(Some(212), 213, "active", false, true, now, now),
        Some(ReplacedRecordAcceleration {
            reactivated: false,
            replacement_version: Some(213),
            discarded_backoff: None,
        }),
        "a slot already due discards nothing, so nothing is announced"
    );
    assert_eq!(
        replaced_record_acceleration(None, 213, "active", false, true, backoff, now),
        None,
        "no observed version is no basis to call the record replaced"
    );
    assert_eq!(
        replaced_record_acceleration(Some(213), 213, "active", false, true, backoff, now),
        None,
        "an unchanged record keeps its backoff"
    );
    // The live loop of 2026-10-21: the listing is only re-read on a set change,
    // so after a token refresh the slot has observed 2446 while the row still
    // lists 2445. An older listing is never a replacement.
    assert_eq!(
        replaced_record_acceleration(Some(2446), 2445, "active", false, true, backoff, now),
        None,
        "a listing older than the observed version keeps the backoff"
    );
    assert_eq!(
        replaced_record_acceleration(Some(2446), 2445, "active", false, false, backoff, now),
        None,
        "and a healthy slot is not pulled forward by it either"
    );
    assert_eq!(
        replaced_record_acceleration(None, 213, "active", true, true, backoff, now),
        Some(ReplacedRecordAcceleration {
            reactivated: true,
            replacement_version: None,
            discarded_backoff: Some(Duration::from_secs(240)),
        }),
        "reactivation keeps no version bump, so it accelerates on its own signal"
    );
    assert_eq!(
        replaced_record_acceleration(Some(212), 213, "needs_reauth", true, true, backoff, now),
        None,
        "a latched record is never fetched"
    );
}

/// Each provider's poll cadence. The Console billing page is read every 15
/// minutes, Claude's usage endpoint every 3, and everything else every minute.
#[test]
fn poll_intervals_per_provider() {
    use crate::refresh::poll_interval;
    assert_eq!(poll_interval("claude-console"), Duration::from_secs(900));
    assert_eq!(poll_interval("claude"), Duration::from_secs(180));
    assert_eq!(poll_interval("codex"), Duration::from_secs(60));
}

/// The cookie-capture table in docs/consumer-contract.md names the URL each
/// provider actually fetches.
///
/// A capture tool scopes the cookie it saves to that URL, so a row naming the
/// wrong host or path produces a deposit the provider's request would not send
/// -- well-formed, stored, and rejected on first use, with nothing pointing at
/// the table. The table is also a second copy of facts that live in each
/// provider's source, so this checks every row against that source, and checks
/// the table covers every cookie family in both directions.
#[test]
fn cookie_capture_urls_match_the_providers_fetch_urls() {
    let doc = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/consumer-contract.md"),
    )
    .expect("docs/consumer-contract.md must be readable");
    let sources: std::collections::HashMap<&str, &str> = [
        ("claude", include_str!("claude_subscription.rs")),
        (
            "muse",
            concat!(include_str!("muse.rs"), include_str!("muse/web.rs")),
        ),
        ("claude-console", include_str!("claude_console.rs")),
        ("amp", include_str!("amp.rs")),
        ("cursor", include_str!("cursor.rs")),
        ("factory", include_str!("factory.rs")),
        ("langdock", include_str!("langdock.rs")),
        ("opendesign", include_str!("opendesign.rs")),
        ("typesafe", include_str!("typesafe.rs")),
        ("siliconflow-cn", include_str!("siliconflow.rs")),
        ("mimo", include_str!("mimo.rs")),
        ("ollama", include_str!("ollama.rs")),
        ("opencode", include_str!("opencode.rs")),
        ("opencodego", include_str!("opencodego.rs")),
        ("qoder", include_str!("qoder.rs")),
        ("qwen-cloud", include_str!("qwen_cloud.rs")),
        ("kimi-for-coding", include_str!("kimi_for_coding.rs")),
        ("traecn", include_str!("traecn.rs")),
    ]
    .into_iter()
    .collect();
    // These providers build the fetch URL from a base constant and a path
    // constant, so the documented URL is never one literal in their source:
    // the host and the path are matched separately. Every other provider must
    // contain the documented URL exactly.
    const COMPOSED: &[&str] = &["muse", "opencode", "opencodego"];

    let mut documented = std::collections::BTreeSet::new();
    let mut problems = Vec::new();
    for line in doc.lines().filter(|line| line.starts_with("| `cookie:")) {
        let cells: Vec<&str> = line
            .split('|')
            .map(|cell| cell.trim().trim_matches('`'))
            .filter(|cell| !cell.is_empty())
            .collect();
        let [id, providers, url] = cells[..] else {
            problems.push(format!("unreadable row: {line}"));
            continue;
        };
        let family = id.trim_end_matches(":<account>");
        let domain = family.trim_start_matches("cookie:");
        let Some((host, path)) = url
            .strip_prefix("https://")
            .and_then(|rest| rest.split_once('/'))
            .map(|(host, path)| (host, format!("/{path}")))
        else {
            problems.push(format!("{family}: fetch URL is not https: {url}"));
            continue;
        };
        if host != domain && !host.ends_with(&format!(".{domain}")) {
            problems.push(format!("{family}: {host} is not on {domain}"));
        }
        for provider in providers.split(',').map(str::trim) {
            documented.insert((family.to_string(), provider.to_string()));
            match sources.get(provider) {
                Some(source) => {
                    // Production only: a URL that appears in a test fixture or
                    // a test module's comment is not one the provider fetches.
                    let production = production_body(source);
                    let found = if COMPOSED.contains(&provider) {
                        production.contains(host) && production.contains(path.as_str())
                    } else {
                        production.contains(url)
                    };
                    if !found {
                        problems.push(format!(
                            "{family}: {provider} does not fetch {url} in its production source"
                        ));
                    }
                }
                None => problems.push(format!("{family}: no source registered for {provider}")),
            }
        }
    }

    // Lane families and enrichment families alike: a capture tool needs the URL
    // for both, since both are deposits insula reads.
    let families: std::collections::BTreeSet<(String, String)> =
        crate::vault_handles::CREDENTIAL_FAMILIES
            .iter()
            .chain(crate::vault_handles::ENRICHMENT_FAMILIES)
            .filter(|(prefix, _)| prefix.starts_with("cookie:"))
            // Sessions of MiMo's old console are recognised but never sent, so
            // there is no URL to capture one against and no row may offer one.
            .filter(|(prefix, _)| *prefix != crate::vault_handles::MIMO_RETIRED_CONSOLE_COOKIE)
            .map(|(prefix, provider)| (prefix.to_string(), provider.to_string()))
            .collect();
    assert!(
        families.contains(&("cookie:kimi.com".to_string(), "kimi-for-coding".to_string())),
        "the kimi.com enrichment deposit must be in the capture table's population"
    );
    assert!(
        families.len() >= 11,
        "expected the ten cookie-backed provider routes plus enrichment; found {} -- the filter broke",
        families.len()
    );
    assert!(
        problems.is_empty(),
        "cookie capture table is wrong:\n{}",
        problems.join("\n")
    );
    assert_eq!(
        documented, families,
        "the capture table and CREDENTIAL_FAMILIES disagree on which provider each cookie domain serves"
    );
}

/// A daemon with no credential module is a fresh install: the local lanes
/// serve on the very first turn instead of waiting for a vault that does not
/// exist.
#[tokio::test]
async fn a_daemon_without_a_credential_module_serves_local_lanes_on_the_first_turn() {
    let source = Arc::new(ScriptedScopedSource::new(vec![Err(
        VaultGetError::Unavailable,
    )]));
    let registry = vault_or_local_registry(source);

    tick(&registry).await;

    assert_eq!(
        provider_slot_ids(&registry, "claude"),
        HashSet::from(["local".to_string()])
    );
    assert_eq!(registry.get_usage(Some("claude")).await.len(), 1);
    assert_eq!(
        registry.health().vault_handle_state,
        Some(crate::vault_handles::VaultHandleState::NoVault)
    );
}

/// Every start of a new installation: the vault refuses, in either form, until
/// the daemon has recognised the module. The local sign-in must not be polled or
/// published meanwhile, and nothing may be called complete.
#[tokio::test]
async fn a_refusal_at_the_start_withholds_the_local_lanes_until_the_vault_answers() {
    for refusal in [Err(VaultGetError::NotFound), Ok(scoped_snapshot(0, vec![]))] {
        let source = Arc::new(ScriptedScopedSource::new(vec![
            refusal,
            Ok(scoped_snapshot(
                1,
                vec![scoped_row("oauth:anthropic", "oauth", 1, "active")],
            )),
        ]));
        let registry = vault_or_local_registry(source);
        tick(&registry).await;
        assert!(provider_slot_ids(&registry, "claude").is_empty());
        assert!(registry.get_usage(None).await.is_empty());
        assert!(!registry.health().is_degraded());
        tick(&registry).await;
        assert_eq!(
            provider_slot_ids(&registry, "claude"),
            HashSet::from(["oauth:anthropic".to_string()])
        );
    }
}

/// Serves the codex vault credential once, then fails transiently, the way a
/// vault that is restarting answers. Listing is delegated to the scripted
/// source so the scoped snapshot comes from the shared fixture.
struct FlakyCodexVaultSource {
    list: ScriptedScopedSource,
    gets: AtomicUsize,
    healthy_reads: usize,
}

#[async_trait]
impl CredentialSource for FlakyCodexVaultSource {
    async fn get_scoped(
        &self,
        credential_id: &str,
        _min_ttl_ms: u64,
    ) -> Result<VaultCredential, VaultGetError> {
        let (account, token) = match credential_id {
            "chatgpt:openai" => ("acct-a", "vault-served-token"),
            "chatgpt:openai:second" => ("acct-b", "second-vault-token"),
            _ => panic!("unexpected Codex credential id"),
        };
        if self.gets.fetch_add(1, Ordering::SeqCst) >= self.healthy_reads {
            return Err(VaultGetError::Transient);
        }
        Ok(VaultCredential {
            person_id: None,
            payload: token.as_bytes().to_vec(),
            expires_at_ms: None,
            record_version: 3,
            account_id: Some(account.to_string()),
            email: None,
            org_name: None,
            project_id: None,
        })
    }

    async fn list_scoped(&self) -> Result<ScopedSnapshot, VaultGetError> {
        self.list.list_scoped().await
    }
}

/// How the fake codex upstream answers the local `auth.json` bearer.
#[derive(Clone, Copy)]
enum LocalCodexLogin {
    /// A working login: usage at 21%.
    Healthy,
    /// A long-expired login: 401 on every request.
    Expired,
    /// No `auth.json` at all.
    Absent,
}

/// A codex provider with one vault row for `acct-a` and a local `auth.json`
/// login for `local_account`, both pointed at one fake upstream. The vault
/// bearer always gets usage at 12%; the local bearer is answered per `login`.
struct CodexVaultAndLocalLogin {
    registry: Registry,
    source: Arc<FlakyCodexVaultSource>,
    local_requests: Arc<AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
    _temp: ResetTempDir,
}

impl CodexVaultAndLocalLogin {
    async fn new(name: &str, local_account: &str, login: LocalCodexLogin) -> Self {
        Self::with_vault_accounts(name, local_account, login, false).await
    }

    async fn with_vault_accounts(
        name: &str,
        local_account: &str,
        login: LocalCodexLogin,
        second: bool,
    ) -> Self {
        let temp = ResetTempDir::new(name);
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let local_requests = Arc::new(AtomicUsize::new(0));
        let server_local_requests = Arc::clone(&local_requests);
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let counter = Arc::clone(&server_local_requests);
                tokio::spawn(async move {
                    let mut request = vec![0; 16 * 1024];
                    let size = stream.read(&mut request).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&request[..size]);
                    let vault_bearer = request.lines().any(|line| {
                        line.eq_ignore_ascii_case("authorization: Bearer vault-served-token")
                    });
                    let second_bearer = request.lines().any(|line| {
                        line.eq_ignore_ascii_case("authorization: Bearer second-vault-token")
                    });
                    if !vault_bearer && !second_bearer {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                    let used_percent = match (vault_bearer, second_bearer, login) {
                        (true, _, _) => Some(12.0),
                        (_, true, _) => Some(62.0),
                        (false, false, LocalCodexLogin::Healthy) => Some(21.0),
                        // With no auth.json the local lane never builds a request,
                        // so reaching here means it did: answer as an expired login.
                        (false, false, LocalCodexLogin::Expired | LocalCodexLogin::Absent) => None,
                    };
                    let response = match used_percent {
                        Some(used_percent) => {
                            let body = serde_json::json!({
                                "rate_limit": {
                                    "primary_window": {
                                        "used_percent": used_percent,
                                        "reset_at": 1_900_000_000_i64,
                                        "limit_window_seconds": 604_800
                                    }
                                }
                            })
                            .to_string();
                            format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        }
                        None => "HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_string(),
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });

        let codex_home = temp.dir.join("codex-home");
        std::fs::create_dir_all(&codex_home).unwrap();
        if !matches!(login, LocalCodexLogin::Absent) {
            write_owner_only_test_file(
                &codex_home.join("auth.json"),
                serde_json::json!({
                    "tokens": {"access_token": "local-token", "account_id": local_account}
                })
                .to_string()
                .as_bytes(),
            );
        }
        write_owner_only_test_file(
            &codex_home.join("config.toml"),
            format!(
                "chatgpt_base_url = {:?}\n",
                format!("http://{address}/backend-api")
            )
            .as_bytes(),
        );

        let loader = Arc::new(VaultHandleLoader::default());
        // Whitespace on the vault side proves both ids are normalized before comparison.
        let mut rows = vec![scoped_row_for_account(
            "chatgpt:openai",
            "oauth",
            " acct-a ",
        )];
        if second {
            rows.push(scoped_row_for_account(
                "chatgpt:openai:second",
                "oauth",
                "acct-b",
            ));
        }
        let source = Arc::new(FlakyCodexVaultSource {
            list: ScriptedScopedSource::new(vec![Ok(scoped_snapshot(1, rows))]),
            gets: AtomicUsize::new(0),
            healthy_reads: 1 + usize::from(second),
        });
        let credential_source: Arc<dyn CredentialSource> = source.clone();
        let provider = crate::codex::CodexProvider::new_with_handle_loader(
            crate::config::CodexConfig::default(),
            Some(Arc::clone(&credential_source)),
            Arc::clone(&loader),
        )
        .with_codex_home_for_test(codex_home)
        .with_vault_base_for_test(format!("http://{address}/backend-api"));
        let registry = scoped_registry(vec![Box::new(provider)], loader, credential_source);
        Self {
            registry,
            source,
            local_requests,
            server,
            _temp: temp,
        }
    }

    /// One healthy turn, then a turn in which the vault is restarting: the
    /// listing fails (the scripted source has no more replies) and the
    /// credential read fails transiently. Returns what is published then.
    async fn usage_during_vault_flux(&self) -> Vec<ProviderUsage> {
        tick(&self.registry).await;
        force_due(&self.registry, "codex");
        tick(&self.registry).await;
        assert_eq!(
            self.source.gets.load(Ordering::SeqCst),
            2,
            "the vault slot was refetched"
        );
        assert!(
            provider_slot_ids(&self.registry, "codex")
                .contains(CredentialHandle::implicit().stable_id()),
            "the local lane is still enumerated beside the vault"
        );
        assert!(
            self.local_requests.load(Ordering::SeqCst) > 0,
            "the local lane was fetched"
        );
        self.registry.get_usage(Some("codex")).await
    }
}

impl Drop for CodexVaultAndLocalLogin {
    fn drop(&mut self) {
        self.server.abort();
    }
}

#[tokio::test]
async fn without_the_vault_the_local_login_serves_its_account_and_the_other_stays_as_stale() {
    let fixture = CodexVaultAndLocalLogin::with_vault_accounts(
        "codex-two-vault-lanes-disconnected",
        "acct-a",
        LocalCodexLogin::Healthy,
        true,
    )
    .await;
    let used = |rows: &[ProviderUsage], account| {
        rows.iter()
            .find(|row| row.account.as_deref() == Some(account))
            .and_then(|row| row.usage.as_ref()?.primary.as_ref())
            .map(|window| window.used_percent)
    };
    tick(&fixture.registry).await;
    let healthy = fixture.registry.get_usage(Some("codex")).await;
    assert_eq!(used(&healthy, "acct-a"), Some(21.0));
    assert_eq!(used(&healthy, "acct-b"), Some(62.0));
    let vault_rows: Vec<_> = fixture
        .registry
        .store
        .lock()
        .unwrap()
        .snapshot()
        .into_iter()
        .filter(|(key, _)| key.provider == "codex" && key.handle.is_vault())
        .filter_map(|(_, slot)| slot.entry)
        .collect();
    assert_eq!(used(&vault_rows, "acct-a"), Some(12.0));
    assert_eq!(used(&vault_rows, "acct-b"), Some(62.0));
    force_due(&fixture.registry, "codex");
    tick(&fixture.registry).await;
    let unavailable = fixture.registry.get_usage(Some("codex")).await;
    assert_eq!(used(&unavailable, "acct-a"), Some(21.0));
    assert_eq!(used(&unavailable, "acct-b"), Some(62.0));
    let stale = |account| {
        let row = unavailable
            .iter()
            .find(|row| row.account.as_deref() == Some(account));
        row.is_some_and(|row| row.stale.is_some())
    };
    assert!(stale("acct-b") && !stale("acct-a"), "{unavailable:?}");
    assert_eq!(unavailable.len(), 2, "{unavailable:?}");
}

/// A host that keeps every codex account in the vault and has no local login
/// must still claim a complete codex account set, and must not publish an
/// unlabelled `credential_absent` row beside its healthy accounts (insula#23).
#[tokio::test]
async fn a_vault_only_codex_host_without_a_local_login_claims_completeness() {
    let fixture = CodexVaultAndLocalLogin::new(
        "codex-vault-only-no-local-login",
        "acct-a",
        LocalCodexLogin::Absent,
    )
    .await;

    tick(&fixture.registry).await;
    let snapshot = fixture.registry.usage_snapshot(Some("codex")).await;
    assert!(
        snapshot.complete_providers.iter().any(|p| p == "codex"),
        "codex must claim completeness: {:?}",
        snapshot.complete_providers
    );
    assert!(
        !snapshot
            .entries
            .iter()
            .any(|entry| entry.error_class.as_deref() == Some("credential_absent")),
        "no unlabelled credential_absent row: {:?}",
        snapshot.entries
    );
    assert_eq!(fixture.local_requests.load(Ordering::SeqCst), 0);
}

/// insula#23: a month-dead `~/.codex/auth.json` for the account the vault
/// serves. While the vault slot's label was in flux, the local slot -- fetched
/// with an expired bearer every tick -- became the account's only claimant and
/// the wire reported a healthy account as `credential_rejected`. The local lane
/// is still fetched (it is the backup for a vault outage), but its failure
/// must never be published for an account the vault holds.
#[tokio::test]
async fn a_stale_local_login_for_a_vault_account_never_publishes_rejected_during_vault_flux() {
    let fixture = CodexVaultAndLocalLogin::new(
        "codex-stale-local-lane-vault-account",
        "acct-a",
        LocalCodexLogin::Expired,
    )
    .await;

    tick(&fixture.registry).await;
    let healthy = fixture.registry.get_usage(Some("codex")).await;
    assert_eq!(healthy.len(), 1, "{healthy:?}");
    assert_eq!(healthy[0].account.as_deref(), Some("acct-a"));
    assert!(healthy[0].error_class.is_none(), "{healthy:?}");

    let during_flux = fixture.usage_during_vault_flux().await;
    assert!(
        !during_flux
            .iter()
            .any(|entry| entry.error_class.as_deref() == Some("credential_rejected")),
        "a healthy vault account must not be published as rejected: {during_flux:?}"
    );
}

/// The other half of the same lane: when the vault cannot serve a credential,
/// a HEALTHY local login for the account the vault holds is what keeps that
/// account visible, labelled, with its own reading.
#[tokio::test]
async fn a_healthy_local_login_serves_a_vault_account_labelled_when_the_vault_read_fails() {
    let fixture = CodexVaultAndLocalLogin::new(
        "codex-healthy-local-lane-vault-account",
        "acct-a",
        LocalCodexLogin::Healthy,
    )
    .await;

    let during_flux = fixture.usage_during_vault_flux().await;
    let served: Vec<_> = during_flux
        .iter()
        .filter(|entry| entry.account.as_deref() == Some("acct-a"))
        .collect();
    assert_eq!(served.len(), 1, "{during_flux:?}");
    assert!(served[0].error.is_none(), "{during_flux:?}");
    let used = served[0]
        .usage
        .as_ref()
        .and_then(|usage| usage.primary.as_ref())
        .map(|window| window.used_percent);
    assert_eq!(
        used,
        Some(21.0),
        "the local login's reading: {during_flux:?}"
    );
}

/// The suppression is keyed on the account, not on the vault being present: a
/// failing local login for an account the vault does NOT hold is that
/// account's only voice, and its verdict is still published.
#[tokio::test]
async fn a_stale_local_login_for_an_account_the_vault_lacks_still_publishes_its_failure() {
    let fixture = CodexVaultAndLocalLogin::new(
        "codex-stale-local-lane-other-account",
        "acct-b",
        LocalCodexLogin::Expired,
    )
    .await;

    let during_flux = fixture.usage_during_vault_flux().await;
    assert!(
        during_flux.iter().any(|entry| {
            entry.account.as_deref() == Some("acct-b")
                && entry.error_class.as_deref() == Some("credential_rejected")
        }),
        "the local account's rejection is published: {during_flux:?}"
    );
}

fn reset_test_handles(coordinator: &ResetCoordinator, count: usize) -> Vec<CredentialHandle> {
    let handles: Vec<_> = (0..count)
        .map(|i| CredentialHandle::new(format!("reset-lane-{i}")))
        .collect();
    coordinator.register_handles(&handles);
    handles
}

async fn reset_test_tick(
    coordinator: &ResetCoordinator,
    transport: &MockResetTransport,
    account: &str,
    expiry: bool,
) -> crate::codex_resets::ResetTickResult {
    let input = if expiry {
        reset_tick_input(reset_now(), reset_facts(100.0, true))
    } else {
        walled_tick_far_from_expiry(reset_now())
    };
    let request = ResetRequest {
        account_id: account.to_string(),
        ..walled_account_request()
    };
    coordinator
        .process_tick(account, input, transport, &request)
        .await
}

#[tokio::test]
async fn restart_unknown_sibling_then_roomy_sibling_never_consumes() {
    let temp = ResetTempDir::new("restart-unknown");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let handles = reset_test_handles(&coordinator, 2);
    coordinator.observe_handle(
        &handles[0],
        "a",
        &reset_facts(100.0, true),
        true,
        None,
        Instant::now(),
    );
    let withheld = reset_test_tick(&coordinator, &transport, "a", false).await;
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "restart must not spend before sibling is read"
    );
    assert!(withheld.withheld.unwrap().contains("never read"));
    coordinator.observe_handle(
        &handles[1],
        "b",
        &reset_facts(76.0, false),
        true,
        None,
        Instant::now(),
    );
    reset_test_tick(&coordinator, &transport, "a", false).await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn all_siblings_read_at_wall_consumes_only_latest_wall_lift() {
    let temp = ResetTempDir::new("restart-all-walled");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let handles = reset_test_handles(&coordinator, 2);
    let mut a = reset_facts(100.0, true);
    a.wall_lifts_at = Some(reset_now() + chrono::Duration::hours(1));
    coordinator.observe_handle(&handles[0], "a", &a, true, None, Instant::now());
    reset_test_tick(&coordinator, &transport, "a", false).await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    let mut b = a.clone();
    b.wall_lifts_at = Some(reset_now() + chrono::Duration::hours(8));
    coordinator.observe_handle(&handles[1], "b", &b, true, None, Instant::now());
    let request_a = ResetRequest {
        account_id: "a".into(),
        ..walled_account_request()
    };
    coordinator
        .process_tick(
            "a",
            ResetTickInput {
                facts: a,
                ..walled_tick_far_from_expiry(reset_now())
            },
            &transport,
            &request_a,
        )
        .await;
    let request_b = ResetRequest {
        account_id: "b".into(),
        ..walled_account_request()
    };
    coordinator
        .process_tick(
            "b",
            ResetTickInput {
                facts: b,
                ..walled_tick_far_from_expiry(reset_now())
            },
            &transport,
            &request_b,
        )
        .await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
    assert_eq!(
        *transport.consume_accounts.lock().unwrap(),
        vec!["b".to_string()]
    );
}

#[tokio::test]
async fn failing_sibling_without_fresh_reading_withholds_exhaustion() {
    for stale in [false, true] {
        let temp = ResetTempDir::new("failing-sibling");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        let handles = reset_test_handles(&coordinator, 2);
        coordinator.observe_handle(
            &handles[0],
            "a",
            &reset_facts(100.0, true),
            true,
            None,
            Instant::now(),
        );
        if stale {
            coordinator.observe_handle(
                &handles[1],
                "b",
                &reset_facts(100.0, true),
                false,
                None,
                Instant::now()
                    - crate::codex_resets::SIBLING_HEADROOM_HORIZON
                    - Duration::from_secs(1),
            );
            let withheld = reset_test_tick(&coordinator, &transport, "a", false).await;
            assert!(withheld.withheld.unwrap().contains("stale since"));
        }
        coordinator.observe_handle_failure(&handles[1]);
        let withheld = reset_test_tick(&coordinator, &transport, "a", false).await;
        assert!(withheld.withheld.unwrap().contains("last fetch failed"));
        assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    }
}

/// The steady clock can stand still during a sleep, so an account that was at its
/// limit before may have room again. Only a new reading says that it hasn't. The
/// same goes for a clock that was set back.
#[tokio::test]
async fn a_siblings_reading_from_before_a_sleep_does_not_prove_its_wall() {
    use crate::moment::Moment;

    for (hours_ago, posts) in [(8, 0), (-1, 0), (0, 1)] {
        let temp = ResetTempDir::new("sibling-before-sleep");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        let handles = reset_test_handles(&coordinator, 2);
        let walled = reset_facts(100.0, true);
        coordinator.observe_handle(&handles[0], "a", &walled, true, None, Instant::now());
        let mut read = Moment::now();
        read.wall -= chrono::Duration::hours(hours_ago);
        coordinator.observe_handle(&handles[1], "b", &walled, false, None, read);
        reset_test_tick(&coordinator, &transport, "a", false).await;
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            posts,
            "sibling read {hours_ago} h ago"
        );
    }
}

#[tokio::test]
async fn expiry_consumes_even_while_sibling_is_unknown() {
    let temp = ResetTempDir::new("expiry-unknown");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let handles = reset_test_handles(&coordinator, 2);
    coordinator.observe_handle(
        &handles[0],
        "a",
        &reset_facts(100.0, true),
        true,
        None,
        Instant::now(),
    );
    let result = reset_test_tick(&coordinator, &transport, "a", true).await;
    assert!(
        result.trigger.expiry_trigger,
        "expiry must remain ungated by unknown siblings"
    );
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        1,
        "expiry must consume despite an unknown sibling"
    );
}

#[tokio::test]
async fn duplicate_account_handles_share_freshness_but_never_cover_unread_identity() {
    for fresh_lane in [1, 2] {
        let temp = ResetTempDir::new("duplicate-unknown");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        let handles = reset_test_handles(&coordinator, 4);
        coordinator.observe_handle(
            &handles[0],
            "a",
            &reset_facts(100.0, true),
            true,
            None,
            Instant::now(),
        );
        for lane in [1, 2] {
            coordinator.observe_handle(
                &handles[lane],
                "b",
                &reset_facts(100.0, true),
                false,
                None,
                Instant::now()
                    - crate::codex_resets::SIBLING_HEADROOM_HORIZON
                    - Duration::from_secs(1),
            );
        }
        coordinator.observe_handle(
            &handles[fresh_lane],
            "b",
            &reset_facts(100.0, true),
            false,
            None,
            Instant::now(),
        );
        reset_test_tick(&coordinator, &transport, "a", false).await;
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            0,
            "an unread identity cannot borrow another account's observation"
        );
        coordinator.register_handles(&handles[..3]);
        reset_test_tick(&coordinator, &transport, "a", false).await;
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            1,
            "either duplicate lane's fresh reading proves the account is known"
        );
    }
}

#[tokio::test]
async fn removed_handle_no_longer_withholds_exhaustion() {
    let temp = ResetTempDir::new("removed-sibling");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let handles = reset_test_handles(&coordinator, 2);
    coordinator.observe_handle(
        &handles[0],
        "a",
        &reset_facts(100.0, true),
        true,
        None,
        Instant::now(),
    );
    reset_test_tick(&coordinator, &transport, "a", false).await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    coordinator.observe_handle(
        &handles[1],
        "b",
        &reset_facts(40.0, false),
        false,
        None,
        Instant::now(),
    );
    reset_test_tick(&coordinator, &transport, "a", false).await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    coordinator.register_handles(&handles[..1]);
    // A late completion from the removed lane cannot put it back in the served set.
    coordinator.observe_handle(
        &handles[1],
        "b",
        &reset_facts(40.0, false),
        false,
        None,
        Instant::now(),
    );
    reset_test_tick(&coordinator, &transport, "a", false).await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn changed_handle_identity_cannot_reuse_previous_accounts_wall_reading() {
    for new_identity in [Some("b"), None] {
        let temp = ResetTempDir::new("changed-reset-identity");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        let handles = reset_test_handles(&coordinator, 2);
        for handle in &handles {
            coordinator.observe_handle(
                handle,
                "a",
                &reset_facts(100.0, true),
                true,
                None,
                Instant::now(),
            );
        }
        coordinator.observe_handle_identity(&handles[1], new_identity);
        coordinator.observe_handle_failure(&handles[1]);
        reset_test_tick(&coordinator, &transport, "a", false).await;
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            0,
            "a changed credential needs a reading for its new identity"
        );
    }
}

#[tokio::test]
async fn real_codex_restart_waits_for_delayed_sibling_then_consumes_latest_wall_lift() {
    let temp = ResetTempDir::new("real-provider-restart-delayed-sibling");
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let release_sibling = Arc::new(Semaphore::new(0));
    let server_release = Arc::clone(&release_sibling);
    let a_lift = (Utc::now() + chrono::Duration::days(1)).timestamp();
    let b_lift = (Utc::now() + chrono::Duration::days(4)).timestamp();
    let http_server = tokio::spawn(async move {
        let mut requests = tokio::task::JoinSet::new();
        let mut b_reads = 0;
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 16 * 1024];
            let size = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..size]);
            let is_a = request
                .lines()
                .any(|line| line.eq_ignore_ascii_case("chatgpt-account-id: restart-a"));
            let is_b = request
                .lines()
                .any(|line| line.eq_ignore_ascii_case("chatgpt-account-id: restart-b"));
            assert!(is_a || is_b, "unexpected usage request: {request}");
            assert!(request
                .lines()
                .any(|line| line.eq_ignore_ascii_case(if is_a {
                    "authorization: Bearer restart-a-token"
                } else {
                    "authorization: Bearer restart-b-token"
                })));
            if is_b {
                b_reads += 1;
            }
            let delayed_roomy_read = is_b && b_reads == 1;
            let release = Arc::clone(&server_release);
            // Serve connections independently so B cannot block A even if B arrives first.
            requests.spawn(async move {
                if delayed_roomy_read {
                    release.acquire().await.unwrap().forget();
                }
                let body = serde_json::json!({
                    "rate_limit": {
                        "limit_reached": !delayed_roomy_read,
                        "primary_window": {
                            "used_percent": if delayed_roomy_read { 76.0 } else { 100.0 },
                            "reset_at": if is_a { a_lift } else { b_lift },
                            "limit_window_seconds": 604_800
                        }
                    }
                }).to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(), body
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            });
        }
        while let Some(result) = requests.join_next().await {
            result.unwrap();
        }
    });

    let codex_home = temp.dir.join("codex-home");
    std::fs::create_dir_all(&codex_home).unwrap();
    write_owner_only_test_file(
        &codex_home.join("auth.json"),
        br#"{"tokens":{"access_token":"restart-a-token","account_id":"restart-a"}}"#,
    );
    write_owner_only_test_file(
        &codex_home.join("config.toml"),
        format!(
            "chatgpt_base_url = {:?}\n",
            format!("http://{address}/backend-api")
        )
        .as_bytes(),
    );
    let handle_loader = VaultHandleLoader::default();
    handle_loader.install_rows_for_test(&[("chatgpt:openai", "oauth")]);
    let source = Arc::new(SameAccountVaultSource {
        gets: AtomicUsize::new(0),
        account_id: "restart-b",
        token: b"restart-b-token",
    });
    let credits = serde_json::json!({
        "credits": [{"id": "credit-1", "status": "available", "expires_at": (Utc::now() + chrono::Duration::days(20)).to_rfc3339()}],
        "available_count": 1
    }).to_string().into_bytes();
    let transport = Arc::new(
        MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset))
            .with_account_credits("restart-a", credits.clone())
            .with_account_credits("restart-b", credits),
    );
    let provider = crate::codex::CodexProvider::new_for_test(
        crate::config::CodexConfig {
            auto_use_resets: 3600,
            ..crate::config::CodexConfig::default()
        },
        Some(source.clone()),
        transport.clone(),
        Arc::new(ResetCoordinator::new(temp.journal()).unwrap()),
        handle_loader,
        codex_home,
    )
    .with_vault_base_for_test(format!("http://{address}/backend-api"));
    let registry = Arc::new(Registry::new(vec![Box::new(provider)]));
    let first_registry = Arc::clone(&registry);
    let first_tick = tokio::spawn(async move {
        tick(&first_registry).await;
    });
    // A published success proves its whole provider fetch (including reset policy)
    // completed. B's HTTP response remains blocked until after this assertion.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let a_processed = registry
                .store
                .lock()
                .unwrap()
                .get(&SlotKey::new("codex", CredentialHandle::implicit()))
                .is_some_and(|slot| slot.last_success_at.is_some());
            if a_processed {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("A must finish while B's first usage response is withheld");
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "restart must not spend before the enumerated sibling is read"
    );
    release_sibling.add_permits(1);
    tokio::time::timeout(Duration::from_secs(15), first_tick)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "B's fresh 76% reading must preserve both credits"
    );
    assert_eq!(registry.get_usage(Some("codex")).await.len(), 2);
    assert!(
        registry
            .store
            .lock()
            .unwrap()
            .get(&SlotKey::new(
                "codex",
                CredentialHandle::scoped("chatgpt:openai", "oauth")
            ))
            .unwrap()
            .last_success_at
            .is_some(),
        "B must publish a successful usage read"
    );

    force_due(&registry, "codex");
    tokio::time::timeout(Duration::from_secs(15), tick(&registry))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), http_server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source.gets.load(Ordering::SeqCst), 2);
    assert_eq!(transport.gets.load(Ordering::SeqCst), 4);
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        1,
        "fresh wall readings from both registered handles must allow exhaustion"
    );
    assert_eq!(
        *transport.consume_accounts.lock().unwrap(),
        vec!["restart-b".to_string()],
        "B's natural reset is later, so only B should spend its credit"
    );
}

// ---- The wall is the upstream's `limit_reached: true`, never a percent ----
//
// Owner's decision, 2026-10-10: a banked reset fired on an account at 99% whose
// limit was not reported as reached, which threw away up to 1% of a weekly
// window. A saved reset is used only once the upstream says the limit is
// reached, and a sibling has room unless its own fresh reading says the same.
//
// These derive their facts through `UsageFacts::from_usage`, the way the Codex
// provider does. `reset_facts` hands `at_wall` in directly, so a test built on
// it could not notice the rule itself changing.

/// One weekly window at `percent`, the live Codex shape, as the provider
/// derives its facts.
fn weekly_facts(percent: f64, limit_reached: Option<bool>) -> UsageFacts {
    let usage = Usage {
        primary: Some(RateWindow {
            window_kind: None,
            used_percent: percent,
            raw_used_percent: None,
            resets_at: Some("2026-07-18T12:00:00Z".to_string()),
            window_minutes: Some(10_080),
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: None,
        }),
        ..Usage::default()
    };
    UsageFacts::from_usage(&usage, limit_reached)
}

/// A tick that can POST a consume only through the exhaustion trigger (the
/// account at its wall): the credit expires in twenty days, far outside the
/// `auto_use_resets` window in which an expiring credit is spent anyway.
fn exhaustion_only_tick(facts: UsageFacts) -> ResetTickInput {
    ResetTickInput {
        facts,
        ..walled_tick_far_from_expiry(reset_now())
    }
}

#[tokio::test]
async fn full_window_without_reported_limit_logs_withheld_once() {
    const CHILD: &str = "INSULA_TEST_RESET_UNREPORTED_LIMIT_STDERR_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let stderr = reset_test_stderr(
            "full_window_without_reported_limit_logs_withheld_once",
            CHILD,
        );
        assert_eq!(
            stderr
                .matches("codex reset withheld for account_id=full reason=limit_not_reported:")
                .count(),
            1,
            "{stderr}"
        );
        return;
    }

    let temp = ResetTempDir::new("unreported-limit-withheld");
    let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
    let transport = MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
    let input = exhaustion_only_tick(weekly_facts(100.0, None));
    for _ in 0..2 {
        let result = tick_account(&coordinator, &transport, "full", input.clone()).await;
        assert!(!result.consume_attempted);
    }
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
}

/// A walled account (reported limit reached, holding a credit) and one sibling
/// with `sibling` as its fresh reading, both on served lanes.
fn walled_beside_sibling(coordinator: &ResetCoordinator, sibling: &UsageFacts) {
    let handles = reset_test_handles(coordinator, 2);
    coordinator.observe_handle(
        &handles[0],
        "walled",
        &weekly_facts(100.0, Some(true)),
        true,
        None,
        Instant::now(),
    );
    coordinator.observe_handle(&handles[1], "sibling", sibling, false, None, Instant::now());
}

#[tokio::test]
async fn an_account_near_its_limit_without_a_reported_limit_keeps_its_reset() {
    for percent in [99.0, 99.99, 100.0] {
        let temp = ResetTempDir::new("near-limit-not-reported");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        let result = tick_account(
            &coordinator,
            &transport,
            "near-limit",
            exhaustion_only_tick(weekly_facts(percent, Some(false))),
        )
        .await;
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            0,
            "an account at {percent}% whose limit is not reported as reached must keep its banked reset"
        );
        assert!(!result.trigger.exhaustion_trigger, "{percent}%");
    }
}

/// Control for the no-POST tests in this group: with the same fixture, a
/// reported limit on the account and on its sibling spends exactly one reset.
/// So when those tests see no POST, it is because of their limit readings,
/// not because the fixture can never POST.
#[tokio::test]
async fn a_reported_limit_with_every_sibling_at_its_reported_limit_spends_one_reset() {
    for percent in [99.0, 100.0] {
        let temp = ResetTempDir::new("reported-limit-spends");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        walled_beside_sibling(&coordinator, &weekly_facts(100.0, Some(true)));
        let result = tick_account(
            &coordinator,
            &transport,
            "walled",
            exhaustion_only_tick(weekly_facts(percent, Some(true))),
        )
        .await;
        assert!(result.trigger.exhaustion_trigger, "{percent}%");
        assert_eq!(
            *transport.consume_accounts.lock().unwrap(),
            vec!["walled".to_string()],
            "a reported limit at {percent}% with every sibling at its reported limit must spend exactly one reset"
        );
    }
}

#[tokio::test]
async fn a_sibling_near_its_limit_without_a_reported_limit_still_has_room() {
    for percent in [99.0, 100.0] {
        let temp = ResetTempDir::new("sibling-near-limit-has-room");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        walled_beside_sibling(&coordinator, &weekly_facts(percent, Some(false)));
        assert_eq!(
            coordinator
                .sibling_with_headroom("walled", Instant::now())
                .as_deref(),
            Some("sibling"),
            "a sibling at {percent}% whose limit is not reported as reached has room"
        );
        let result = tick_account(
            &coordinator,
            &transport,
            "walled",
            exhaustion_only_tick(weekly_facts(100.0, Some(true))),
        )
        .await;
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            0,
            "a sibling at {percent}% without a reported limit still has room, so the walled account keeps its reset"
        );
        let withheld = result.withheld.expect("the held-back reset is announced");
        assert!(
            withheld.contains("account_id=sibling has room"),
            "withheld because the sibling has room, not as an unknown: {withheld}"
        );
        assert!(withheld.contains("reason=sibling_has_room:"), "{withheld}");
    }
}

#[tokio::test]
async fn an_absent_limit_reached_is_not_the_wall() {
    for percent in [60.0, 99.0, 100.0] {
        let temp = ResetTempDir::new("absent-limit-not-wall");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        let result = tick_account(
            &coordinator,
            &transport,
            "unstated",
            exhaustion_only_tick(weekly_facts(percent, None)),
        )
        .await;
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            0,
            "an account at {percent}% whose response does not state limit_reached is not at its wall"
        );
        assert!(!result.trigger.exhaustion_trigger, "{percent}%");
    }
}

#[tokio::test]
async fn a_sibling_with_an_absent_limit_reached_counts_as_room() {
    for percent in [40.0, 99.0, 100.0] {
        let temp = ResetTempDir::new("absent-sibling-limit-is-room");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        walled_beside_sibling(&coordinator, &weekly_facts(percent, None));
        let result = tick_account(
            &coordinator,
            &transport,
            "walled",
            exhaustion_only_tick(weekly_facts(100.0, Some(true))),
        )
        .await;
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            0,
            "a sibling at {percent}% that does not state limit_reached may have room, so the walled account keeps its reset"
        );
        let withheld = result.withheld.expect("the held-back reset is announced");
        assert!(
            withheld.contains("account_id=sibling has room"),
            "{withheld}"
        );
    }
}

/// A credit inside the `auto_use_resets` window before its expiry is spent
/// even on an account that is not at its wall and beside a sibling with room:
/// an expired credit is lost whether or not anyone needed the capacity.
#[tokio::test]
async fn the_expiry_trigger_still_spends_on_an_account_not_at_its_wall() {
    for limit_reached in [Some(false), None] {
        let temp = ResetTempDir::new("expiry-not-at-wall");
        let coordinator = ResetCoordinator::new(temp.journal()).unwrap();
        let transport =
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset));
        let handles = reset_test_handles(&coordinator, 2);
        coordinator.observe_handle(
            &handles[1],
            "sibling",
            &weekly_facts(40.0, Some(false)),
            false,
            None,
            Instant::now(),
        );
        let facts = weekly_facts(99.0, limit_reached);
        coordinator.observe_handle(&handles[0], "expiring", &facts, true, None, Instant::now());
        // `reset_tick_input` sets `auto_use_resets` to ten minutes and the
        // credit's expiry five minutes out, so the expiry trigger fires.
        let result = tick_account(
            &coordinator,
            &transport,
            "expiring",
            reset_tick_input(reset_now(), facts),
        )
        .await;
        assert!(
            result.trigger.expiry_trigger,
            "limit_reached {limit_reached:?}"
        );
        assert!(
            !result.trigger.exhaustion_trigger,
            "limit_reached {limit_reached:?}: the account is not at its wall"
        );
        assert_eq!(
            *transport.consume_accounts.lock().unwrap(),
            vec!["expiring".to_string()],
            "an expiring credit must still be spent on an account not at its wall (limit_reached {limit_reached:?})"
        );
    }
}

/// A reported limit, never a percent, spends a banked reset -- checked through
/// the real Codex provider: its `/wham/usage` decode, its fact derivation and
/// its coordinator call. The last case (`limit_reached: true`) is the control
/// showing this fixture can spend at all.
#[tokio::test]
async fn real_codex_account_spends_its_reset_only_once_its_limit_is_reported() {
    let cases: [(f64, Option<bool>, usize); 4] = [
        (99.0, Some(false), 0),
        (100.0, Some(false), 0),
        (99.0, None, 0),
        (99.0, Some(true), 1),
    ];
    for (percent, limit_reached, expected_posts) in cases {
        let temp = ResetTempDir::new("real-provider-reported-limit");
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let http_server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 16 * 1024];
            let size = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..size]);
            assert!(request
                .lines()
                .any(|line| line.eq_ignore_ascii_case("chatgpt-account-id: near-limit")));
            let mut rate_limit = serde_json::json!({
                "primary_window": {
                    "used_percent": percent,
                    "reset_at": (Utc::now() + chrono::Duration::days(3)).timestamp(),
                    "limit_window_seconds": 604_800
                }
            });
            // Absent means the key is not sent at all, not sent as null.
            if let Some(limit_reached) = limit_reached {
                rate_limit["limit_reached"] = serde_json::Value::Bool(limit_reached);
            }
            let body = serde_json::json!({ "rate_limit": rate_limit }).to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });

        let codex_home = temp.dir.join("codex-home");
        std::fs::create_dir_all(&codex_home).unwrap();
        write_owner_only_test_file(
            &codex_home.join("auth.json"),
            br#"{"tokens":{"access_token":"near-limit-token","account_id":"near-limit"}}"#,
        );
        write_owner_only_test_file(
            &codex_home.join("config.toml"),
            format!(
                "chatgpt_base_url = {:?}\n",
                format!("http://{address}/backend-api")
            )
            .as_bytes(),
        );
        let credits = serde_json::json!({
            "credits": [{
                "id": "credit-1",
                "status": "available",
                "expires_at": (Utc::now() + chrono::Duration::days(20)).to_rfc3339()
            }],
            "available_count": 1
        })
        .to_string()
        .into_bytes();
        let transport = Arc::new(
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset))
                .with_account_credits("near-limit", credits),
        );
        let reset_transport: Arc<dyn ResetTransport> = transport.clone();
        let provider = crate::codex::CodexProvider::new_for_test(
            // `auto_use_resets` of one hour: the credit expires in twenty days,
            // so the expiry trigger cannot fire and only the wall can spend it.
            crate::config::CodexConfig {
                auto_use_resets: 3600,
                ..crate::config::CodexConfig::default()
            },
            None,
            reset_transport,
            Arc::new(ResetCoordinator::new(temp.journal()).unwrap()),
            VaultHandleLoader::default(),
            codex_home,
        );
        let registry = Registry::new(vec![Box::new(provider)]);

        tokio::time::timeout(Duration::from_secs(15), tick(&registry))
            .await
            .expect("the real-provider refresh must finish");
        tokio::time::timeout(Duration::from_secs(5), http_server)
            .await
            .expect("one usage request")
            .unwrap();
        assert_eq!(registry.get_usage(Some("codex")).await.len(), 1);
        assert_eq!(
            transport.posts.load(Ordering::SeqCst),
            expected_posts,
            "real Codex account at {percent}% with limit_reached {limit_reached:?}: a banked reset is spent only once the limit is reported"
        );
    }
}

struct WatchStatusSource {
    calls: Mutex<Vec<String>>,
    version: std::sync::atomic::AtomicU64,
}

#[async_trait]
impl CredentialSource for WatchStatusSource {
    async fn status_scoped(&self, id: &str) -> Result<CredentialStatus, VaultGetError> {
        self.calls.lock().unwrap().push(id.to_string());
        Ok(CredentialStatus {
            ready: true,
            record_version: Some(self.version.load(Ordering::SeqCst)),
            stale_pending: None,
        })
    }
}

struct WatchStatusProvider {
    source: Arc<dyn CredentialSource>,
    status: u16,
    report: bool,
}

#[async_trait]
impl UsageProvider for WatchStatusProvider {
    fn name(&self) -> &str {
        "codex"
    }
    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![CredentialHandle::scoped(
            "oauth:codex:watch-status",
            "oauth",
        )])
    }
    async fn fetch_handle(&self, handle: &CredentialHandle) -> FetchAttempt {
        let error = FetchError::ProviderStatus(self.status, String::new());
        if self.report {
            credential_source::report_vault_auth_failure(Some(&self.source), handle, 7, &error);
        }
        FetchAttempt::failure(
            Some(AccountObservation::new(Some("A".into()), Some(7))),
            None,
            error,
        )
    }
}

async fn watch_status_fixture(
    status: u16,
    report: bool,
) -> (Registry, Arc<WatchStatusSource>, CredentialHandle) {
    let source = Arc::new(WatchStatusSource {
        calls: Mutex::new(Vec::new()),
        version: std::sync::atomic::AtomicU64::new(7),
    });
    let provider = WatchStatusProvider {
        source: Arc::clone(&source) as Arc<dyn CredentialSource>,
        status,
        report,
    };
    let handle = provider.handles().unwrap().remove(0);
    let mut registry = Registry::new(vec![Box::new(provider)]);
    registry.attach_credential_source(Arc::clone(&source) as Arc<dyn CredentialSource>);
    tick(&registry).await;
    age_slot_into_status_poll(&registry, &handle);
    (registry, source, handle)
}

#[tokio::test]
async fn watch_reported_401_polls_status_and_replaced_record_clears_backoff() {
    let (registry, source, handle) = watch_status_fixture(401, true).await;
    let due_before = slot_for(&registry, &handle).next_due_at;
    registry.poll_replaced_credentials(Instant::now()).await;
    assert_eq!(
        source.calls.lock().unwrap().as_slice(),
        &["oauth:codex:watch-status"]
    );
    assert_eq!(slot_for(&registry, &handle).next_due_at, due_before);

    source.version.store(8, Ordering::SeqCst);
    age_slot_into_status_poll(&registry, &handle);
    let now = Instant::now();
    registry.poll_replaced_credentials(now).await;
    assert_eq!(
        source.calls.lock().unwrap().as_slice(),
        &["oauth:codex:watch-status", "oauth:codex:watch-status"]
    );
    assert_eq!(slot_for(&registry, &handle).next_due_at, now);
}

#[tokio::test]
async fn watch_unreported_failures_keep_status_poll() {
    for (status, report) in [(403, true), (401, false)] {
        let (registry, source, _) = watch_status_fixture(status, report).await;
        registry.poll_replaced_credentials(Instant::now()).await;
        assert_eq!(
            source.calls.lock().unwrap().as_slice(),
            &["oauth:codex:watch-status"],
            "unreported failures still need status even with an open watch"
        );
    }
}

struct ReplacedCodexSource {
    version: std::sync::atomic::AtomicU64,
    list_reads: AtomicUsize,
    gets: AtomicUsize,
    status_calls: Mutex<Vec<String>>,
    reports: Mutex<Vec<(String, u16, u64)>>,
    reported: Semaphore,
}

impl ReplacedCodexSource {
    const ID: &'static str = "chatgpt:openai:repair-test";
    const ACCOUNT: &'static str = "synthetic-codex-account";

    fn snapshot() -> ScopedSnapshot {
        scoped_snapshot(
            1,
            vec![ScopedRowState {
                person_id: None,
                account_id: Some(Self::ACCOUNT.to_string()),
                ..scoped_row(Self::ID, "oauth", 7, "active")
            }],
        )
    }
}

#[async_trait]
impl CredentialSource for ReplacedCodexSource {
    async fn refresh_scoped(&self) -> Option<Result<ScopedSnapshot, VaultGetError>> {
        // A token replacement leaves the set unchanged, so the open inventory
        // watch never asks for another listing after the initial installation.
        self.list_reads
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Ok(Self::snapshot()))
    }

    async fn get_scoped(
        &self,
        credential_id: &str,
        _min_ttl_ms: u64,
    ) -> Result<VaultCredential, VaultGetError> {
        assert_eq!(credential_id, Self::ID);
        self.gets.fetch_add(1, Ordering::SeqCst);
        let version = self.version.load(Ordering::SeqCst);
        Ok(VaultCredential {
            person_id: None,
            payload: if version == 7 {
                b"expired-vault-token".to_vec()
            } else {
                b"repaired-vault-token".to_vec()
            },
            expires_at_ms: None,
            record_version: version,
            account_id: Some(Self::ACCOUNT.to_string()),
            email: None,
            org_name: None,
            project_id: None,
        })
    }

    async fn status_scoped(&self, credential_id: &str) -> Result<CredentialStatus, VaultGetError> {
        assert_eq!(credential_id, Self::ID);
        self.status_calls.lock().unwrap().push(credential_id.into());
        Ok(CredentialStatus {
            ready: true,
            record_version: Some(self.version.load(Ordering::SeqCst)),
            stale_pending: None,
        })
    }

    async fn report_auth_failure_scoped(&self, id: &str, status: u16, version: u64) {
        self.reports
            .lock()
            .unwrap()
            .push((id.into(), status, version));
        self.reported.add_permits(1);
    }
}

#[tokio::test]
async fn real_codex_reported_401_recovers_via_status_with_open_watch_and_local_duplicate() {
    let temp = ResetTempDir::new("codex-status-repair");
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let local_requests = Arc::new(AtomicUsize::new(0));
    let server_local_requests = Arc::clone(&local_requests);
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 16 * 1024];
            let size = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..size]);
            let repaired = request.lines().any(|line| {
                line.eq_ignore_ascii_case("authorization: Bearer repaired-vault-token")
            });
            if request
                .lines()
                .any(|line| line.eq_ignore_ascii_case("authorization: Bearer expired-local-token"))
            {
                server_local_requests.fetch_add(1, Ordering::SeqCst);
            }
            let (status, body) = if repaired {
                (
                    "200 OK",
                    serde_json::json!({
                        "plan_type": "pro",
                        "rate_limit": {"primary_window": {
                            "used_percent": 0.0,
                            "reset_at": 1_900_000_000_i64,
                            "limit_window_seconds": 604_800
                        }}
                    })
                    .to_string(),
                )
            } else {
                (
                    "401 Unauthorized",
                    "authentication token has expired".to_string(),
                )
            };
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });

    let codex_home = temp.dir.join("codex-home");
    std::fs::create_dir_all(&codex_home).unwrap();
    write_owner_only_test_file(
        &codex_home.join("auth.json"),
        serde_json::json!({"tokens": {
            "access_token": "expired-local-token",
            "account_id": ReplacedCodexSource::ACCOUNT
        }})
        .to_string()
        .as_bytes(),
    );
    write_owner_only_test_file(
        &codex_home.join("config.toml"),
        format!(
            "chatgpt_base_url = {:?}\n",
            format!("http://{address}/backend-api")
        )
        .as_bytes(),
    );
    let source = Arc::new(ReplacedCodexSource {
        version: std::sync::atomic::AtomicU64::new(7),
        list_reads: AtomicUsize::new(0),
        gets: AtomicUsize::new(0),
        status_calls: Mutex::new(Vec::new()),
        reports: Mutex::new(Vec::new()),
        reported: Semaphore::new(0),
    });
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Error).no_credits());
    let provider_loader = VaultHandleLoader::default();
    provider_loader.install_snapshot(ReplacedCodexSource::snapshot(), Instant::now());
    let provider = crate::codex::CodexProvider::new_for_test(
        crate::config::CodexConfig::default(),
        Some(source.clone()),
        transport.clone(),
        Arc::new(ResetCoordinator::new(temp.journal()).unwrap()),
        provider_loader,
        codex_home,
    )
    .with_vault_base_for_test(format!("http://{address}/backend-api"));
    let registry = scoped_registry(
        vec![Box::new(provider)],
        Arc::new(VaultHandleLoader::default()),
        source.clone(),
    );
    let vault = CredentialHandle::scoped(ReplacedCodexSource::ID, "oauth");
    let local = CredentialHandle::implicit();
    tick(&registry).await;
    tokio::time::timeout(Duration::from_secs(5), source.reported.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    assert_eq!(
        source.reports.lock().unwrap().as_slice(),
        &[(ReplacedCodexSource::ID.to_string(), 401, 7)]
    );
    let failed = slot_for(&registry, &vault);
    assert_eq!(failed.error_class, Some("credential_rejected"));
    assert_eq!(
        failed.last_failure_class,
        Some(refresh::FetchClass::NonTransient)
    );
    assert_eq!(failed.observation.as_ref().unwrap().record_version, Some(7));
    assert_eq!(
        failed.observation.as_ref().unwrap().account_id,
        slot_for(&registry, &local).observation.unwrap().account_id,
        "both slots resolve the same account before serving deduplicates them"
    );
    assert_eq!(local_requests.load(Ordering::SeqCst), 1);
    tick(&registry).await;
    assert!(source.status_calls.lock().unwrap().is_empty());
    assert_eq!(source.gets.load(Ordering::SeqCst), 1);

    age_slot_into_status_poll(&registry, &vault);
    let backoff_due = slot_for(&registry, &vault).next_due_at;
    tick(&registry).await;
    assert_eq!(source.status_calls.lock().unwrap().len(), 1);
    assert_eq!(slot_for(&registry, &vault).next_due_at, backoff_due);
    assert_eq!(source.gets.load(Ordering::SeqCst), 1);
    tick(&registry).await;
    assert_eq!(
        source.status_calls.lock().unwrap().len(),
        1,
        "an intervening turn must not reset the status-poll cadence"
    );

    source.version.store(9, Ordering::SeqCst);
    age_slot_into_status_poll(&registry, &vault);
    let backoff_due = slot_for(&registry, &vault).next_due_at;
    tick(&registry).await;
    assert!(
        Instant::now() < backoff_due,
        "recovery precedes the normal retry"
    );
    assert_eq!(
        source.status_calls.lock().unwrap().as_slice(),
        &[ReplacedCodexSource::ID, ReplacedCodexSource::ID]
    );
    assert_eq!(source.list_reads.load(Ordering::SeqCst), 1);
    assert_eq!(source.gets.load(Ordering::SeqCst), 2);
    assert_eq!(slot_for(&registry, &vault).status, SlotStatus::Fresh);
    assert_eq!(
        slot_for(&registry, &vault)
            .observation
            .unwrap()
            .record_version,
        Some(9)
    );
    assert_eq!(slot_for(&registry, &local).status, SlotStatus::Degraded);
    assert_eq!(local_requests.load(Ordering::SeqCst), 1);
    let entries = registry.get_usage(Some("codex")).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].account.as_deref(),
        Some(ReplacedCodexSource::ACCOUNT)
    );
    assert_eq!(entries[0].source.as_deref(), Some("vault"));
    assert_eq!(primary_percent(&entries[0]), 0.0);
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    server.await.unwrap();
}

// ---- live config reload, through the real Codex provider ----

/// A `ConfigReloader` over `path` with a plain JSON parser (valid JSONC), and
/// the live handle it keeps in step.
fn live_config_reloader(
    path: &std::path::Path,
) -> (
    crate::config::ConfigReloader,
    crate::config::LiveQuotaConfig,
) {
    let live = crate::config::LiveQuotaConfig::new(crate::config::QuotaConfig::default());
    let reloader = crate::config::ConfigReloader::new(
        path.to_path_buf(),
        Box::new(|text: &str| serde_json::from_str(text).map_err(|error| error.to_string())),
        live.clone(),
    );
    (reloader, live)
}

/// Answer `requests` Codex usage reads, each reporting the account at its wall,
/// which is the reading that makes an armed provider redeem a banked reset.
fn spawn_walled_usage_server(
    listener: TcpListener,
    requests: usize,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for _ in 0..requests {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 16 * 1024];
            let _ = stream.read(&mut request).await.unwrap();
            let body = serde_json::json!({
                "rate_limit": {
                    "limit_reached": true,
                    "primary_window": {
                        "used_percent": 100.0,
                        "reset_at": 1_900_000_000_i64,
                        "limit_window_seconds": 604_800
                    }
                }
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    })
}

/// A local Codex login under `temp` pointing its base URL at `address`.
fn live_config_codex_home(
    temp: &ResetTempDir,
    address: std::net::SocketAddr,
) -> std::path::PathBuf {
    let codex_home = temp.dir.join("codex-home");
    std::fs::create_dir_all(&codex_home).unwrap();
    write_owner_only_test_file(
        &codex_home.join("auth.json"),
        br#"{"tokens":{"access_token":"live-config-token","account_id":"live-config-account"}}"#,
    );
    write_owner_only_test_file(
        &codex_home.join("config.toml"),
        format!(
            "chatgpt_base_url = {:?}\n",
            format!("http://{address}/backend-api")
        )
        .as_bytes(),
    );
    codex_home
}

#[tokio::test]
async fn codex_resets_automatic_consume_names_earliest_credit() {
    let (body, _) = consume_with_two_credits(false).await;
    assert_eq!(body["credit_id"], "credit-early", "consume body: {body}");
}

#[tokio::test]
async fn codex_resets_automatic_consume_leaves_later_credit() {
    let (_, remaining) = consume_with_two_credits(false).await;
    assert_eq!(remaining, ["credit-late"], "remaining credit after consume");
}

/// Without a name OpenAI chooses, and the one that ends first can be lost.
#[tokio::test]
async fn a_press_for_a_chatgpt_reset_names_the_credit_that_ends_first() {
    let (body, remaining) = consume_with_two_credits(true).await;
    assert_eq!(
        body,
        serde_json::json!({"redeem_request_id": "phone-request-0001", "credit_id": "credit-early"})
    );
    assert_eq!(remaining, ["credit-late"]);
}

async fn consume_with_two_credits(by_hand: bool) -> (serde_json::Value, Vec<&'static str>) {
    let temp = ResetTempDir::new("automatic-credit-id");
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let now = Utc::now();
        let mut credits = vec![
            ("credit-late", now + chrono::Duration::days(2)),
            ("credit-early", now + chrono::Duration::minutes(30)),
        ];
        let mut consume_body = None;
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = crate::loopback::read_request(&mut stream).await;
            let route = request.split_whitespace().take(2).collect::<Vec<_>>();
            let body = match route.as_slice() {
                ["GET", "/backend-api/wham/usage"] => serde_json::json!({
                    "rate_limit": {
                        "limit_reached": false,
                        "primary_window": {
                            "used_percent": 50.0,
                            "reset_at": (now + chrono::Duration::days(3)).timestamp(),
                            "limit_window_seconds": 604_800,
                        },
                    },
                }),
                ["GET", "/backend-api/wham/rate-limit-reset-credits"] => {
                    let items: Vec<_> = credits
                        .iter()
                        .map(|(id, expiry)| {
                            serde_json::json!({
                                "id": id,
                                "status": "available",
                                "expires_at": expiry.to_rfc3339(),
                            })
                        })
                        .collect();
                    serde_json::json!({"available_count": items.len(), "credits": items})
                }
                ["POST", "/backend-api/wham/rate-limit-reset-credits/consume"] => {
                    let (_, body) = request.split_once("\r\n\r\n").unwrap();
                    let payload: serde_json::Value = serde_json::from_str(body).unwrap();
                    let index = match payload.get("credit_id") {
                        Some(id) => credits.iter().position(|(candidate, _)| id == candidate),
                        // The server can spend the later credit when no selector is sent.
                        None => credits
                            .iter()
                            .enumerate()
                            .max_by_key(|(_, (_, expiry))| *expiry)
                            .map(|(index, _)| index),
                    }
                    .expect("consume must select a credit held by the mock");
                    credits.remove(index);
                    assert!(consume_body.replace(payload).is_none());
                    serde_json::json!({"code": "reset"})
                }
                _ => panic!("unexpected mock route: {route:?}"),
            }
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
        (
            consume_body.unwrap(),
            credits.into_iter().map(|(id, _)| id).collect(),
        )
    });

    let journal = temp.journal();
    let provider = crate::codex::CodexProvider::new_for_test(
        crate::config::CodexConfig {
            auto_use_resets: if by_hand { 0 } else { 3600 },
            ..crate::config::CodexConfig::default()
        },
        None,
        Arc::new(ReqwestResetTransport::new(crate::http::provider_client())),
        Arc::new(ResetCoordinator::new(journal.clone()).unwrap()),
        VaultHandleLoader::default(),
        live_config_codex_home(&temp, address),
    );
    let registry = Registry::new(vec![Box::new(provider)]);
    tokio::time::timeout(Duration::from_secs(15), tick(&registry))
        .await
        .expect("the automatic refresh must finish");
    if by_hand {
        registry
            .use_saved_reset(
                "codex",
                "live-config-account",
                None,
                "phone-request-0001",
                None,
            )
            .await
            .unwrap();
    }
    let result = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("one consume after the usage and credits reads")
        .unwrap();
    let records = journal.records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].outcome, Some(ConsumeOutcome::Reset));
    result
}

#[tokio::test]
async fn held_but_unusable_reset_logs_each_reason_once() {
    const CHILD: &str = "INSULA_TEST_RESET_NOT_REDEEMABLE_STDERR_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let stderr = reset_test_stderr("held_but_unusable_reset_logs_each_reason_once", CHILD);
        let reasons: Vec<_> = stderr
            .lines()
            .filter_map(|line| {
                line.split_once("codex reset withheld for account_id=live-config-account reason=not_redeemable_yet: ")
                    .map(|(_, reason)| reason)
            })
            .collect();
        assert_eq!(
            reasons,
            [
                "no usable expiry was reported",
                "no available credit has an id",
                "the credit is inside the expiry safety margin",
            ],
            "{stderr}"
        );
        return;
    }

    let temp = ResetTempDir::new("held-reset-not-redeemable");
    let coordinator = Arc::new(ResetCoordinator::new(temp.journal()).unwrap());
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let codex_home = live_config_codex_home(&temp, listener.local_addr().unwrap());
    let server = spawn_walled_usage_server(listener, 6);
    let now = Utc::now();
    let far = (now + chrono::Duration::days(1)).to_rfc3339();
    let soon = (now + chrono::Duration::seconds(10)).to_rfc3339();
    for credit in [
        serde_json::json!({"id": "credit", "status": "available"}),
        serde_json::json!({"status": "available", "expires_at": far}),
        serde_json::json!({"id": "credit", "status": "available", "expires_at": soon}),
    ] {
        let credits = serde_json::json!({"available_count": 1, "credits": [credit]});
        let transport = Arc::new(
            MockResetTransport::new(MockConsumeBehavior::Outcome(ConsumeOutcome::Reset))
                .with_account_credits("live-config-account", credits.to_string().into_bytes()),
        );
        let provider = crate::codex::CodexProvider::new_for_test(
            crate::config::CodexConfig {
                auto_use_resets: 3600,
                ..crate::config::CodexConfig::default()
            },
            None,
            transport.clone(),
            coordinator.clone(),
            VaultHandleLoader::default(),
            codex_home.clone(),
        );
        for _ in 0..2 {
            provider.fetch_handle(&CredentialHandle::implicit()).await;
        }
        assert_eq!(transport.gets.load(Ordering::SeqCst), 2);
        assert_eq!(transport.posts.load(Ordering::SeqCst), 0);
    }
    server.await.unwrap();
}

#[tokio::test]
async fn account_wall_policy_live_reload_posts_once_with_a_roomy_sibling() {
    use crate::codex_resets::{CONSUME_PATH, CREDITS_PATH};
    use tokio::io::{AsyncBufReadExt, BufReader};

    let temp = ResetTempDir::new("wall-policy-real-provider");
    let config_path = temp.dir.join("ck-quota.jsonc");
    let (mut reloader, live) = live_config_reloader(&config_path);
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let consumed = Arc::new(Mutex::new(Vec::new()));
    let server_consumed = Arc::clone(&consumed);
    let http_server = tokio::spawn(async move {
        let lift = (Utc::now() + chrono::Duration::days(3)).timestamp();
        let credits = serde_json::json!({
            "available_count": 1,
            "credits": [{"id":"saved-credit", "status":"available", "expires_at": (Utc::now() + chrono::Duration::days(20)).to_rfc3339()}]
        });
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request).await.unwrap();
            let method = request.split_whitespace().next().unwrap();
            let path = request
                .split_whitespace()
                .nth(1)
                .unwrap()
                .strip_prefix("/backend-api")
                .unwrap();
            let mut account = String::new();
            let mut body_len = 0;
            loop {
                let mut header = String::new();
                if stream.read_line(&mut header).await.unwrap() == 0 || header == "\r\n" {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    if name.eq_ignore_ascii_case("chatgpt-account-id") {
                        account = value.trim().to_string();
                    } else if name.eq_ignore_ascii_case("content-length") {
                        body_len = value.trim().parse().unwrap();
                    }
                }
            }
            stream.read_exact(&mut vec![0; body_len]).await.unwrap();
            let walled = match account.as_str() {
                "live-config-account" => true,
                "roomy-account" => false,
                _ => panic!("unexpected account: {account}"),
            };
            let response = match (method, path) {
                ("GET", "/wham/usage") => serde_json::json!({"rate_limit": {
                    "limit_reached": walled,
                    "primary_window": {"used_percent": if walled { 100 } else { 44 }, "reset_at": lift}
                }}),
                ("GET", CREDITS_PATH) => credits.clone(),
                ("POST", CONSUME_PATH) => {
                    server_consumed.lock().unwrap().push(account);
                    serde_json::json!({"code": "reset"})
                }
                _ => panic!("unexpected request: {request}"),
            }.to_string();
            let response = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response}", response.len());
            stream
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    });
    let coordinator = Arc::new(ResetCoordinator::new(temp.journal()).unwrap());
    let loader = VaultHandleLoader::default();
    loader.install_rows_for_test(&[("chatgpt:openai", "oauth")]);
    let provider = crate::codex::CodexProvider::new_for_test(
        live,
        Some(Arc::new(SameAccountVaultSource {
            gets: AtomicUsize::new(0),
            account_id: "roomy-account",
            token: b"roomy-token",
        })),
        Arc::new(ReqwestResetTransport::new(reqwest::Client::new())),
        Arc::clone(&coordinator),
        loader,
        live_config_codex_home(&temp, address),
    )
    .with_vault_base_for_test(format!("http://{address}/backend-api"));
    let registry = Registry::new(vec![Box::new(provider)]);
    for (label, config, expected) in [
        (
            "threshold absent",
            r#"{"codex":{"auto_use_resets":3600}}"#,
            &[][..],
        ),
        (
            "not armed",
            r#"{"codex":{"auto_use_resets":0,"redeem_on_account_wall_min_reset_secs":86400}}"#,
            &[][..],
        ),
        (
            "armed with threshold",
            r#"{"codex":{"auto_use_resets":3600,"redeem_on_account_wall_min_reset_secs":86400}}"#,
            &["live-config-account"][..],
        ),
    ] {
        std::fs::write(&config_path, config).unwrap();
        reloader.check().expect("this edit must take effect");
        force_due(&registry, "codex");
        tokio::time::timeout(Duration::from_secs(15), tick(&registry))
            .await
            .unwrap();
        assert_eq!(
            coordinator
                .sibling_with_headroom("live-config-account", Instant::now())
                .as_deref(),
            Some("roomy-account"),
            "{label}"
        );
        assert_eq!(*consumed.lock().unwrap(), expected, "{label}");
    }
    http_server.abort();
    assert!(http_server.await.unwrap_err().is_cancelled());
}

/// Editing `auto_use_resets` disarms and re-arms redemption on the next tick,
/// with the same provider throughout.
///
/// THE DISARM TICK IS ONE THAT WOULD HAVE REDEEMED. The journal is aged past
/// the thirty-minute same-account bound first, and the re-arm tick that
/// follows, with nothing else changed, does redeem. So the zero POSTs on the
/// disarm tick are the config's doing and not the spend bound's.
///
/// What this guards: a provider that read the setting once, at construction,
/// would keep spending real credit after the operator set it to 0, and only a
/// restart would stop it.
#[tokio::test]
async fn live_config_edit_disarms_and_rearms_redemption_without_rebuilding_the_provider() {
    let temp = ResetTempDir::new("live-config-arm-disarm");
    let config_path = temp.dir.join("ck-quota.jsonc");
    // The three file bodies differ in length, so each edit is seen whatever
    // the filesystem's timestamp resolution.
    std::fs::write(&config_path, r#"{"codex":{"auto_use_resets":3600}}"#).unwrap();
    let (mut reloader, live) = live_config_reloader(&config_path);
    reloader.check();
    assert!(live.codex().is_enabled(), "fixture: the file arms resets");

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let http_server = spawn_walled_usage_server(listener, 3);
    let codex_home = live_config_codex_home(&temp, address);
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Outcome(
        ConsumeOutcome::Reset,
    )));
    let reset_transport: Arc<dyn ResetTransport> = transport.clone();
    let provider = crate::codex::CodexProvider::new_for_test(
        live.clone(),
        None,
        reset_transport,
        Arc::new(ResetCoordinator::new(temp.journal()).unwrap()),
        VaultHandleLoader::default(),
        codex_home,
    );
    let registry = Registry::new(vec![Box::new(provider)]);

    tick(&registry).await;
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        1,
        "fixture: an armed walled account redeems"
    );

    std::fs::write(&config_path, r#"{"codex":{"auto_use_resets":0}}"#).unwrap();
    assert_eq!(
        reloader.check().as_deref(),
        Some("[insula] config reloaded: codex.auto_use_resets 3600 -> 0 (disarmed)")
    );
    age_journal(&temp.journal(), 31 * 60);
    force_due(&registry, "codex");
    tick(&registry).await;
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        1,
        "a live disarm must stop the redemption this tick would otherwise have fired"
    );

    std::fs::write(&config_path, r#"{"codex":{"auto_use_resets":7200}}"#).unwrap();
    assert_eq!(
        reloader.check().as_deref(),
        Some("[insula] config reloaded: codex.auto_use_resets 0 -> 7200 (armed)")
    );
    force_due(&registry, "codex");
    tick(&registry).await;
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        2,
        "re-arming must redeem on the next tick, with no rebuild of the provider"
    );
    tokio::time::timeout(Duration::from_secs(10), http_server)
        .await
        .expect("one usage read per tick")
        .unwrap();
}

/// A config file that cannot be read never arms redemption.
///
/// Driven after the file was deleted, which disarms: the reloader then holds
/// the defaults, and the file comes back as something that cannot be read (a
/// directory at its path). Whatever the file used to say, nothing read from it
/// now can justify spending a credit, so resets stay disarmed and the walled
/// account keeps its banked reset.
#[tokio::test]
async fn an_unreadable_config_file_never_arms_redemption() {
    let temp = ResetTempDir::new("live-config-unreadable");
    let config_path = temp.dir.join("ck-quota.jsonc");
    std::fs::write(&config_path, r#"{"codex":{"auto_use_resets":3600}}"#).unwrap();
    let (mut reloader, live) = live_config_reloader(&config_path);
    reloader.check();
    std::fs::remove_file(&config_path).unwrap();
    reloader.check();
    assert!(!live.codex().is_enabled(), "fixture: deletion disarms");

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let http_server = spawn_walled_usage_server(listener, 1);
    let codex_home = live_config_codex_home(&temp, address);
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Outcome(
        ConsumeOutcome::Reset,
    )));
    let reset_transport: Arc<dyn ResetTransport> = transport.clone();
    let provider = crate::codex::CodexProvider::new_for_test(
        live.clone(),
        None,
        reset_transport,
        Arc::new(ResetCoordinator::new(temp.journal()).unwrap()),
        VaultHandleLoader::default(),
        codex_home,
    );
    let registry = Registry::new(vec![Box::new(provider)]);

    std::fs::create_dir(&config_path).unwrap();
    let line = reloader.check().expect("an unreadable file must be logged");
    assert!(
        line.contains("read failed")
            && line.contains(
                "keeping other settings from last good config; codex.auto_use_resets 0s (disarmed)"
            ),
        "an unreadable config must never arm resets: {line}"
    );
    tick(&registry).await;
    assert!(
        !live.codex().is_enabled(),
        "an unreadable config must never arm resets"
    );
    assert_eq!(
        transport.posts.load(Ordering::SeqCst),
        0,
        "an unreadable config must never arm resets"
    );
    tokio::time::timeout(Duration::from_secs(10), http_server)
        .await
        .expect("one usage read")
        .unwrap();
}

/// The daemon goes on delivering the approved settings when somebody breaks the
/// file by hand. Nobody has looked at the file since, so the tick has to.
#[tokio::test]
async fn a_broken_settings_file_stops_the_older_chatgpt_setting() {
    let temp = ResetTempDir::new("managed-broken-file");
    let (broken, check) = crate::config::breakable_file();
    let live = crate::config::LiveQuotaConfig::daemon_managed().with_user_file(check);
    let armed = serde_json::json!({"codex": {"auto_use_resets": 3600}});
    live.apply_managed(Ok(serde_json::from_value(armed).unwrap()));

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let http_server = spawn_walled_usage_server(listener, 2);
    let transport = Arc::new(MockResetTransport::new(MockConsumeBehavior::Outcome(
        ConsumeOutcome::Reset,
    )));
    let reset_transport: Arc<dyn ResetTransport> = transport.clone();
    let provider = crate::codex::CodexProvider::new_for_test(
        live.clone(),
        None,
        reset_transport,
        Arc::new(ResetCoordinator::new(temp.journal()).unwrap()),
        VaultHandleLoader::default(),
        live_config_codex_home(&temp, address),
    );
    let registry = Registry::new(vec![Box::new(provider)]);

    broken.store(true, Ordering::SeqCst);
    tick(&registry).await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 0);

    broken.store(false, Ordering::SeqCst);
    live.check_user_file();
    force_due(&registry, "codex");
    tick(&registry).await;
    assert_eq!(transport.posts.load(Ordering::SeqCst), 1);
    tokio::time::timeout(Duration::from_secs(10), http_server)
        .await
        .expect("one usage read per tick")
        .unwrap();
}

/// insula reads other programs' SQLite stores (OpenCode's `opencode.db`,
/// Cursor's `state.vscdb`) with the bundled library. SQLite 3.7.0 through 3.51.2
/// can lose part of a committed WAL transaction when two connections write or
/// checkpoint at the same moment (sqlite.org/wal.html, section 11), so the
/// bundled copy must be 3.51.3 or newer.
#[test]
fn bundled_sqlite_has_the_wal_reset_fix() {
    let connection = rusqlite::Connection::open_in_memory().unwrap();
    let version: String = connection
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .unwrap();
    let parts: Vec<u32> = version
        .split('.')
        .map(|part| part.parse().unwrap())
        .collect();
    assert!(
        parts.as_slice() >= [3, 51, 3].as_slice(),
        "bundled SQLite {version} predates the WAL-reset fix in 3.51.3"
    );
}

/// A provider that spent a saved reset by itself reports the account, and the
/// next turn polls it although its normal poll isn't due yet.
#[tokio::test(start_paused = true)]
async fn an_automatically_redeemed_account_is_polled_on_the_next_turn() {
    struct Redeeming {
        fetches: Arc<AtomicUsize>,
        redeemed: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl UsageProvider for Redeeming {
        fn name(&self) -> &str {
            "claude"
        }

        fn take_redeemed_accounts(&self) -> Vec<String> {
            std::mem::take(&mut *self.redeemed.lock().unwrap())
        }

        async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            FetchAttempt::success(
                Some(AccountObservation::new(Some("acct-1".into()), None)),
                "api",
                Usage::default(),
            )
        }
    }

    let fetches = Arc::new(AtomicUsize::new(0));
    let redeemed = Arc::new(Mutex::new(Vec::new()));
    let registry = Registry::new(vec![Box::new(Redeeming {
        fetches: Arc::clone(&fetches),
        redeemed: Arc::clone(&redeemed),
    })]);
    let cancel = CancellationToken::new();
    for _ in 0..2 {
        registry.refresh_tick(&cancel).await;
    }
    assert_eq!(fetches.load(Ordering::SeqCst), 1, "the poll isn't due yet");
    redeemed.lock().unwrap().push("another-account".into());
    registry.refresh_tick(&cancel).await;
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    redeemed.lock().unwrap().push("acct-1".into());
    for _ in 0..2 {
        registry.refresh_tick(&cancel).await;
    }
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        2,
        "polled at once, and once"
    );
}
