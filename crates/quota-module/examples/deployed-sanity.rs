//! Run the wire-sanity checks against what the **deployed module** publishes.
//!
//! This is the companion to `quota-core`'s `wire-sanity` example, and the
//! difference is the point. That one builds a registry in-process, which has no
//! credential-vault client — so it cannot see the lane that serves most of the
//! labelled accounts in production, and a clean result there says nothing about
//! them. This connects to the running daemon as an ordinary consumer and checks
//! the array the module actually serves, vault lane included.
//!
//! The checks are `quota_core::wire_sanity`, shared with the other example rather
//! than reimplemented, so the two cannot drift into disagreeing about what a
//! coherent window is.
//!
//! Run: `cargo run -p quota-module --example deployed-sanity`
//! Filter to one provider: `cargo run -p quota-module --example deployed-sanity -- codex`
//!
//! Exits non-zero when something disagrees, or when it could not examine
//! anything, so it can gate a deploy.

use std::time::Duration;

// Reached through `quota_core` rather than added as direct dependencies: this
// example must decode with the exact same type definition the module serves, and
// a separate dependency line here could drift to a different version of the
// shared crate while still compiling.
use quota_core::{config::QuotaConfig, model::ProviderUsage, wire_sanity, Registry};

#[path = "../tests/common/mod.rs"]
mod common;

#[path = "support/connection.rs"]
mod connection;

#[tokio::main]
async fn main() {
    let (path, positional) = connection::connection_and_args();
    let filter = positional
        .first()
        .map(|value| value.to_string_lossy().into_owned());

    let mut stream = common::connect_consumer(&path).await;
    common::wait_for_catalog(&mut stream, common::MODULE_ID, Duration::from_secs(10)).await;
    let route = common::route_open(&mut stream, 1).await;
    // Called BEFORE usage.get so a broken drops op cannot hide behind a clean
    // usage report. Shipping an operation and verifying only the neighbouring one
    // is how a fix looked complete for a week in August: the tests drove a path
    // production does not take, and nothing read the wire.
    let drops = common::raw_route_request(
        &mut stream,
        route,
        2,
        serde_json::json!({ "method": "usage.drops", "params": {} }),
    )
    .await;
    check_drop_page(&drops);

    let body = common::usage_get(&mut stream, route, 3).await;

    let health_findings = check_health_identity(&mut stream).await;
    let signal_findings = check_self_signals(&mut stream).await;

    // The envelope is an OBJECT with `result` beside `completeProviders`, and this
    // checker had verified only the first half since the day the second shipped --
    // caught 2026-08-29 when a consumer reported the route hands back a bare array
    // and I could not disprove it from my own live check. `completeProviders` is
    // the ONLY thing that authorises a consumer to prune stored accounts, so a
    // checker blind to it would pass through the exact regression that silently
    // costs someone their account rows.
    //
    // Asserted as SHAPE, not as membership: which providers are complete varies
    // with what resolved identity this tick, so pinning names would fail on an
    // ordinary degraded lane. What must hold is that the key EXISTS, is an array,
    // and names only registered providers -- a rename or a dropped key reddens.
    // A name without an entry is right: it says that the provider has no account.
    //
    // Three failure modes, each driven against the live module rather than argued:
    //   key absent / renamed   -> the .get() arm below, "must carry completeProviders"
    //   present but null       -> "invalid type: null, expected a sequence"
    //   array of wrong element -> "invalid type: integer `1`, expected a string"
    // The first two share a code path in the sense that both end in a panic, but
    // NOT the same one: absence is caught by the .get(), a wrong type by the
    // decode. Proving one does not prove the other, which is why both were run.
    let complete = body.get("completeProviders").unwrap_or_else(|| {
        panic!(
            "usage.get envelope must carry completeProviders beside result; got keys {:?}",
            body.as_object().map(|map| map.keys().collect::<Vec<_>>())
        )
    });
    let complete: Vec<String> = serde_json::from_value(complete.clone())
        .expect("completeProviders must decode as a string array");

    let entries: Vec<ProviderUsage> = serde_json::from_value(body["result"].clone())
        .expect("usage.get result must decode as ProviderUsage[]");

    // The registry this checker was built with, not a hardcoded list, which would
    // drift on the next provider added. It only names its providers here; nothing
    // is fetched.
    let registry = Registry::with_defaults(QuotaConfig::default(), None);
    let registered = registry.provider_names();
    let mut name_findings = unregistered(
        "completeProviders",
        complete.iter().map(String::as_str),
        &registered,
    );

    // Decoding through the wire type rather than reading JSON keys by hand is
    // deliberate: a field renamed in the shared crate has to fail here, instead
    // of silently reading as absent and shrinking what gets checked.
    let entries: Vec<ProviderUsage> = match filter.as_deref() {
        Some(name) => entries
            .into_iter()
            .filter(|entry| entry.provider == name)
            .collect(),
        None => entries,
    };

    // The drop ring's records join to these entries by `(provider, account)`, and
    // that join is the whole point of the account field: detection runs per
    // CREDENTIAL, so one reset seen through two credentials writes two records, and
    // collapsing them is the only way to count events.
    //
    // Deliberately AFTER the drops page is read and shape-checked, so the ordering
    // property holds: a broken drops operation still fails before usage.get is
    // consulted at all.
    name_findings.extend(check_drop_account_join(&drops, &entries, &registered));

    if entries.is_empty() {
        match filter.as_deref() {
            Some(name) => println!("no entries for {name}: nothing was checked"),
            None => println!("the module published an empty array: nothing was checked"),
        }
        // Health is a separate axis and is still worth reporting: an empty array
        // is exactly when a consumer consults it, so suppressing it here would
        // hide the answer at the moment it is asked for.
        for finding in health_findings.iter().chain(&name_findings) {
            println!("  {finding}");
        }
        std::process::exit(2);
    }

    let report = wire_sanity::check_entries(&entries, wire_sanity::now());
    let labelled = entries
        .iter()
        .filter(|entry| entry.account.is_some())
        .count();
    let vault = entries
        .iter()
        .filter(|entry| entry.source.as_deref() == Some("vault"))
        .count();

    // Names the lane for the same reason the local checker does: both finish
    // with "findings: none", and only one of them saw the vault.
    println!("lane: deployed module through the daemon (vault lane included)");
    println!(
        "entries: {} ({} degraded, {labelled} labelled, {vault} vault-served)   windows checked: {}   pools checked: {} ({} amounts, {} bound comparisons, {} resets)   breakdown shares checked: {}   providers compared: {}",
        report.entries,
        report.degraded,
        report.windows_checked,
        report.pools_checked,
        report.pool_amounts_checked,
        report.pool_comparisons,
        report.pool_resets_checked,
        report.shares_checked,
        report.providers_compared
    );

    // Findings are reported before the no-windows exit. The cross-entry checks
    // examine degraded entries too, so an all-degraded array can still carry real
    // findings -- exiting on "nothing examined" first would discard precisely the
    // ones that survived the condition suppressing everything else.
    let findings: Vec<&String> = report
        .findings
        .iter()
        .chain(health_findings.iter())
        .chain(signal_findings.iter())
        .chain(name_findings.iter())
        .collect();
    if !findings.is_empty() {
        println!("findings: {}", findings.len());
        for finding in &findings {
            println!("  {finding}");
        }
        std::process::exit(1);
    }
    if report.examined_nothing() {
        println!("no windows to check: every entry is degraded");
        std::process::exit(2);
    }
    println!("findings: none");
}

/// Check the health conservation identity against the deployed module.
///
/// Consumers are told to assert `fresh + stale + pending + degraded +
/// unconfigured + withoutHandles == providersTotal` and alert on an imbalance, so the producer
/// should be checking it too -- a bucket that classifies a provider into nothing
/// under-sums silently, and the first person to notice would otherwise be a
/// consumer whose alert fires for a reason they cannot diagnose.
///
/// Read from the JSON metrics rather than through a typed struct, because this
/// must see what a consumer sees: a field that stopped being published should
/// fail here, not be quietly defaulted.
///
/// Check that the daemon ACCEPTED our self-signal declaration, not merely that a
/// binary carrying it is running.
///
/// THOSE ARE DIFFERENT CLAIMS AND I CONFLATED THEM ONCE. `buildCommit` matching
/// HEAD proves the deployed bytes contain the declaration. It says nothing about
/// whether the daemon parsed it, kept it, or dropped it at HELLO -- and a
/// manifest block that fails validation is exactly the kind of thing that can be
/// discarded without failing the registration that carried it. The module would
/// then be up, healthy, and declaring nothing, with every surface I habitually
/// check reading clean.
///
/// `catalog.list` is where the daemon republishes what it stored, so it is the
/// only consumer-reachable answer to "did the claim survive the trip".
///
/// Asserted as SHAPE, not as contents: that the block is present, non-empty, and
/// that every entry carries the two fields the registry exists to convey. Pinning
/// the entries themselves would redden on any honest change to what this module
/// does, which is the opposite of what a drift fence should do.
async fn check_self_signals(stream: &mut tokio::net::TcpStream) -> Vec<String> {
    let modules = common::catalog_list(stream, 4).await;
    let Some(me) = modules.iter().find(|m| m["module_id"] == common::MODULE_ID) else {
        return vec![format!(
            "{} is not in catalog.list, so nothing can be said about its manifest",
            common::MODULE_ID
        )];
    };

    let signals = &me["self_signals"];
    if signals.is_null() {
        return vec![
            "the daemon holds no self_signals for this module: either the block was \
             dropped in transit or this binary predates the declaration"
                .to_string(),
        ];
    }
    let Some(entries) = signals.as_array() else {
        return vec![format!("self_signals is not an array: {signals}")];
    };
    if entries.is_empty() {
        return vec![
            "self_signals is an affirmative empty list, but this module runs a \
             refresher and can spend banked credits -- an empty declaration here \
             would be a false zero, not an honest one"
                .to_string(),
        ];
    }

    let mut findings = Vec::new();
    for entry in entries {
        let name = entry["name"].as_str().unwrap_or("<unnamed>");
        // effect and anchored_to are the two axes the registry was built for:
        // effect separates a reading that can be subtracted afterwards from one
        // that rewrote the surface, and anchored_to separates a signal a
        // periodicity check can find from one that reproduces the surface's own
        // event grid. An entry missing either is a row that cannot be acted on.
        if entry["effect"].is_null() {
            findings.push(format!("self_signal {name} carries no effect"));
        }
        if entry["anchored_to"].is_null() {
            findings.push(format!("self_signal {name} carries no anchored_to"));
        }
    }
    findings
}

/// Asked as `supervisor.health`, which is the consumer-facing op. `health.check`
/// is the daemon's own request to a module and is not in the consumer
/// vocabulary, so this reads the record the supervisor last collected -- the same
/// one `ck module status` shows.
/// Pull this module's health metrics out of the supervisor's reply.
///
/// Searched by module id rather than by position: the reply covers every
/// supervised module, and indexing into it would silently start reading a
/// different module's numbers the moment the fleet's composition changed.
fn find_module_metrics(body: &serde_json::Value) -> Option<serde_json::Value> {
    fn walk(value: &serde_json::Value) -> Option<serde_json::Value> {
        match value {
            serde_json::Value::Object(map) => {
                let is_this_module = map
                    .get("module_id")
                    .or_else(|| map.get("id"))
                    .and_then(|id| id.as_str())
                    == Some(common::MODULE_ID);
                if is_this_module {
                    if let Some(metrics) = map.get("health").and_then(|h| h.get("metrics")) {
                        return Some(metrics.clone());
                    }
                    if let Some(metrics) = map.get("metrics") {
                        return Some(metrics.clone());
                    }
                }
                map.values().find_map(walk)
            }
            serde_json::Value::Array(values) => values.iter().find_map(walk),
            _ => None,
        }
    }
    walk(body)
}

async fn check_health_identity(stream: &mut tokio::net::TcpStream) -> Vec<String> {
    let reply =
        common::control_rpc(stream, 3, serde_json::json!({ "op": "supervisor.health" })).await;
    let body: serde_json::Value = match serde_json::from_slice(&reply.body) {
        Ok(value) => value,
        Err(error) => return vec![format!("supervisor.health reply did not decode: {error}")],
    };
    let Some(metrics) = find_module_metrics(&body) else {
        return vec![format!(
            "supervisor.health carried no metrics for {}",
            common::MODULE_ID
        )];
    };
    let metrics = &metrics;

    let number = |key: &str| metrics[key].as_u64();
    let list_len = |key: &str| metrics[key].as_array().map(|values| values.len() as u64);

    // Every term is required. Reading a missing field as zero would let the
    // identity balance by arithmetic while the module had stopped reporting a
    // whole bucket -- the failure this check exists to catch.
    let terms = [
        ("fresh", number("fresh")),
        ("stale", number("stale")),
        ("pending", number("pending")),
        ("degraded", list_len("degraded")),
        ("unconfigured", list_len("unconfigured")),
        ("withoutHandles", list_len("withoutHandles")),
        ("providersTotal", number("providersTotal")),
    ];
    let missing: Vec<&str> = terms
        .iter()
        .filter(|(_, value)| value.is_none())
        .map(|(name, _)| *name)
        .collect();
    if !missing.is_empty() {
        return vec![format!(
            "health metrics missing the terms of the conservation identity: {}",
            missing.join(", ")
        )];
    }

    // Before the refresher's first tick no provider is in any bucket, so the
    // identity is legitimately false and `lastTickAgeSecs` is the signal that it
    // has become meaningful. Checking it earlier would report an imbalance at
    // every module start, and a check that cries wolf at boot gets ignored by
    // the time it has something real to say.
    if metrics["lastTickAgeSecs"].is_null() {
        return Vec::new();
    }

    let value = |name: &str| {
        terms
            .iter()
            .find(|(key, _)| *key == name)
            .and_then(|(_, value)| *value)
            .unwrap_or_default()
    };
    let sum = value("fresh")
        + value("stale")
        + value("pending")
        + value("degraded")
        + value("unconfigured")
        + value("withoutHandles");
    let total = value("providersTotal");
    if sum != total {
        return vec![format!(
            "health buckets do not account for every provider: fresh {} + stale {} + pending {} \
             + degraded {} + unconfigured {} + withoutHandles {} = {sum}, but providersTotal is \
             {total}",
            value("fresh"),
            value("stale"),
            value("pending"),
            value("degraded"),
            value("unconfigured"),
            value("withoutHandles"),
        )];
    }
    Vec::new()
}

/// Names in `field` that no registered provider has, one finding each.
///
/// The registry is this checker's own build. A deployed module of another version
/// can know a provider that this one doesn't, so the finding says so.
fn unregistered<'a>(
    field: &str,
    names: impl IntoIterator<Item = &'a str>,
    registered: &[&str],
) -> Vec<String> {
    let unknown: std::collections::BTreeSet<&str> = names
        .into_iter()
        .filter(|name| !registered.contains(name))
        .collect();
    unknown
        .into_iter()
        .map(|name| {
            format!(
                "{field} names {name:?}, which this checker's build doesn't register: a wrong \
                 name, or a deployed module of another version"
            )
        })
        .collect()
}

/// Join the drop records to the entries `usage.get` publishes now, and report
/// the records of a provider that isn't registered.
///
/// A record whose account isn't published is counted, not reported: the ring
/// outlives the slots that wrote it, so removing an account leaves its records
/// behind. A record without an account joins only to its own vault credential.
fn check_drop_account_join(
    page: &serde_json::Value,
    entries: &[ProviderUsage],
    registered: &[&str],
) -> Vec<String> {
    let Some(drops) = page["drops"].as_array() else {
        return Vec::new();
    };
    let mut joined = 0usize;
    let mut gone = 0usize;
    let mut unattributed = 0usize;
    for drop in drops {
        let account = drop["account"].as_str();
        let credential = drop["credentialRef"].as_str();
        if account.is_none() && credential.is_none() {
            unattributed += 1;
            continue;
        }
        let published = entries.iter().any(|entry| {
            drop["provider"] == entry.provider
                && match account {
                    Some(account) => {
                        entry.account.as_deref() == Some(account)
                            && entry.person_id.as_deref() == drop["personId"].as_str()
                    }
                    None => {
                        entry.account.is_none() && entry.credential_ref.as_deref() == credential
                    }
                }
        });
        if published {
            joined += 1;
        } else {
            gone += 1;
        }
    }
    // The denominators, so a clean line is readable: zero joined because nothing
    // was attributable reads very differently from zero joined because the check
    // never ran.
    println!(
        "  usage.drops join: {joined} record(s) joined to an entry, \
         {gone} of an entry not published now, \
         {unattributed} unattributable (no identity on that lane)"
    );
    let providers = drops
        .iter()
        .map(|drop| drop["provider"].as_str().unwrap_or_default());
    unregistered("usage.drops", providers, registered)
}

/// Check the shape a consumer polls for events, on the deployed module.
///
/// Deliberately not "did it return 200". The three fields a consumer needs are
/// exactly the three that make an empty page readable, and an empty ring -- the
/// ordinary state on a quiet host -- is when they are easiest to get wrong,
/// because every assertion about the records themselves passes vacuously.
fn check_drop_page(page: &serde_json::Value) {
    let epoch = page["epoch"].as_str().unwrap_or_else(|| {
        panic!("usage.drops must state an epoch, or a held cursor cannot be validated: {page}")
    });
    assert!(
        !epoch.trim().is_empty(),
        "an empty epoch identifies nothing: {page}"
    );

    let next = page["next"].as_u64().unwrap_or_else(|| {
        panic!("usage.drops must state the next sequence so a consumer can resume: {page}")
    });

    let drops = page["drops"]
        .as_array()
        .unwrap_or_else(|| panic!("usage.drops must carry a drops array, empty or not: {page}"));

    // `oldestRetained` is absent exactly when the ring is empty, and present
    // otherwise. Checking BOTH directions here rather than one, because the
    // absent case is the one this host produces and it would pass on its own.
    match page.get("oldestRetained").and_then(|v| v.as_u64()) {
        None => assert!(
            drops.is_empty(),
            "a ring holding records must say which is oldest, or a consumer \
             cannot tell a lost cursor from a quiet interval: {page}"
        ),
        Some(oldest) => {
            assert!(
                !drops.is_empty(),
                "an empty ring must not claim to retain a sequence: {page}"
            );
            assert!(
                oldest < next,
                "the oldest retained sequence must precede the next: {page}"
            );
        }
    }

    for drop in drops {
        assert!(
            drop["seq"].as_u64().is_some_and(|seq| seq < next),
            "every record needs a sequence below the next cursor: {drop}"
        );
        let at = drop["at"].as_str().unwrap_or_else(|| {
            panic!(
                "every record needs a timestamp, so a consumer can resume from its own log: {drop}"
            )
        });
        // Shape-checked rather than parsed: this crate does not depend on a date
        // library, and pulling one in for a checker would add a dependency to the
        // deployed binary's crate to satisfy an example. The property that
        // matters here is that a timestamp is present and looks like an instant;
        // the canonical-format guarantee is pinned by unit tests in quota-core.
        assert!(
            at.len() >= 20 && at.contains('T') && (at.ends_with('Z') || at.contains('+')),
            "record timestamp does not look like RFC3339: {drop}"
        );
        assert!(
            drop["observedContinuously"].is_boolean(),
            "the confidence flag must be stated, never inferred from absence: {drop}"
        );

        // `account` is what makes these records COUNTABLE: detection runs per
        // credential, so a provider reached through several credentials emits one
        // record per credential for a single reset, and only this field lets a
        // consumer collapse them. Absent is legal and load-bearing -- a
        // cookie lane resolves no identity, and those records genuinely
        // cannot be collapsed -- so the check is on the value when present, not on
        // presence.
        if let Some(account) = drop.get("account") {
            let account = account.as_str().unwrap_or_else(|| {
                panic!("account must be a string when present, never null: {drop}")
            });
            assert!(
                !account.trim().is_empty(),
                "an empty account is worse than an absent one -- it claims an \
                 attribution that cannot be joined: {drop}"
            );
            // The JOIN against `usage.get` is counted separately, after those
            // entries exist: this page is read FIRST on purpose, so that a broken
            // drops operation cannot hide behind clean usage reporting.
        }
    }

    // Print the records, not only the count. This is the ONLY reader of
    // usage.drops on this host -- there is no CLI path to it -- and a feature
    // whose entire deliverable IS these records was verifiable only as a number.
    // A count answers "did the ring accumulate"; it cannot answer "is this drop
    // real", which is the question every design decision on the transition-event
    // work depends on. Four codex drops in ninety minutes is either a defect in
    // the relaxation guard or a genuine reset, and the count reads identically
    // either way.
    for drop in drops {
        println!(
            "    drop seq {} {} {} account={} continuous={}",
            drop["seq"],
            drop["at"].as_str().unwrap_or("?"),
            drop["provider"].as_str().unwrap_or("?"),
            // Printed as `-` rather than omitted: an unattributable record and an
            // attributed one must be distinguishable at a glance, since only the
            // second can be collapsed into an event count.
            drop["account"].as_str().unwrap_or("-"),
            drop["observedContinuously"]
        );
    }
    println!(
        "  usage.drops: epoch {epoch}, next {next}, {} record(s) retained",
        drops.len()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const REGISTERED: &[&str] = &["codex", "factory"];

    #[test]
    fn a_complete_provider_may_have_no_entry_but_must_be_registered() {
        let check =
            |names: &[&str]| unregistered("completeProviders", names.iter().copied(), REGISTERED);
        // `factory` answered that it has no account; `codex` has entries.
        assert_eq!(check(&["codex", "factory"]), Vec::<String>::new());
        let findings = check(&["codex", "factroy"]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].contains("\"factroy\""), "{findings:?}");
        // The names a real build registers, and nothing is fetched for them.
        let registry = Registry::with_defaults(QuotaConfig::default(), None);
        assert!(registry.provider_names().contains(&"factory"));
    }

    fn page(provider: &str, account: &str) -> serde_json::Value {
        json!({"epoch":"synthetic", "oldestRetained":1, "next":2, "drops":[
            {"seq":1, "at":"2026-01-01T00:00:00Z", "provider":provider,
                "account":account, "observedContinuously":true}]})
    }

    #[test]
    fn a_drop_may_outlive_its_account_but_not_name_an_unknown_provider() {
        let survivor: ProviderUsage =
            serde_json::from_value(json!({"provider":"codex", "account":"kept"})).unwrap();
        let check = |provider: &str, account: &str| {
            let page = page(provider, account);
            check_drop_page(&page);
            check_drop_account_join(&page, std::slice::from_ref(&survivor), REGISTERED)
        };
        assert_eq!(check("codex", "kept"), Vec::<String>::new());
        assert_eq!(check("codex", "removed"), Vec::<String>::new());
        let findings = check("codxe", "kept");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].contains("\"codxe\""), "{findings:?}");
    }

    #[test]
    #[should_panic(expected = "an empty account is worse than an absent one")]
    fn a_drop_with_an_empty_account_is_still_refused() {
        check_drop_page(&page("codex", " "));
    }
}
