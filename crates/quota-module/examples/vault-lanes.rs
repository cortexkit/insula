//! Check that every credential in the module's installed scoped snapshot reaches
//! a serving vault lane.
//!
//! The snapshot is read from the module's health report through the daemon. This
//! process deliberately does not enumerate the vault: a standalone client has a
//! direct principal, while `credential.list_scoped` is authorised only on the
//! supervised module's `reserved:insula` route. It also runs no refresher of its
//! own, so its configured set cannot drift from the snapshot the deployed module
//! actually installed.
//!
//! Four counts describe different populations and are always printed separately:
//! `enumerated` credential rows, routed `(credential_id, provider)` pairs,
//! distinct expected providers after precedence suppression, and providers the
//! checker actually examined.
//!
//! Exit 0 means checked and clean, 1 means checked with findings, and 2 means no
//! defensible verdict was possible.
//!
//! Run against the deployed module through the daemon:
//! `cargo run -p quota-module --example vault-lanes`

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use quota_core::model::ProviderUsage;
use serde_json::Value;
use subc_daemon::Frame;
use subc_protocol::{BindIdentity, FrameType, RouteTarget};
use subc_transport::{authenticate_client, connection_file};
use tokio::net::TcpStream;

#[path = "../tests/common/mod.rs"]
mod common;

/// Providers where a non-vault lane takes precedence over a vault lane.
///
/// These remain visible in the routed-pair count but are omitted from the
/// expected-provider count because the published row can truthfully carry the
/// winning non-vault source. The checker still verifies that the premise is
/// visible on the wire; an exemption with no non-vault row is a finding.
const DUAL_LANE: &[(&str, &str)] = &[(
    "antigravity",
    "a local editor process is probed first and wins when both are healthy",
)];

/// Enumerated ids intentionally unsupported by this module.
///
/// Exact ids only. A prefix exemption would hide a new routing-table defect for
/// another credential in the same vendor family.
///
/// A TWIN OF `DELIBERATELY_UNCLAIMED` IN `scripts/vault-id-families.py`, and the
/// two drifted within a day of the cutover: that one listed four ids with reasons,
/// this one listed one, so on a healthy host this checker reported three findings
/// for credentials the other already explained. A checker that is never zero when
/// nothing is wrong is ignored within a week. Keep the ids and reasons identical;
/// adding an id to one without the other is the defect this note exists for.
const ENUMERATED_UNSUPPORTED: &[(&str, &str)] = &[
    (
        "apikey:typesafe",
        "inference API keys cannot read billing; use a console.typesafe.ai session cookie",
    ),
    (
        "apikey:openai",
        "ordinary API keys cannot read Platform billing; use a browser session key",
    ),
    (
        "apikey:openai:fixture",
        "ordinary API keys cannot read Platform billing; use a browser session key",
    ),
    (
        "apikey:openai-admin",
        "Admin API keys cannot read Platform billing; use a browser session key",
    ),
    (
        "apikey:openai-admin:fixture",
        "Admin API keys cannot read Platform billing; use a browser session key",
    ),
    (
        "apikey:cerebras",
        "declined: the endpoint is Cloudflare-blocked and exposes no usage API",
    ),
    (
        "apikey:fireworks-ai",
        "declined: no structured usage endpoint",
    ),
    ("apikey:minimax", "an inference key is not a Token Plan key"),
    (
        "apikey:minimax-cn",
        "an inference key is not a Token Plan key",
    ),
    (
        "apikey:zai-api",
        "a standard inference key is not a Coding Plan key",
    ),
    (
        "apikey:zhipuai",
        "the personal balance host is not listed for this key",
    ),
    (
        "apikey:moonshot",
        "an inference key is not a Kimi Coding Plan key",
    ),
    (
        "apikey:moonshotai-cn",
        "an inference key is not a Kimi Coding Plan key",
    ),
];

#[path = "support/connection.rs"]
mod connection;

#[derive(Clone, Debug, PartialEq, Eq)]
struct InstalledSnapshot {
    credential_ids: Vec<String>,
    mapping_warning: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SnapshotReadback {
    Granted(InstalledSnapshot),
    NotGranted,
}

#[derive(Clone, Debug, Default)]
struct UsageReadback {
    entries: Vec<ProviderUsage>,
    complete_providers: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    enumerated: usize,
    routed: usize,
    expected: usize,
    checked: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CheckReport {
    exit_code: i32,
    counts: Option<Counts>,
    lines: Vec<String>,
}

impl CheckReport {
    fn could_not_check(message: impl Into<String>) -> Self {
        Self {
            exit_code: 2,
            counts: None,
            lines: vec![format!("error: {}", message.into())],
        }
    }

    fn print(&self) {
        for line in &self.lines {
            println!("{line}");
        }
    }
}

fn providers_for_id<'a>(credential_id: &str, families: &'a [(&str, &str)]) -> Vec<&'a str> {
    families
        .iter()
        .filter(|(prefix, _)| {
            quota_core::vault_handles::handle_id_names_family(credential_id, prefix)
        })
        .map(|(_, provider)| *provider)
        .collect()
}

fn is_enrichment(family: &str) -> bool {
    quota_core::vault_handles::ENRICHMENT_FAMILIES
        .iter()
        .any(|(enrichment, _)| *enrichment == family)
}

fn find_module_metrics<'a>(value: &'a Value, module_id: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => {
            let is_target = map
                .get("module_id")
                .or_else(|| map.get("id"))
                .and_then(Value::as_str)
                == Some(module_id);
            if is_target {
                if let Some(metrics) = map.get("health").and_then(|health| health.get("metrics")) {
                    return Some(metrics);
                }
                if let Some(metrics) = map.get("metrics") {
                    return Some(metrics);
                }
            }
            map.values()
                .find_map(|child| find_module_metrics(child, module_id))
        }
        Value::Array(values) => values
            .iter()
            .find_map(|child| find_module_metrics(child, module_id)),
        _ => None,
    }
}

fn parse_snapshot_metrics(metrics: &Value) -> Result<SnapshotReadback, String> {
    let metrics = metrics
        .as_object()
        .ok_or_else(|| "module health metrics are not a JSON object".to_string())?;

    match metrics.get("vaultEnumerationFailure") {
        Some(Value::String(failure)) if failure == "principal is not granted" => {
            return Ok(SnapshotReadback::NotGranted);
        }
        Some(Value::String(failure)) => {
            let age = metrics
                .get("retainedVaultSnapshotAgeSecs")
                .filter(|value| !value.is_null())
                .map(|value| format!("; retained snapshot age {value}s"))
                .unwrap_or_default();
            return Err(format!(
                "scoped credential enumeration failed: {failure}{age}"
            ));
        }
        Some(Value::Null) => {}
        Some(other) => {
            return Err(format!(
                "vaultEnumerationFailure has unexpected shape: {other}"
            ));
        }
        None => return Err("health metrics omit vaultEnumerationFailure".to_string()),
    }

    let ids = metrics
        .get("scopedCredentialIds")
        .and_then(Value::as_array)
        .ok_or_else(|| "health metrics omit scopedCredentialIds[]".to_string())?;
    let credential_ids = ids
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| "scopedCredentialIds contains a non-string value".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mapping_warning = match metrics.get("vaultMappingWarning") {
        Some(Value::String(warning)) => Some(warning.clone()),
        Some(Value::Null) | None => None,
        Some(other) => return Err(format!("vaultMappingWarning has unexpected shape: {other}")),
    };

    Ok(SnapshotReadback::Granted(InstalledSnapshot {
        credential_ids,
        mapping_warning,
    }))
}

fn counts_lines(counts: Counts) -> Vec<String> {
    vec![
        format!("  enumerated rows: {}", counts.enumerated),
        format!("  routed id-provider pairs: {}", counts.routed),
        format!("  expected providers: {}", counts.expected),
        format!("  checked providers: {}", counts.checked),
    ]
}

fn evaluate(
    readback: Result<SnapshotReadback, String>,
    usage: Result<UsageReadback, String>,
    families: &[(&str, &str)],
    dual_lane: &[(&str, &str)],
    unsupported: &[(&str, &str)],
) -> CheckReport {
    let installed = match readback {
        Err(error) => return CheckReport::could_not_check(error),
        Ok(SnapshotReadback::NotGranted) => {
            return CheckReport::could_not_check("principal is not granted");
        }
        Ok(SnapshotReadback::Granted(installed)) => installed,
    };

    let outranked = |family: &str, provider: &str| {
        quota_core::vault_handles::family_is_outranked(family, provider, |better| {
            installed
                .credential_ids
                .iter()
                .any(|id| quota_core::vault_handles::handle_id_names_family(id, better))
        })
    };
    let mimo_api_providers: Vec<_> = installed
        .credential_ids
        .iter()
        .filter_map(|id| {
            [
                "apikey:xiaomi-token-plan-cn",
                "apikey:xiaomi-token-plan-sgp",
            ]
            .into_iter()
            .find(|family| quota_core::vault_handles::handle_id_names_family(id, family))
            .and_then(|family| family.strip_prefix("apikey:"))
        })
        .collect();
    let mut identityless_families: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    // Families of which the module accepts several deposits: it learns whose each
    // one is, or publishes no row for them.
    for (prefix, provider) in families {
        if (prefix.starts_with("cookie:") || prefix.starts_with("apikey:"))
            && !is_enrichment(prefix)
            && !outranked(prefix, provider)
            && !matches!(
                *prefix,
                "cookie:platform.claude.com" | "apikey:openai-session" | "cookie:xiaomimimo.com"
            )
        {
            identityless_families.entry(prefix).or_default();
        }
    }
    for credential_id in &installed.credential_ids {
        for (prefix, ids) in &mut identityless_families {
            if quota_core::vault_handles::handle_id_names_family(credential_id, prefix) {
                ids.push(credential_id);
            }
        }
    }
    identityless_families.retain(|_, ids| ids.len() > 1);
    let refused_ids: BTreeSet<&str> = identityless_families
        .values()
        .flat_map(|ids| ids.iter().copied())
        .collect();

    let mut expected: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut routed_providers = BTreeSet::new();
    let mut unmapped = Vec::new();
    let mut deliberately_unsupported = Vec::new();
    let mut enrichment = Vec::new();
    let mut routed = 0;

    for credential_id in &installed.credential_ids {
        // Read by a provider without being a lane of its own, even when the family
        // is also routed, so it has no slot and is still consumed, not dark.
        if let Some((_, reader)) =
            quota_core::vault_handles::ENRICHMENT_FAMILIES
                .iter()
                .find(|(family, _)| {
                    quota_core::vault_handles::handle_id_names_family(credential_id, family)
                })
        {
            enrichment.push((credential_id.clone(), *reader));
            continue;
        }
        let providers = providers_for_id(credential_id, families);
        if providers.is_empty() {
            if let Some((_, reason)) = unsupported
                .iter()
                .find(|(unsupported_id, _)| credential_id == unsupported_id)
            {
                deliberately_unsupported.push((credential_id.clone(), *reason));
            } else {
                unmapped.push(credential_id.clone());
            }
            continue;
        }

        routed += providers.len();
        for provider in providers {
            routed_providers.insert(provider);
            let precedence_suppressed = families.iter().any(|(family, reader)| {
                *reader == provider
                    && quota_core::vault_handles::handle_id_names_family(credential_id, family)
                    && outranked(family, reader)
            });
            if !dual_lane.iter().any(|(name, _)| *name == provider)
                && !precedence_suppressed
                && !refused_ids.contains(credential_id.as_str())
            {
                expected
                    .entry(provider)
                    .or_default()
                    .push(credential_id.clone());
            }
        }
    }

    let mut counts = Counts {
        enumerated: installed.credential_ids.len(),
        routed,
        expected: expected.len(),
        checked: 0,
    };

    if counts.enumerated == 0 {
        let mut lines = counts_lines(counts);
        lines.push("  findings: installed scoped snapshot contains zero rows".to_string());
        return CheckReport {
            exit_code: 1,
            counts: Some(counts),
            lines,
        };
    }

    let usage = match usage {
        Ok(usage) => usage,
        Err(error) => return CheckReport::could_not_check(error),
    };

    let serving_vault: BTreeSet<&str> = usage
        .entries
        .iter()
        .filter(|entry| entry.source.as_deref() == Some("vault") && entry.usage.is_some())
        .filter(|entry| {
            if entry.provider != "mimo" {
                return true;
            }
            // A cookie (or a reading from the other region) must not hide
            // a dark Token Plan lane. Conflicting keys must not serve at all.
            match mimo_api_providers.as_slice() {
                [] => entry.api_provider.is_none(),
                [slug] => entry.api_provider.as_deref() == Some(*slug),
                _ => false,
            }
        })
        .map(|entry| entry.provider.as_str())
        .collect();

    let mut dark = Vec::new();
    let mut incomplete = Vec::new();
    for (provider, credential_ids) in &expected {
        counts.checked += 1;
        if !serving_vault.contains(provider) {
            dark.push((*provider, credential_ids.clone()));
            continue;
        }
        if usage.complete_providers.contains(*provider) {
            continue;
        }
        let published = usage
            .entries
            .iter()
            .filter(|entry| entry.provider == *provider)
            .count();
        if published < credential_ids.len() {
            incomplete.push((*provider, published, credential_ids.len()));
        }
    }

    let stale_exemptions: Vec<(&str, &str)> = dual_lane
        .iter()
        .copied()
        .filter(|(provider, _)| routed_providers.contains(provider))
        .filter(|(provider, _)| {
            !usage.entries.iter().any(|entry| {
                entry.provider == *provider
                    && entry
                        .source
                        .as_deref()
                        .is_some_and(|source| source != "vault")
            })
        })
        .collect();

    let mut lines = counts_lines(counts);
    for (credential_id, reason) in &deliberately_unsupported {
        lines.push(format!(
            "  unsupported: {credential_id}: {reason}; no lane is expected"
        ));
    }
    for (credential_id, reader) in &enrichment {
        lines.push(format!(
            "  enrichment: {credential_id}: read by {reader} for optional extras; no lane is expected"
        ));
    }
    for credential_id in &unmapped {
        lines.push(format!(
            "  finding: {credential_id}: enumerated but no credential family maps it"
        ));
    }
    for (family, credential_ids) in &identityless_families {
        lines.push(format!(
            "  finding: {family}: multiple identity-less credential rows are refused: {}",
            credential_ids.join(", ")
        ));
    }
    if let Some(warning) = &installed.mapping_warning {
        lines.push(format!("  snapshot mapping warning: {warning}"));
    }
    for (provider, credential_ids) in &dark {
        lines.push(format!(
            "  finding: {provider}: DARK with {} credential row(s): {}",
            credential_ids.len(),
            credential_ids.join(", ")
        ));
    }
    for (provider, published, configured) in &incomplete {
        lines.push(format!(
            "  finding: {provider}: published {published} entr(ies) for {configured} credential row(s)"
        ));
    }
    for (provider, reason) in &stale_exemptions {
        lines.push(format!(
            "  finding: stale DUAL_LANE exemption for {provider}: no non-vault row proves `{reason}`"
        ));
    }

    let findings = unmapped.len()
        + identityless_families.len()
        + dark.len()
        + incomplete.len()
        + stale_exemptions.len();
    if counts.checked == 0 && findings == 0 {
        lines.push(
            "error: no provider was actually checked; a clean result would be vacuous".into(),
        );
        return CheckReport {
            exit_code: 2,
            counts: Some(counts),
            lines,
        };
    }

    if findings == 0 {
        lines.push("  findings: none".to_string());
        CheckReport {
            exit_code: 0,
            counts: Some(counts),
            lines,
        }
    } else {
        lines.push(format!("  findings: {findings}"));
        CheckReport {
            exit_code: 1,
            counts: Some(counts),
            lines,
        }
    }
}

async fn connect_to_daemon(path: &Path) -> Result<TcpStream, String> {
    let info = connection_file::read(path)
        .map_err(|error| format!("could not read daemon connection file: {error}"))?;
    let endpoint = info
        .endpoints
        .first()
        .ok_or_else(|| "daemon connection file contains no endpoints".to_string())?;
    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|error| format!("could not connect to daemon: {error}"))?;
    authenticate_client(&mut stream, &info, Duration::from_secs(2))
        .await
        .map_err(|error| format!("daemon authentication failed: {error}"))?;
    Ok(stream)
}

fn frame_error(context: &str, frame: &Frame) -> String {
    let detail = String::from_utf8_lossy(&frame.body);
    format!("{context} returned a daemon route error: {detail}")
}

async fn read_installed_snapshot(stream: &mut TcpStream) -> Result<SnapshotReadback, String> {
    let frame =
        common::control_rpc(stream, 1, serde_json::json!({ "op": "supervisor.health" })).await;
    if frame.header.ty == FrameType::Error {
        return Err(frame_error("supervisor.health", &frame));
    }
    if frame.header.ty != FrameType::Response {
        return Err(format!(
            "supervisor.health returned unexpected frame {:?}",
            frame.header.ty
        ));
    }
    let body: Value = serde_json::from_slice(&frame.body)
        .map_err(|error| format!("supervisor.health reply was not JSON: {error}"))?;
    let metrics = find_module_metrics(&body, common::MODULE_ID).ok_or_else(|| {
        format!(
            "supervisor.health carried no metrics for {}",
            common::MODULE_ID
        )
    })?;
    parse_snapshot_metrics(metrics)
}

async fn open_usage_route(stream: &mut TcpStream) -> Result<common::Route, String> {
    let identity = BindIdentity::new("vault-lanes", "readback-check");
    let target = RouteTarget::ManagementSurface {
        module_id: common::MODULE_ID.to_string(),
    };
    let frame = common::control_rpc(
        stream,
        2,
        serde_json::json!({
            "op": "route.open",
            "target": target,
            "identity": identity,
        }),
    )
    .await;
    if frame.header.ty == FrameType::Error {
        return Err(frame_error("route.open", &frame));
    }
    if frame.header.ty != FrameType::Response {
        return Err(format!(
            "route.open returned unexpected frame {:?}",
            frame.header.ty
        ));
    }
    let body: Value = serde_json::from_slice(&frame.body)
        .map_err(|error| format!("route.open reply was not JSON: {error}"))?;
    let channel = body
        .get("route_channel")
        .and_then(Value::as_u64)
        .ok_or_else(|| "route.open reply omitted route_channel".to_string())?;
    let epoch = body
        .get("route_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| "route.open reply omitted route_epoch".to_string())?;
    Ok(common::Route {
        channel: channel as u16,
        epoch: epoch as u32,
    })
}

async fn read_usage(stream: &mut TcpStream, route: common::Route) -> Result<UsageReadback, String> {
    let frame = common::raw_route_frame(
        stream,
        route,
        3,
        serde_json::json!({ "method": "usage.get", "params": {} }),
    )
    .await;
    if frame.header.ty == FrameType::Error {
        return Err(frame_error("usage.get", &frame));
    }
    if frame.header.ty != FrameType::Response {
        return Err(format!(
            "usage.get returned unexpected frame {:?}",
            frame.header.ty
        ));
    }
    let body: Value = serde_json::from_slice(&frame.body)
        .map_err(|error| format!("usage.get reply was not JSON: {error}"))?;
    let entries = serde_json::from_value::<Vec<ProviderUsage>>(
        body.get("result")
            .cloned()
            .ok_or_else(|| "usage.get reply omitted result[]".to_string())?,
    )
    .map_err(|error| format!("usage.get result did not decode: {error}"))?;
    let complete_providers = body
        .get("completeProviders")
        .cloned()
        .map(serde_json::from_value::<Vec<String>>)
        .transpose()
        .map_err(|error| format!("completeProviders did not decode: {error}"))?
        .unwrap_or_default()
        .into_iter()
        .collect();
    Ok(UsageReadback {
        entries,
        complete_providers,
    })
}

#[tokio::main]
async fn main() {
    let (path, _) = connection::connection_and_args();
    let mut stream = match connect_to_daemon(&path).await {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    };

    let readback = read_installed_snapshot(&mut stream).await;
    let usage = match &readback {
        Ok(SnapshotReadback::Granted(snapshot)) if !snapshot.credential_ids.is_empty() => {
            match open_usage_route(&mut stream).await {
                Ok(route) => read_usage(&mut stream, route).await,
                Err(error) => Err(error),
            }
        }
        _ => Ok(UsageReadback::default()),
    };

    let report = evaluate(
        readback,
        usage,
        quota_core::vault_handles::CREDENTIAL_FAMILIES,
        DUAL_LANE,
        ENUMERATED_UNSUPPORTED,
    );
    report.print();
    if report.exit_code != 0 {
        std::process::exit(report.exit_code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quota_core::model::Usage;

    #[test]
    fn typesafe_cookie_routes_and_its_inference_key_stays_unsupported() {
        let report = evaluate(
            granted(&["cookie:console.typesafe.ai:fixture", "apikey:typesafe"]),
            usage(vec![healthy("typesafe", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(report.exit_code, 0, "{report:?}");
        let counts = report.counts.unwrap();
        assert_eq!(counts.routed, 1);
        assert_eq!(counts.checked, 1);
    }

    #[test]
    fn copilot_sign_ins_route_without_a_token_deposit() {
        let row = |account: &str| {
            let mut row = healthy("copilot", "vault");
            row.account = Some(account.to_string());
            row
        };
        let report = evaluate(
            granted(&["copilot:github", "copilot:github:fixture"]),
            usage(vec![row("first"), row("second")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(report.exit_code, 0, "{report:?}");
        let counts = report.counts.unwrap();
        assert_eq!(counts.routed, 2);
        assert_eq!(counts.checked, 1);
    }

    #[test]
    fn openai_platform_sessions_route_and_api_keys_stay_unsupported() {
        let report = evaluate(
            granted(&[
                "apikey:openai-session",
                "apikey:openai-session:fixture",
                "apikey:openai",
                "apikey:openai:fixture",
                "apikey:openai-admin",
                "apikey:openai-admin:fixture",
            ]),
            usage(vec![
                healthy("openai-platform", "vault"),
                healthy("openai-platform", "vault"),
            ]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(report.exit_code, 0, "{report:?}");
        let counts = report.counts.unwrap();
        assert_eq!(counts.routed, 2);
        assert_eq!(counts.checked, 1);
    }

    fn healthy(provider: &str, source: &str) -> ProviderUsage {
        ProviderUsage::healthy(provider, None, source, Usage::default())
    }

    fn granted(ids: &[&str]) -> Result<SnapshotReadback, String> {
        Ok(SnapshotReadback::Granted(InstalledSnapshot {
            credential_ids: ids.iter().map(|id| (*id).to_string()).collect(),
            mapping_warning: None,
        }))
    }

    fn usage(entries: Vec<ProviderUsage>) -> Result<UsageReadback, String> {
        Ok(UsageReadback {
            entries,
            complete_providers: BTreeSet::new(),
        })
    }

    #[test]
    fn installed_health_snapshot_drives_the_checker_without_a_local_refresher() {
        let metrics = serde_json::json!({
            "scopedCredentialIds": ["oauth:anthropic", "oauth:anthropic:second"],
            "vaultEnumerationFailure": null,
            "retainedVaultSnapshotAgeSecs": null,
            "vaultMappingWarning": null,
        });
        let readback = parse_snapshot_metrics(&metrics);
        let report = evaluate(
            readback,
            usage(vec![healthy("claude", "vault"), healthy("claude", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );

        assert_eq!(report.exit_code, 0, "{report:?}");
        assert_eq!(report.counts.unwrap().enumerated, 2);
    }

    /// The Kimi web deposit is consumed by kimi-for-coding's enrichment, so it is
    /// neither a lane that must serve nor an unmapped id. The control is an id no
    /// table names, which must still be a finding.
    #[test]
    fn an_enrichment_deposit_is_consumed_rather_than_unmapped() {
        let report = evaluate(
            granted(&["apikey:kimi-for-coding", "cookie:kimi.com:ufuk"]),
            usage(vec![healthy("kimi-for-coding", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(report.exit_code, 0, "{report:?}");
        assert!(
            report
                .lines
                .iter()
                .any(|line| line.contains("enrichment: cookie:kimi.com:ufuk")),
            "{report:?}"
        );

        let control = evaluate(
            granted(&["apikey:kimi-for-coding", "cookie:unknown.example"]),
            usage(vec![healthy("kimi-for-coding", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(control.exit_code, 1, "{control:?}");
    }

    #[test]
    fn the_catalogue_kimi_plan_key_routes_to_the_coding_reader() {
        let report = evaluate(
            granted(&["apikey:kimi-code-plan-cn:fixture"]),
            usage(vec![healthy("kimi-for-coding", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(report.exit_code, 0, "{report:?}");
        assert_eq!(report.counts.unwrap().expected, 1);
    }

    #[test]
    fn opendesign_deposit_is_routed_and_must_serve_from_the_vault() {
        for id in [
            "cookie:amr-api.open-design.ai",
            "cookie:amr-api.open-design.ai:fixture",
        ] {
            let report = evaluate(
                granted(&[id]),
                usage(vec![healthy("opendesign", "vault")]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            );
            assert_eq!(report.exit_code, 0, "{report:?}");
            let missing = evaluate(
                granted(&[id]),
                usage(vec![]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            );
            assert_eq!(missing.exit_code, 1, "{missing:?}");
        }
    }

    #[test]
    fn all_four_populations_are_counted_separately() {
        let report = evaluate(
            granted(&[
                "cookie:opencode.ai",
                "oauth:anthropic",
                "oauth:anthropic:second",
                "oauth:anthropic:third",
                "antigravity:google",
            ]),
            usage(vec![
                healthy("opencode", "vault"),
                healthy("opencodego", "vault"),
                healthy("claude", "vault"),
                healthy("claude", "vault"),
                healthy("claude", "vault"),
                healthy("antigravity", "local"),
            ]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        let counts = report.counts.expect("a checked report has counts");

        assert_eq!(counts.enumerated, 5);
        assert_eq!(counts.routed, 6);
        assert_eq!(counts.expected, 3);
        assert_eq!(counts.checked, 3);
        assert_eq!(report.exit_code, 0, "{report:?}");
    }

    #[test]
    fn readback_and_route_failures_exit_two_and_print_the_error() {
        let readback_failure = evaluate(
            parse_snapshot_metrics(&serde_json::json!({
                "scopedCredentialIds": ["retained"],
                "vaultEnumerationFailure": "health readback failed",
                "retainedVaultSnapshotAgeSecs": 17,
            })),
            usage(Vec::new()),
            &[],
            &[],
            &[],
        );
        assert_eq!(readback_failure.exit_code, 2);
        assert!(readback_failure
            .lines
            .join("\n")
            .contains("health readback failed; retained snapshot age 17s"));

        let route_failure = evaluate(
            granted(&["oauth:anthropic"]),
            Err("route.open returned unknown_module".into()),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(route_failure.exit_code, 2);
        assert!(route_failure
            .lines
            .join("\n")
            .contains("route.open returned unknown_module"));
    }

    #[test]
    fn zero_grants_and_zero_rows_have_distinct_exit_contracts() {
        let not_granted = evaluate(
            parse_snapshot_metrics(&serde_json::json!({
                "scopedCredentialIds": ["retained"],
                "vaultEnumerationFailure": "principal is not granted",
                "retainedVaultSnapshotAgeSecs": 17,
            })),
            usage(Vec::new()),
            &[],
            &[],
            &[],
        );
        assert_eq!(not_granted.exit_code, 2);
        assert!(not_granted
            .lines
            .join("\n")
            .contains("principal is not granted"));

        let empty = evaluate(granted(&[]), usage(Vec::new()), &[], &[], &[]);
        assert_eq!(empty.exit_code, 1);
        assert_eq!(empty.counts.unwrap().enumerated, 0);
    }

    #[test]
    fn unknown_ids_fail_but_the_exact_unsupported_id_is_reported_cleanly() {
        let unknown = evaluate(
            granted(&["oauth:anthropic", "oauth:unknown-vendor"]),
            usage(vec![healthy("claude", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(unknown.exit_code, 1, "{unknown:?}");

        let unsupported = evaluate(
            Ok(SnapshotReadback::Granted(InstalledSnapshot {
                credential_ids: vec!["oauth:anthropic".into(), "apikey:cerebras".into()],
                mapping_warning: Some(
                    "ignored ids outside supported vault mapping [apikey:cerebras]".into(),
                ),
            })),
            usage(vec![healthy("claude", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(unsupported.exit_code, 0, "{unsupported:?}");

        // A second API-key id is not covered by the exact-id exemption. A broad
        // `apikey:` exemption would silently hide this genuine routing gap.
        let sibling_in_the_same_family = evaluate(
            Ok(SnapshotReadback::Granted(InstalledSnapshot {
                credential_ids: vec![
                    "oauth:anthropic".into(),
                    "apikey:cerebras".into(),
                    "apikey:amazon-bedrock".into(),
                ],
                mapping_warning: Some(
                    "ignored ids outside supported vault mapping [apikey:amazon-bedrock, apikey:cerebras]"
                        .into(),
                ),
            })),
            usage(vec![healthy("claude", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(
            sibling_in_the_same_family.exit_code, 1,
            "an unmapped id sharing the exempted id's method segment is a routing \
             finding, not an exemption: {sibling_in_the_same_family:?}"
        );
        assert!(unsupported
            .lines
            .join("\n")
            .contains("unsupported: apikey:cerebras"));
    }

    #[test]
    fn a_run_that_examines_no_provider_exits_two() {
        let report = evaluate(
            granted(&["antigravity:google"]),
            usage(vec![healthy("antigravity", "local")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );

        assert_eq!(report.exit_code, 2, "{report:?}");
        assert_eq!(report.counts.unwrap().checked, 0);
    }

    #[test]
    fn a_dark_lane_and_a_stale_exemption_are_each_findings() {
        let dark = evaluate(
            granted(&["oauth:anthropic"]),
            usage(Vec::new()),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(dark.exit_code, 1, "{dark:?}");
        assert!(dark.lines.join("\n").contains("DARK"));

        let stale = evaluate(
            granted(&["oauth:anthropic", "antigravity:google"]),
            usage(vec![
                healthy("claude", "vault"),
                healthy("antigravity", "vault"),
            ]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(stale.exit_code, 1, "{stale:?}");
        assert!(stale.lines.join("\n").contains("stale DUAL_LANE exemption"));
    }

    #[test]
    fn ollama_key_precedence_matches_the_provider_lanes() {
        for ids in [
            vec!["apikey:ollama-cloud", "cookie:ollama.com"],
            vec!["cookie:ollama.com"],
        ] {
            let report = evaluate(
                granted(&ids),
                usage(vec![healthy("ollama", "vault")]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                &[],
                ENUMERATED_UNSUPPORTED,
            );
            assert_eq!(report.exit_code, 0, "{report:?}");
            assert_eq!(report.counts.as_ref().unwrap().expected, 1);
            assert_eq!(report.counts.as_ref().unwrap().checked, 1);
        }
    }

    #[test]
    fn precedence_and_identityless_refusal_follow_the_installed_rows() {
        let cursor = evaluate(
            granted(&["oauth:cursor", "cookie:cursor.com"]),
            usage(vec![healthy("cursor", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        let cursor_counts = cursor.counts.expect("cursor run has counts");
        assert_eq!(cursor_counts.enumerated, 2);
        assert_eq!(cursor_counts.routed, 2);
        assert_eq!(cursor_counts.expected, 1);
        assert_eq!(cursor.exit_code, 0, "{cursor:?}");

        // The OpenCode API key replaces opencodego's cookie lane but not
        // opencode's: one opencodego entry answers for the key, and the cookie
        // deposit is still expected to serve opencode.
        let opencode_key = evaluate(
            granted(&["apikey:opencode-go", "cookie:opencode.ai"]),
            usage(vec![
                healthy("opencode", "vault"),
                healthy("opencodego", "vault"),
            ]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        let opencode_key_counts = opencode_key.counts.expect("opencode run has counts");
        assert_eq!(opencode_key_counts.routed, 3);
        assert_eq!(opencode_key_counts.expected, 2);
        assert_eq!(opencode_key.exit_code, 0, "{opencode_key:?}");

        let duplicate_cookie = evaluate(
            granted(&["cookie:opencode.ai", "cookie:opencode.ai:second"]),
            usage(Vec::new()),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(duplicate_cookie.exit_code, 1, "{duplicate_cookie:?}");
        assert!(duplicate_cookie
            .lines
            .join("\n")
            .contains("multiple identity-less credential rows are refused"));
    }

    /// Each Claude Console login names its own organization, so several are
    /// several rows. One that publishes no row is still a finding.
    #[test]
    fn several_console_logins_are_several_rows() {
        let check = |entries: Vec<ProviderUsage>| {
            evaluate(
                granted(&[
                    "cookie:platform.claude.com:first",
                    "cookie:platform.claude.com:second",
                ]),
                usage(entries),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            )
        };
        let row = || healthy("claude-console", "vault");
        let report = check(vec![row(), row()]);
        assert_eq!(report.exit_code, 0, "{report:?}");
        let one_missing = check(vec![row()]);
        assert_eq!(one_missing.exit_code, 1, "{one_missing:?}");
    }

    /// Browser sessions of claude.ai only add extras to the row of an OAuth login.
    #[test]
    fn claude_web_sessions_expect_no_row_of_their_own() {
        let report = evaluate(
            granted(&[
                "oauth:anthropic",
                "cookie:claude.ai:first",
                "cookie:claude.ai:second",
            ]),
            usage(vec![healthy("claude", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(report.exit_code, 0, "{report:?}");
        assert_eq!(report.counts.unwrap().routed, 1);
    }

    /// The checker keeps its own list of the families that allow several
    /// deposits. It must be the module's.
    #[test]
    fn several_deposits_are_refused_exactly_where_the_module_refuses_them() {
        use quota_core::credential_source::{ScopedRowState, ScopedSnapshot};
        for (family, provider) in quota_core::vault_handles::CREDENTIAL_FAMILIES {
            let ids = [format!("{family}:first"), format!("{family}:second")];
            let row = |id: &String| ScopedRowState {
                credential_id: id.clone(),
                credential_type: "synthetic".into(),
                record_version: 1,
                state: "active".into(),
                account_id: None,
                person_id: None,
            };
            let loader = quota_core::vault_handles::VaultHandleLoader::default();
            let listing = ScopedSnapshot {
                grants: 1,
                rows: ids.iter().map(row).collect(),
            };
            loader.install_snapshot(listing, std::time::Instant::now());
            let module_refuses = loader
                .warning()
                .is_some_and(|warning| warning.contains("multiple identity-less credentials"));

            let report = evaluate(
                granted(&[ids[0].as_str(), ids[1].as_str()]),
                usage(vec![healthy(provider, "vault"), healthy(provider, "vault")]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            );
            let checker_refuses = report
                .lines
                .iter()
                .any(|line| line.contains("multiple identity-less credential rows are refused"));
            assert_eq!(checker_refuses, module_refuses, "{family}: {report:?}");
        }
    }

    /// A granted MiniMax key routes to minimax and a serving vault row for it
    /// is clean, so the checker reports neither an unmapped id nor a dark lane.
    #[test]
    fn the_minimax_api_key_routes_and_a_serving_row_is_clean() {
        for id in [
            "apikey:minimax-coding-plan:main",
            "apikey:minimax-code:fixture",
        ] {
            let report = evaluate(
                granted(&[id]),
                usage(vec![healthy("minimax", "vault")]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            );
            assert_eq!(report.exit_code, 0, "{report:?}");
            let counts = report.counts.expect("a checked report has counts");
            assert_eq!(counts.routed, 1);
            assert_eq!(counts.checked, 1);
        }
    }

    #[test]
    fn the_cline_pass_api_key_routes_and_a_serving_row_is_clean() {
        let report = evaluate(
            granted(&["apikey:cline-pass"]),
            usage(vec![healthy("clinepass", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        let counts = report.counts.expect("a checked report has counts");
        assert_eq!(counts.routed, 1, "{report:?}");
        assert_eq!(counts.checked, 1, "{report:?}");
        assert_eq!(report.exit_code, 0, "{report:?}");
    }

    /// The two Vercel families route to two providers, one each: the gateway
    /// key to `vercel` and the budget token to `vercel-budget`. Both rows are
    /// expected to serve, so a dark budget lane beside a serving balance is a
    /// finding rather than being excused by its sibling.
    #[test]
    fn the_two_vercel_families_route_to_their_own_providers() {
        let ids = ["apikey:vercel", "apikey:vercel-budget"];
        let report = evaluate(
            granted(&ids),
            usage(vec![
                healthy("vercel", "vault"),
                healthy("vercel-budget", "vault"),
            ]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        let counts = report.counts.expect("a checked report has counts");
        assert_eq!(counts.routed, 2, "{report:?}");
        assert_eq!(counts.expected, 2, "{report:?}");
        assert_eq!(counts.checked, 2, "{report:?}");
        assert_eq!(report.exit_code, 0, "{report:?}");

        let dark_budget = evaluate(
            granted(&ids),
            usage(vec![healthy("vercel", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(dark_budget.exit_code, 1, "{dark_budget:?}");
    }

    #[test]
    fn the_catalogue_vercel_key_is_expected_unless_the_existing_key_is_listed() {
        let alias = "apikey:vercel-ai-gateway:fixture";
        for ids in [
            vec![alias],
            vec![alias, "apikey:vercel-ai-gateway:second", "apikey:vercel"],
        ] {
            let report = evaluate(
                granted(&ids),
                usage(vec![healthy("vercel", "vault")]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            );
            assert_eq!(report.exit_code, 0, "{report:?}");
            assert_eq!(report.counts.unwrap().expected, 1);
        }
    }

    #[test]
    fn litellm_virtual_keys_route_and_a_dark_lane_is_not_excused() {
        let report = evaluate(
            granted(&["apikey:litellm:fixture"]),
            usage(vec![healthy("litellm", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        let counts = report.counts.expect("a checked report has counts");
        assert_eq!((counts.routed, counts.expected, counts.checked), (1, 1, 1));
        assert_eq!(report.exit_code, 0, "{report:?}");
        let dark = evaluate(
            granted(&["apikey:litellm"]),
            usage(vec![]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(dark.exit_code, 1, "{dark:?}");
    }

    #[test]
    fn a_listed_neuralwatt_key_expects_a_vault_reading() {
        for (source, exit) in [("vault", 0), ("api", 1)] {
            let report = evaluate(
                granted(&["apikey:neuralwatt:fixture"]),
                usage(vec![healthy("neuralwatt", source)]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            );
            assert_eq!(report.exit_code, exit, "{report:?}");
        }
    }

    #[test]
    fn both_regional_zai_plan_names_route_to_zai() {
        for id in ["apikey:zai:fixture", "apikey:zhipu-coding-plan:fixture"] {
            let report = evaluate(
                granted(&[id]),
                usage(vec![healthy("zai", "vault")]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            );
            assert_eq!(report.exit_code, 0, "{report:?}");
            assert_eq!(report.counts.unwrap().expected, 1);
        }
    }

    #[test]
    fn trustedrouter_expects_the_key_budget_to_be_served_from_the_vault() {
        for id in ["apikey:trustedrouter", "apikey:trustedrouter:fixture"] {
            let report = evaluate(
                granted(&[id]),
                usage(vec![healthy("trustedrouter", "vault")]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            );
            let counts = report.counts.unwrap();
            assert_eq!((counts.routed, counts.expected, counts.checked), (1, 1, 1));
            assert_eq!(report.exit_code, 0);
            let dark = evaluate(
                granted(&[id]),
                usage(vec![]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            );
            assert_eq!(dark.exit_code, 1, "{dark:?}");
        }
    }

    #[test]
    fn morse_expects_the_reading_to_be_served_from_the_vault() {
        for id in ["apikey:morse", "apikey:morse:fixture"] {
            for (source, exit_code) in [("vault", 0), ("env", 1)] {
                let report = evaluate(
                    granted(&[id]),
                    usage(vec![healthy("morse", source)]),
                    quota_core::vault_handles::CREDENTIAL_FAMILIES,
                    DUAL_LANE,
                    ENUMERATED_UNSUPPORTED,
                );
                let counts = report.counts.unwrap();
                assert_eq!((counts.routed, counts.expected, counts.checked), (1, 1, 1));
                assert_eq!(report.exit_code, exit_code, "{report:?}");
            }
        }
    }

    #[test]
    fn venice_expects_the_balance_to_be_served_from_the_vault() {
        for id in ["apikey:venice", "apikey:venice:fixture"] {
            for (entries, exit_code) in [(vec![healthy("venice", "vault")], 0), (vec![], 1)] {
                let report = evaluate(
                    granted(&[id]),
                    usage(entries),
                    quota_core::vault_handles::CREDENTIAL_FAMILIES,
                    DUAL_LANE,
                    ENUMERATED_UNSUPPORTED,
                );
                assert_eq!(report.exit_code, exit_code, "{report:?}");
                let counts = report.counts.unwrap();
                assert_eq!((counts.routed, counts.expected, counts.checked), (1, 1, 1));
            }
        }
    }

    #[test]
    fn elevenlabs_expects_the_deposited_key_to_be_served_from_the_vault() {
        for id in ["apikey:elevenlabs", "apikey:elevenlabs:fixture"] {
            for (source, exit_code) in [("vault", 0), ("api", 1)] {
                let report = evaluate(
                    granted(&[id]),
                    usage(vec![healthy("elevenlabs", source)]),
                    quota_core::vault_handles::CREDENTIAL_FAMILIES,
                    DUAL_LANE,
                    ENUMERATED_UNSUPPORTED,
                );
                let counts = report.counts.unwrap();
                assert_eq!((counts.routed, counts.expected, counts.checked), (1, 1, 1));
                assert_eq!(report.exit_code, exit_code, "{report:?}");
            }
        }
    }

    /// A row read with the environment cookie does not excuse a dark vault key:
    /// the key is the only lane once it is deposited.
    #[test]
    fn sakana_expects_the_deposited_key_to_be_served_from_the_vault() {
        for id in ["apikey:sakana", "apikey:sakana:fixture"] {
            for (source, exit_code) in [("vault", 0), ("web", 1)] {
                let report = evaluate(
                    granted(&[id]),
                    usage(vec![healthy("sakana", source)]),
                    quota_core::vault_handles::CREDENTIAL_FAMILIES,
                    DUAL_LANE,
                    ENUMERATED_UNSUPPORTED,
                );
                let counts = report.counts.unwrap();
                assert_eq!((counts.routed, counts.expected, counts.checked), (1, 1, 1));
                assert_eq!(report.exit_code, exit_code, "{report:?}");
            }
        }
    }

    #[test]
    fn mistral_expects_budgets_from_the_vault_only() {
        for id in ["apikey:mistral", "apikey:mistral:fixture"] {
            for (source, exit_code) in [("vault", 0), ("env", 1)] {
                let report = evaluate(
                    granted(&[id]),
                    usage(vec![healthy("mistral", source)]),
                    quota_core::vault_handles::CREDENTIAL_FAMILIES,
                    DUAL_LANE,
                    ENUMERATED_UNSUPPORTED,
                );
                let counts = report.counts.unwrap();
                assert_eq!((counts.routed, counts.expected, counts.checked), (1, 1, 1));
                assert_eq!(report.exit_code, exit_code, "{report:?}");
            }
        }
    }

    #[test]
    fn meshy_expects_the_balance_from_the_vault_once_a_key_is_deposited() {
        for id in ["apikey:meshy", "apikey:meshy:fixture"] {
            for (source, exit_code) in [("vault", 0), ("api", 1)] {
                let report = evaluate(
                    granted(&[id]),
                    usage(vec![healthy("meshy", source)]),
                    quota_core::vault_handles::CREDENTIAL_FAMILIES,
                    DUAL_LANE,
                    ENUMERATED_UNSUPPORTED,
                );
                let counts = report.counts.unwrap();
                assert_eq!((counts.routed, counts.expected, counts.checked), (1, 1, 1));
                assert_eq!(report.exit_code, exit_code, "{report:?}");
            }
        }
    }

    #[test]
    fn siliconflow_regions_are_distinct_expected_vault_lanes() {
        let ids = [
            "apikey:siliconflow:fixture",
            "apikey:siliconflow-cn:fixture",
            "cookie:cloud.siliconflow.cn:fixture",
        ];
        for (id, expected) in ids
            .iter()
            .zip(["siliconflow", "siliconflow-cn", "siliconflow-cn"])
        {
            assert_eq!(
                providers_for_id(id, quota_core::vault_handles::CREDENTIAL_FAMILIES),
                vec![expected]
            );
        }
        for china_id in &ids[1..] {
            let report = evaluate(
                granted(&[ids[0], china_id]),
                usage(vec![
                    healthy("siliconflow", "vault"),
                    healthy("siliconflow-cn", "vault"),
                ]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                DUAL_LANE,
                ENUMERATED_UNSUPPORTED,
            );
            let counts = report.counts.unwrap();
            assert_eq!((counts.routed, counts.expected, counts.checked), (2, 2, 2));
            assert_eq!(report.exit_code, 0);
        }
        let dark = evaluate(
            granted(&ids),
            usage(vec![healthy("siliconflow", "vault")]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            DUAL_LANE,
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(dark.exit_code, 1);
    }

    #[test]
    fn mimo_key_needs_its_regional_reading_not_the_cookie_or_a_competing_key() {
        let check = |ids: &[&str], row| {
            evaluate(
                granted(ids),
                usage(vec![row]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                &[],
                ENUMERATED_UNSUPPORTED,
            )
        };
        let cookie = "cookie:mimo.mi.com:fixture";
        let china = "apikey:xiaomi-token-plan-cn";
        let singapore = "apikey:xiaomi-token-plan-sgp:fixture";
        for (id, slug) in [
            (china, "xiaomi-token-plan-cn"),
            (singapore, "xiaomi-token-plan-sgp"),
        ] {
            assert_eq!(
                providers_for_id(id, quota_core::vault_handles::CREDENTIAL_FAMILIES),
                vec!["mimo"]
            );
            let mut entry = healthy("mimo", "vault");
            assert_eq!(check(&[cookie][..], entry.clone()).exit_code, 0);
            assert_eq!(check(&[cookie, id][..], entry.clone()).exit_code, 1);
            entry.api_provider = Some(slug.to_string());
            let report = check(&[cookie, id][..], entry.clone());
            assert_eq!(report.exit_code, 0, "{report:?}");
            assert_eq!(report.counts.unwrap().routed, 2);
            assert_eq!(check(&[cookie, china, singapore][..], entry).exit_code, 1);
        }
    }

    #[test]
    fn an_old_mimo_console_session_is_dark_until_a_new_one_or_a_key_replaces_it() {
        let check = |ids: &[&str], api_provider: Option<&str>| {
            let mut entry = healthy("mimo", "vault");
            entry.api_provider = api_provider.map(str::to_string);
            evaluate(
                granted(ids),
                usage(vec![entry]),
                quota_core::vault_handles::CREDENTIAL_FAMILIES,
                &[],
                ENUMERATED_UNSUPPORTED,
            )
        };
        let old = ["cookie:xiaomimimo.com", "cookie:xiaomimimo.com:fixture"];
        let new = "cookie:mimo.mi.com:fixture";
        let key = "apikey:xiaomi-token-plan-cn";
        // Old deposits have no lane once something replaces them, so one
        // published row is complete and their number is no finding.
        for (ids, api_provider) in [
            (vec![new, old[0], old[1]], None),
            (vec![key, old[0], old[1]], Some("xiaomi-token-plan-cn")),
        ] {
            let report = check(&ids, api_provider);
            assert_eq!(report.exit_code, 0, "{report:?}");
        }
        let report = evaluate(
            granted(&old),
            usage(vec![]),
            quota_core::vault_handles::CREDENTIAL_FAMILIES,
            &[],
            ENUMERATED_UNSUPPORTED,
        );
        assert_eq!(report.exit_code, 1, "{report:?}");
        assert_eq!(report.counts.unwrap().checked, 1);
    }

    #[test]
    fn removing_a_required_family_mapping_is_not_excused_as_unsupported() {
        let families_without_anthropic: Vec<_> = quota_core::vault_handles::CREDENTIAL_FAMILIES
            .iter()
            .copied()
            .filter(|(prefix, _)| *prefix != "oauth:anthropic")
            .collect();
        let report = evaluate(
            granted(&["oauth:anthropic"]),
            usage(vec![healthy("claude", "vault")]),
            &families_without_anthropic,
            &[],
            ENUMERATED_UNSUPPORTED,
        );

        assert_eq!(report.exit_code, 1, "{report:?}");
        assert!(report
            .lines
            .join("\n")
            .contains("no credential family maps it"));
    }
}
