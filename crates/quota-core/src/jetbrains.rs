//! JetBrains AI Assistant usage — read from the IDE's local quota XML and log.
//!
//! No network: JetBrains IDEs persist the AI quota to
//! `<config>/<IDE>/options/AIAssistantQuotaManager2.xml`, where two `<option>`
//! values (`quotaInfo`, `nextRefill`) hold HTML-entity-encoded JSON. We discover
//! the most-recently-written such file across installed IDEs, extract + entity-decode
//! the two JSON blobs, and map quota usage + next refill to a window. A newer valid
//! `idea.log` record from that same installation takes precedence. Without XML,
//! the newest valid log from the discovered installations supplies the window.
//!
//! quotaInfo JSON: `{ "type", "current", "maximum", "until", "tariffQuota": {
//! "current", "maximum", "available" }, "topUpQuota": { same } }` (numbers are
//! STRINGS; shape from the insula#1 capture). The top-level figures are the sum
//! of the two parts, and only the tariff refills at `nextRefill`: the top-up is
//! purchased, does not renew, and is drawn after the tariff is spent.
//!
//! MAPPING. When `tariffQuota` is readable the primary window is the tariff
//! alone -- usedPercent = tariff.current/tariff.maximum*100, counts from the
//! tariff, and `windowMinutes` from `nextRefill.tariff.duration` when stated --
//! and `topUpQuota` is published as one `Purchased` spend pool (remaining =
//! `available`, total = `maximum`). A window over the sum could never reach
//! 100% while top-up remained, so it read as headroom once the refilling part
//! was exhausted. Without `tariffQuota` there is nothing to split: the window is
//! the summed current/maximum, with no `windowMinutes` and no pool.
//! nextRefill JSON: `next` is the reset when present. CodexBar also models
//! `amount` and `duration` on this object, both optional -- transcribed here as
//! fact once, and it is NOT fact: no payload observed on any host has carried
//! them, and the one readable here (an account with no active AI quota) has
//! `{ "exception", "previous", "type" }`, two of which neither implementation
//! models. Treat the shape below as what we PARSE, never as what JetBrains
//! sends. A comment describing someone else's payload ages with no signal, and
//! this one was read back as evidence in a wire-design argument. `next` is the
//! reset. A `type` of `Unknown`/`Error` (no active AI quota) degrades to
//! `NoQuotaReported`, NOT to `NoSession`. That distinction is the whole point of
//! the class: `NoSession` publishes `credential_absent`, which tells a consumer
//! nobody configured this provider and authorises pruning the account. Here the
//! IDE is installed and its config was read successfully -- the credential is
//! fine and the account simply has no AI quota, which is a state to report rather
//! than something to fix. This line said `NoSession` until 2026-09-20 and the code
//! has not agreed with it since the taxonomy split.
//!
//! VERIFICATION: HYBRID. The file-discovery + XML-extract + entity-decode + JSON
//! parse + Unknown→degrade path is LIVE-verified (this machine has real
//! AIAssistantQuotaManager2.xml files; they currently read `type:"Unknown"`, which
//! the provider degrades correctly). The active-window MAPPING (tariff split,
//! top-up pool, nextRefill.next→reset) is fixture-verified (the insula#1 capture
//! and CodexBar-sourced fixtures) — no active
//! JetBrains AI quota on this machine to live-anchor a real window. Field names +
//! mapping ported from CodexBar
//! `Sources/CodexBarCore/Providers/JetBrains/JetBrainsStatusProbe.swift:9-31,60-68,
//! 212-283` (usedPercent=current/maximum*100, resetsAt=nextRefill.next, HTML-entity
//! set, ISO8601 date parse). Dependency-light: no XML/regex crate — value extraction
//! is a string scan (the real `"` delimiters are unambiguous because the inner JSON
//! quotes are `&quot;`), mirroring CodexBar's own regex-free Linux path.

use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use async_trait::async_trait;
use chrono::{Local, NaiveDateTime, TimeZone};
use serde::Deserialize;

use crate::money::{common_exponent, parse_amount};
use crate::provider::{CredentialHandle, FetchAttempt};
use crate::{
    model::{
        Pool, PoolBasis, PoolFunding, ProviderUsage, RateWindow, Regeneration, RegenerationRate,
        Usage,
    },
    provider::{FetchError, UsageProvider},
};

pub const PROVIDER_NAME: &str = "jetbrains";

/// JetBrains config base dirs to scan for installed IDEs.
///
/// JetBrains is the one third-party source here that DOES follow host
/// convention, so it is the one that needs a Windows branch. The others read by
/// this module -- Codex, OpenCode, Kilo, Codebuff -- are Node CLIs built
/// on `os.homedir()` and keep their POSIX-shaped paths on Windows, so mapping
/// their `~/.config` to `%APPDATA%` would break four sources to fix one. This is
/// a native application and stores under `%APPDATA%\JetBrains` there.
///
/// Every candidate is probed rather than selected by `cfg`: a path that does not
/// exist costs one failed `read_dir`, and probing all of them means a host with
/// an unusual layout is still found. The failure this avoids is the quiet one --
/// on Windows, scanning only the two Unix paths finds nothing, reports no active
/// quota, and is indistinguishable from an IDE that is genuinely not installed.
fn config_base_dirs() -> Vec<PathBuf> {
    config_base_dirs_from(crate::env::home_dir(), |key| std::env::var_os(key))
}

/// The candidate list, over an arbitrary environment.
///
/// Split from [`config_base_dirs`] for the same reason `env::home_dir_from`
/// exists: reading the process environment inside the function leaves the
/// Windows branch exercisable only on Windows, and a branch that can only be
/// tested where it runs is one nobody checks until a user reports that nothing
/// resolves. Here that report would never come -- the provider degrades as "no
/// active quota", which is the same thing it says on a host with no IDE.
fn config_base_dirs_from(
    home: Option<PathBuf>,
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = home {
        dirs.push(home.join("Library/Application Support/JetBrains")); // macOS
        dirs.push(home.join(".config/JetBrains")); // Linux
    }
    if let Some(xdg) = lookup("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(xdg).join("JetBrains"));
    }
    // Windows: the roaming application-data directory. `APPDATA` is set by the
    // OS; the `USERPROFILE` fallback covers a stripped environment, where the
    // literal `AppData\Roaming` is the value `APPDATA` would have held.
    if let Some(appdata) = lookup("APPDATA").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(appdata).join("JetBrains"));
    } else if let Some(profile) = lookup("USERPROFILE").filter(|v| !v.is_empty()) {
        dirs.push(
            PathBuf::from(profile)
                .join("AppData")
                .join("Roaming")
                .join("JetBrains"),
        );
    }
    dirs
}

const QUOTA_FILE_REL: &str = "options/AIAssistantQuotaManager2.xml";

/// Map only recognized config roots to the same product/version's log.
/// macOS Application Support maps to Library/Logs; Linux .config/.local/share
/// maps to .cache; Windows roaming APPDATA maps to local LOCALAPPDATA. Each
/// mapping retains the product/version directory, never just the product name.
/// macOS/Linux: CodexBar v0.73.0, JetBrainsQuotaLogReader.swift::logFilePath.
/// Windows and default log roots: JetBrains IntelliJ IDEA 2026.2 Help,
/// https://www.jetbrains.com/help/idea/2026.2/directories-used-by-the-ide-to-store-settings-caches-plugins-and-logs.html
/// (Logs directory). Custom/copied config roots cannot establish log ownership.
fn log_file_path_from(
    ide: &Path,
    home: Option<PathBuf>,
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let vendor = ide.parent()?;
    let product = ide.file_name()?;
    if let Some(home) = home {
        if vendor == home.join("Library/Application Support/JetBrains") {
            return Some(
                home.join("Library/Logs/JetBrains")
                    .join(product)
                    .join("idea.log"),
            );
        }
        if vendor == home.join(".config/JetBrains") || vendor == home.join(".local/share/JetBrains")
        {
            return Some(
                home.join(".cache/JetBrains")
                    .join(product)
                    .join("log/idea.log"),
            );
        }
    }
    let profile = lookup("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let roaming = lookup("APPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| profile.as_ref().map(|p| p.join("AppData/Roaming")))?;
    if vendor != roaming.join("JetBrains") {
        return None;
    }
    let local = lookup("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| profile.map(|p| p.join("AppData/Local")))?;
    Some(local.join("JetBrains").join(product).join("log/idea.log"))
}

/// Select XML by mtime first; only that installation may replace it with a log.
/// Log-only discovery is allowed only when no XML was found in any config root.
fn discover_usage_from(
    bases: &[PathBuf],
    log_path: impl Fn(&Path) -> Option<PathBuf>,
) -> Result<TimedUsage, FetchError> {
    let mut installations = Vec::new();
    let mut best: Option<(SystemTime, PathBuf)> = None;
    // The first folder that couldn't be looked into. Another one may still have a
    // reading, so this counts only when there is none.
    let mut unread: Option<FetchError> = None;
    let inspect_failed = |error: io::Error| {
        FetchError::known(
            format!("cannot inspect JetBrains installation: {error}"),
            crate::causes::KnownCause::NoRecentReading(crate::causes::Program::JetBrains),
        )
    };
    let is_missing = |error: &io::Error| error.kind() == io::ErrorKind::NotFound;
    for base in bases {
        let entries = match std::fs::read_dir(base) {
            Ok(entries) => entries,
            Err(error) => {
                // A failed directory listing does not prove the path is missing.
                let missing = is_missing(&error)
                    && std::fs::metadata(base).is_err_and(|error| is_missing(&error));
                if !missing {
                    unread.get_or_insert(inspect_failed(error));
                }
                continue;
            }
        };
        for entry in entries {
            let ide = match entry {
                Ok(entry) => entry.path(),
                Err(error) => {
                    unread.get_or_insert(inspect_failed(error));
                    break;
                }
            };
            match std::fs::metadata(&ide) {
                Ok(meta) if meta.is_dir() => (),
                Ok(_) => continue,
                Err(error) => {
                    if !is_missing(&error) {
                        unread.get_or_insert(inspect_failed(error));
                    }
                    continue;
                }
            }
            let candidate = ide.join(QUOTA_FILE_REL);
            installations.push(ide);
            let meta = match std::fs::metadata(&candidate) {
                Ok(meta) => meta,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(FetchError::known(
                        format!("cannot inspect JetBrains quota XML: {error}"),
                        crate::causes::KnownCause::NoRecentReading(
                            crate::causes::Program::JetBrains,
                        ),
                    ));
                }
            };
            let mtime = meta.modified().map_err(|error| {
                FetchError::known(
                    format!("cannot date JetBrains quota XML: {error}"),
                    crate::causes::KnownCause::NoRecentReading(crate::causes::Program::JetBrains),
                )
            })?;
            if best.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true) {
                best = Some((mtime, candidate));
            }
        }
    }
    let read_log = |ide: &Path| match log_path(ide) {
        Some(path) => latest_log_entry(&path),
        None => Ok(None),
    };
    let log_unavailable = |error: io::Error| {
        FetchError::known(
            format!("cannot read JetBrains log: {error}"),
            crate::causes::KnownCause::NoRecentReading(crate::causes::Program::JetBrains),
        )
    };
    if let Some((mtime, path)) = best {
        let ide = path
            .parent()
            .and_then(Path::parent)
            .expect("quota path has options parent");
        // An older log may belong to the previous login. An XML read fault
        // does not make that log current or prove the account is unchanged.
        let unread = match read_log(ide) {
            Ok(Some(log)) if log.timestamp > mtime => return Ok(log),
            Ok(_) => unread,
            Err(error) => Some(log_unavailable(error)),
        };
        let xml = crate::env::read_credential_file(
            &path,
            "JetBrains quota XML",
            crate::causes::Program::JetBrains,
        )
        .and_then(|bytes| normalize(&bytes));
        let normalized = match (xml, unread) {
            (Err(FetchError::NoSession(_) | FetchError::Decode(_)), Some(error)) => {
                return Err(error);
            }
            (result, _) => result?,
        };
        return Ok(TimedUsage {
            timestamp: mtime,
            normalized,
        });
    }
    let latest = installations
        .iter()
        .filter_map(|ide| match read_log(ide) {
            Ok(log) => log,
            Err(error) => {
                unread.get_or_insert(log_unavailable(error));
                None
            }
        })
        .max_by_key(|entry| entry.timestamp);
    latest.ok_or_else(|| {
        unread.unwrap_or_else(|| {
            FetchError::NoSession("no JetBrains quota XML or valid log found".to_string())
        })
    })
}

// Read at most 4 MiB of complete UTF-8 lines and accept only recognized quota
// records with finite, nonnegative counters. Log formats are adapted from
// CodexBar v0.77.0 JetBrainsQuotaLogReader.swift.
// There is no line-age cutoff upstream: quota-line time is compared to XML mtime,
// not log mtime (which unrelated IDE activity also updates).
const LOG_TAIL_BYTES: u64 = 4 * 1024 * 1024;
const QUOTA_MARKER: &str = "QuotaManager2Impl - New quota state is: ";
const REFILL_MARKER: &str = "QuotaManager2Impl - New quota refill state is: ";
const JUNIE_MARKER: &str = "AiaActivationTransmitter - Received message from junie: quota_update:";
const DISABLED_ASSISTANT_MARKER: &str =
    "QuotaManager2Impl - New quota state is: Error(exception=com.intellij.ml.llm.core.AIAssistantForbiddenException";

struct TimedUsage {
    timestamp: SystemTime,
    normalized: Normalized,
}

fn latest_log_entry(path: &Path) -> io::Result<Option<TimedUsage>> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => (),
        Ok(_) => return Err(io::Error::other("JetBrains log is not a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let end = file.seek(SeekFrom::End(0))?;
    Ok(read_log_tail(&mut file, end)?
        .as_deref()
        .and_then(latest_log_entry_in))
}

fn read_log_tail(reader: &mut (impl Read + Seek), end: u64) -> io::Result<Option<String>> {
    let count = end.min(LOG_TAIL_BYTES);
    let offset = end - count;
    reader.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0; count as usize];
    reader.read_exact(&mut bytes)?;
    if bytes.last() != Some(&b'\n') {
        return Ok(None);
    }
    // A captured end prevents appends growing the read. Drop a partial first
    // line (possibly split UTF-8); an unfinished final write rejects the tail.
    let start = if offset > 0 {
        bytes
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |i| i + 1)
    } else {
        0
    };
    Ok(String::from_utf8(bytes.split_off(start)).ok())
}

fn latest_log_entry_in(content: &str) -> Option<TimedUsage> {
    let mut quota = None;
    let mut refill = None;
    let mut found_refill = false;
    for line in content.lines().rev() {
        if line.contains(QUOTA_MARKER) || line.contains(JUNIE_MARKER) {
            // Air disables the old assistant while Junie still reports quota.
            // Only that specific error is noise; other errors end an account state.
            if line.contains(DISABLED_ASSISTANT_MARKER) {
                continue;
            }
            let parsed = if line.contains(JUNIE_MARKER) {
                parse_junie_log_quota(line)
                    .map(|(timestamp, quota, refill)| (timestamp, quota, Some(refill)))
            } else {
                parse_log_quota(line).map(|(timestamp, quota)| (timestamp, quota, None))
            };
            let Some(parsed) = parsed else {
                // An unparseable quota-state line is an account boundary. Never
                // resurrect an older quota or carry its refill across it.
                quota.as_ref()?;
                break;
            };
            if quota.is_none() {
                let has_reset = parsed.2.is_some();
                quota = Some(parsed);
                if has_reset {
                    break;
                }
            }
        } else if !found_refill && line.contains(REFILL_MARKER) {
            found_refill = true;
            refill = parse_log_refill(line);
        }
        if quota.is_some() && found_refill {
            break;
        }
    }
    let (timestamp, quota, own_refill) = quota?;
    // Junie states its reset as `until`; text records use their own refill line.
    // Never borrow XML refill data: the XML may belong to a previous account.
    let normalized = normalize_quota(quota, own_refill.or(refill)).ok()?;
    Some(TimedUsage {
        timestamp,
        normalized,
    })
}

fn log_record<'a>(line: &'a str, marker: &str) -> Option<(SystemTime, &'a str)> {
    let prefix = line.get(..23)?;
    let naive = NaiveDateTime::parse_from_str(prefix, "%Y-%m-%d %H:%M:%S,%3f").ok()?;
    if naive.format("%Y-%m-%d %H:%M:%S,%3f").to_string() != prefix {
        return None;
    }
    let timestamp = Local.from_local_datetime(&naive).single()?;
    Some((timestamp.into(), line.split_once(marker)?.1))
}

fn log_field<'a>(state: &mut &'a str, prefix: &str, delimiter: &str) -> Option<&'a str> {
    let (field, rest) = state.strip_prefix(prefix)?.split_once(delimiter)?;
    *state = rest;
    Some(field)
}

/// Validate unsigned decimal/exponent numbers and reject non-finite values.
fn log_number(raw: &str) -> Option<String> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mut parts = raw.split(['e', 'E']);
    let mut mantissa = parts.next()?.split('.');
    if !digits(mantissa.next()?)
        || mantissa.next().is_some_and(|fraction| !digits(fraction))
        || mantissa.next().is_some()
    {
        return None;
    }
    if parts
        .next()
        .is_some_and(|exponent| !digits(exponent.strip_prefix(['+', '-']).unwrap_or(exponent)))
        || parts.next().is_some()
    {
        return None;
    }
    let value: f64 = raw.parse().ok()?;
    (value.is_finite() && value >= 0.0).then(|| raw.to_string())
}

fn log_details(state: &mut &str, prefix: &str) -> Option<SubQuota> {
    Some(SubQuota {
        current: Some(log_number(log_field(state, prefix, ", ")?)?),
        maximum: Some(log_number(log_field(state, "maximum=", ", ")?)?),
        available: Some(log_number(log_field(state, "available=", ")")?)?),
    })
}

fn log_date(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_whitespace) {
        return None;
    }
    chrono::DateTime::parse_from_rfc3339(raw).ok()?;
    Some(raw.to_string())
}

fn junie_details(value: &serde_json::Value) -> Option<SubQuota> {
    let amount = |key: &str| {
        let value = value.get(key)?.get("amount")?;
        match value {
            serde_json::Value::String(raw) => log_number(raw),
            serde_json::Value::Number(raw) => log_number(&raw.to_string()),
            _ => None,
        }
    };
    Some(SubQuota {
        current: Some(amount("current")?),
        maximum: Some(amount("maximum")?),
        available: Some(amount("available")?),
    })
}

fn parse_junie_log_quota(line: &str) -> Option<(SystemTime, QuotaInfo, NextRefill)> {
    let (timestamp, state) = log_record(line, JUNIE_MARKER)?;
    let state: serde_json::Value = serde_json::from_str(state).ok()?;
    let tariff = junie_details(state.get("tariffQuota")?)?;
    if tariff.maximum.as_deref()?.parse::<f64>().ok()? <= 0.0 {
        return None;
    }
    let top_up = match state.get("topUpQuota").filter(|value| !value.is_null()) {
        Some(value) => Some(junie_details(value)?),
        None => None,
    };
    let until = i64::try_from(state.get("until")?.as_u64()?).ok()?;
    let until = chrono::DateTime::from_timestamp_millis(until)?
        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    Some((
        timestamp,
        QuotaInfo {
            kind: Some("Available".to_string()),
            current: None,
            maximum: None,
            tariff_quota: Some(tariff),
            top_up_quota: top_up,
        },
        NextRefill {
            next: Some(until),
            tariff: None,
        },
    ))
}

fn parse_log_quota(line: &str) -> Option<(SystemTime, QuotaInfo)> {
    let (timestamp, mut state) = log_record(line, QUOTA_MARKER)?;
    // Newer assistants wrap the same counters, adding identifiers that are not
    // quota data. Validate their delimiters without retaining the identifiers.
    let jbai = state.starts_with("Available(quota=JbaiQuota(");
    let current_prefix = if jbai {
        let license = log_field(&mut state, "Available(quota=JbaiQuota(license=", ", ")?;
        if license.contains([',', '(', ')']) {
            return None;
        }
        "current="
    } else {
        "Available(current="
    };
    let current = log_number(log_field(&mut state, current_prefix, ", ")?)?;
    let maximum = log_number(log_field(&mut state, "maximum=", ", ")?)?;
    if jbai {
        let id = log_field(&mut state, "quotaID=JbaiQuotaId(", "), ")?;
        if id.contains(['(', ')']) {
            return None;
        }
    }
    log_date(log_field(&mut state, "until=", ", ")?)?;
    state = state.strip_prefix("tariffQuota=")?;
    let details_prefix = if jbai {
        "Details(current="
    } else {
        "QuotaDetails(current="
    };
    let tariff = log_details(&mut state, details_prefix)?;
    if tariff.maximum.as_deref()?.parse::<f64>().ok()? <= 0.0 {
        return None;
    }
    let top_up = if let Some(rest) = state.strip_prefix(", topUpQuota=") {
        state = rest;
        Some(log_details(&mut state, details_prefix)?)
    } else {
        None
    };
    if state != if jbai { "))" } else { ")" } {
        return None;
    }
    Some((
        timestamp,
        QuotaInfo {
            kind: Some("Available".to_string()),
            current: Some(current),
            maximum: Some(maximum),
            tariff_quota: Some(tariff),
            top_up_quota: top_up,
        },
    ))
}

fn parse_log_refill(line: &str) -> Option<NextRefill> {
    let (_, mut state) = log_record(line, REFILL_MARKER)?;
    let valid_token = |raw: &str| {
        !raw.is_empty()
            && !raw
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, ',' | '(' | ')'))
    };
    let (next, amount, duration) = if state.starts_with("Known(refill=") {
        let amount = log_number(log_field(
            &mut state,
            "Known(refill=JbaiQuotaRefill(tariff=JbaiQuotaTariff(amount=",
            ", ",
        )?)?;
        let duration = log_field(&mut state, "period=", "), ")?;
        let next = log_date(log_field(&mut state, "next=", ", ")?)?;
        let last = log_field(&mut state, "last=", "))")?;
        if !valid_token(last) {
            return None;
        }
        (next, amount, duration)
    } else {
        let next = log_date(log_field(&mut state, "Known(next=", ", ")?)?;
        let amount = log_number(log_field(
            &mut state,
            "tariff=QuotaRefillInfoTariff(amount=",
            ", ",
        )?)?;
        let duration = log_field(&mut state, "duration=", "))")?;
        (next, amount, duration)
    };
    if !state.is_empty() || !valid_token(duration) {
        return None;
    }
    Some(NextRefill {
        next: Some(next),
        tariff: Some(Tariff {
            amount: Some(amount),
            duration: Some(duration.to_string()),
        }),
    })
}

/// Decode the small set of XML/HTML entities JetBrains writes (CodexBar `:212-220`).
fn decode_html_entities(s: &str) -> String {
    s.replace("&#10;", "\n")
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Extract one `<option name="NAME" value="VALUE" />`'s raw value from the
/// AIAssistantQuotaManager2 component. The value's real `"` delimiters are
/// unambiguous: the inner JSON quotes are `&quot;`, so a plain scan is safe.
fn extract_option_value(xml: &str, name: &str) -> Option<String> {
    let needle = format!("name=\"{name}\"");
    let after_name = &xml[xml.find(&needle)? + needle.len()..];
    let value_key = "value=\"";
    let after_value = &after_name[after_name.find(value_key)? + value_key.len()..];
    let end = after_value.find('"')?;
    Some(after_value[..end].to_string())
}

#[derive(Debug, Deserialize)]
struct QuotaInfo {
    #[serde(rename = "type")]
    kind: Option<String>,
    /// The whole balance: the tariff and the top-up summed. Read only when the
    /// payload carries no `tariffQuota` to split it by.
    current: Option<String>,
    maximum: Option<String>,
    /// The part of the balance that refills at `nextRefill`.
    #[serde(rename = "tariffQuota")]
    tariff_quota: Option<SubQuota>,
    /// The purchased part, which does not refill and is drawn only after the
    /// tariff is spent.
    #[serde(rename = "topUpQuota")]
    top_up_quota: Option<SubQuota>,
}

/// One part of the balance. Every figure is a decimal string (`"207000.000"`).
///
/// Observed on insula#1: `current` is the amount USED and `available` the
/// remainder, so `current + available == maximum` within each part.
#[derive(Debug, Deserialize)]
struct SubQuota {
    current: Option<String>,
    maximum: Option<String>,
    available: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NextRefill {
    next: Option<String>,
    /// The grant that arrives at `next`, when the payload states one.
    tariff: Option<Tariff>,
}

/// The recurring grant: how much arrives, and how often.
#[derive(Debug, Deserialize)]
struct Tariff {
    /// String-encoded like every other number in this payload (`"1000000"`).
    amount: Option<String>,
    /// ISO-8601 duration between grants. Observed: `"PT720H"`.
    duration: Option<String>,
}

/// Parse an ISO-8601 duration into whole minutes.
///
/// Deliberately narrow, and the narrowness is the point: this feeds a wire field
/// whose whole purpose is to carry a STATED mechanic, so a duration this parser
/// cannot read must yield nothing rather than a guess.
///
/// `M` IS AMBIGUOUS AND THAT IS THE TRAP. In the date part it means months, in
/// the time part minutes, and only position separates them -- `P1M` and `PT1M`
/// differ by a factor of about forty-four thousand. Months and years are refused
/// outright rather than approximated: a month is not a fixed number of minutes,
/// and picking 30 days would publish a rate the upstream never stated.
///
/// Seconds are accepted and truncated toward zero, so a sub-minute period yields
/// 0 and is refused by the caller. A rate of "some amount per zero minutes" is
/// not a rate.
fn iso8601_duration_minutes(raw: &str) -> Option<i64> {
    let text = raw.trim();
    let body = text.strip_prefix('P')?;
    // Split at the time designator. Before it, only days are admissible; after
    // it, hours/minutes/seconds.
    let (date_part, time_part) = match body.split_once('T') {
        Some((date, time)) => (date, Some(time)),
        None => (body, None),
    };

    let mut minutes: i64 = 0;
    let mut number = String::new();

    for ch in date_part.chars() {
        if ch.is_ascii_digit() {
            number.push(ch);
            continue;
        }
        let value: i64 = number.parse().ok()?;
        number.clear();
        match ch {
            'D' => minutes = minutes.checked_add(value.checked_mul(1440)?)?,
            'W' => minutes = minutes.checked_add(value.checked_mul(10080)?)?,
            // Years and months have no fixed length in minutes.
            _ => return None,
        }
    }
    if !number.is_empty() {
        // Trailing digits with no unit: malformed.
        return None;
    }

    if let Some(time_part) = time_part {
        for ch in time_part.chars() {
            if ch.is_ascii_digit() || ch == '.' {
                number.push(ch);
                continue;
            }
            match ch {
                'H' => {
                    let value: i64 = number.parse().ok()?;
                    minutes = minutes.checked_add(value.checked_mul(60)?)?;
                }
                'M' => {
                    let value: i64 = number.parse().ok()?;
                    minutes = minutes.checked_add(value)?;
                }
                'S' => {
                    let value: f64 = number.parse().ok()?;
                    minutes = minutes.checked_add((value / 60.0) as i64)?;
                }
                _ => return None,
            }
            number.clear();
        }
        if !number.is_empty() {
            return None;
        }
    }

    Some(minutes)
}

/// Build the stated replenishment mechanic from `nextRefill`.
///
/// EMITTED ONLY WHEN THE PAYLOAD STATES AN AMOUNT, which is what separates this
/// from the anthropic decision six days earlier: an upstream that gives only a
/// reset instant states WHEN quota returns and nothing about HOW, and `resets_at`
/// already carries that. Stamping `cliff` on a bare instant would mint an
/// upstream statement out of our own reading.
///
/// The `tariff` block is what makes this different. A named amount arriving at a
/// discrete `next` instant is a lump, and `cliff` is precisely the claim that
/// accrual before that instant is zero -- which the payload supports by giving
/// the whole grant one arrival time.
///
/// An unparseable or absent `duration` keeps the mechanic and drops the rate. The
/// shipped type documents that shape as real and common: a mechanic described
/// without a quantity.
fn regeneration_from(refill: &NextRefill) -> Option<Regeneration> {
    let tariff = refill.tariff.as_ref()?;
    let amount: f64 = tariff.amount.as_deref()?.trim().parse().ok()?;
    if !amount.is_finite() || amount <= 0.0 {
        return None;
    }

    let rate = tariff
        .duration
        .as_deref()
        .and_then(iso8601_duration_minutes)
        .filter(|minutes| *minutes > 0)
        .map(|per_minutes| RegenerationRate {
            amount,
            per_minutes,
        });

    Some(Regeneration {
        mechanic: "cliff".to_string(),
        rate,
        next_step: None,
    })
}

/// What JetBrains' quota is denominated in. The payload states no unit at all,
/// so this is a label for the provider's own quota units rather than a currency:
/// a consumer must not read these amounts as money.
const TOP_UP_UNIT: &str = "jetbrains-ai-quota";

/// Build the spend pool for the purchased top-up, from `topUpQuota`.
///
/// The top-up is a balance drawn after the refilling tariff runs out, the same
/// mechanic as Codex credits or Claude's extra usage, so it is published as a
/// pool beside the window rather than folded into the window's percent.
///
/// Refused -- `None`, nothing logged -- when either figure is absent or not
/// exactly a decimal number. A pool with a guessed balance is worse than no
/// pool, since a consumer spends against the figure it is given.
fn top_up_pool(top_up: &SubQuota) -> Option<Pool> {
    let remaining = parse_amount(top_up.available.as_deref()?, TOP_UP_UNIT)?;
    let total = parse_amount(top_up.maximum.as_deref()?, TOP_UP_UNIT)?;
    let (remaining, total) = common_exponent(remaining, total)?;
    Some(Pool {
        // The provider's own key for this part of the balance.
        id: "topUpQuota".to_string(),
        label: "Top-up quota".to_string(),
        // A top-up is bought, and `Purchased` is documented as exactly that:
        // spending it costs money. It never renews, so `Subscription` would be
        // wrong, and nothing in the payload suggests it could be a free grant.
        funding: PoolFunding::Purchased,
        remaining: Some(remaining),
        total: Some(total),
        // `available` is the provider's own statement of what is left of this
        // pool alone, not a share computed from a figure covering several.
        basis: PoolBasis::Reported,
        // The payload has no enable flag for the top-up.
        spendable: None,
        // The top-up does not refill; `nextRefill` belongs to the tariff.
        resets_at: None,
        expires_at: None,
        unlimited: None,
    })
}

/// Parse `current`/`maximum` (string numbers) → used percent. CodexBar `:24-25`.
fn used_percent(current: Option<&str>, maximum: Option<&str>) -> Option<f64> {
    let current: f64 = current?.trim().parse().ok()?;
    let maximum: f64 = maximum?.trim().parse().ok()?;
    if maximum <= 0.0 {
        return None;
    }
    Some(((current / maximum) * 100.0).clamp(0.0, 100.0))
}

/// Normalize the IDE quota XML to [`Usage`]. Pure — unit-testable against a
/// CodexBar-shaped fixture. The top-up pool, when there is one, is dropped here;
/// [`normalize`] returns both.
pub fn normalize_usage(xml_bytes: &[u8]) -> Result<Usage, FetchError> {
    normalize(xml_bytes).map(|normalized| normalized.usage)
}

/// The window and, when the payload splits the balance, the top-up pool.
#[derive(Debug)]
pub struct Normalized {
    pub usage: Usage,
    pub top_up: Option<Pool>,
}

/// Normalize the IDE quota XML to the window plus the top-up pool.
pub fn normalize(xml_bytes: &[u8]) -> Result<Normalized, FetchError> {
    let xml = std::str::from_utf8(xml_bytes)
        .map_err(|e| FetchError::Decode(format!("jetbrains xml not UTF-8: {e}")))?;

    let quota_raw = extract_option_value(xml, "quotaInfo")
        .ok_or_else(|| FetchError::NoSession("jetbrains: no quotaInfo in config".to_string()))?;
    let quota: QuotaInfo = serde_json::from_str(&decode_html_entities(&quota_raw))
        .map_err(|e| FetchError::Decode(format!("jetbrains quotaInfo not JSON: {e}")))?;

    let refill = extract_option_value(xml, "nextRefill")
        .and_then(|raw| serde_json::from_str::<NextRefill>(&decode_html_entities(&raw)).ok());
    normalize_quota(quota, refill)
}

/// XML and log snapshots share tariff/top-up math, but never share refill data.
fn normalize_quota(quota: QuotaInfo, refill: Option<NextRefill>) -> Result<Normalized, FetchError> {
    // The figures the window is measured against. When the payload splits the
    // balance, the window is the tariff alone: it is the only part that refills
    // at `nextRefill`, so it is the only part a window's percent and length can
    // honestly describe. Without a readable split there is nothing to separate,
    // and the summed balance is used as it always was.
    let tariff = quota.tariff_quota.as_ref().filter(|tariff| {
        used_percent(tariff.current.as_deref(), tariff.maximum.as_deref()).is_some()
    });
    let (current, maximum) = match tariff {
        Some(tariff) => (tariff.current.as_deref(), tariff.maximum.as_deref()),
        None => (quota.current.as_deref(), quota.maximum.as_deref()),
    };

    // type Unknown/Error (or absent current/maximum) means the IDE is installed
    // and its config was read, but this account has no AI quota to report. The
    // credential is fine and nothing is broken, so this is neither an absent
    // credential nor a failure -- a consumer must not count it as something to
    // fix, or the number never reaches zero.
    let used = used_percent(current, maximum).ok_or_else(|| {
        FetchError::NoQuotaReported(format!(
            "jetbrains: no active quota (type {:?})",
            quota.kind.as_deref().unwrap_or("?")
        ))
    })?;

    let regeneration = refill.as_ref().and_then(regeneration_from);

    // The tariff's own period, and only when the payload states it and the
    // window IS the tariff. Over the summed balance a length would claim the
    // purchased part resets too, which it never does.
    let window_minutes = tariff.and_then(|_| {
        refill
            .as_ref()?
            .tariff
            .as_ref()?
            .duration
            .as_deref()
            .and_then(iso8601_duration_minutes)
            .filter(|minutes| *minutes > 0)
    });

    // Published only beside a tariff window. Without the split the top-up is
    // already inside the summed window, and a pool too would count it twice.
    let top_up = tariff
        .and(quota.top_up_quota.as_ref())
        .and_then(top_up_pool);

    let resets_at = refill.and_then(|r| r.next).filter(|s| !s.trim().is_empty());

    // A quota with no real refill date is not a well-formed window.
    let resets_at = resets_at.ok_or_else(|| {
        FetchError::Decode("jetbrains: quota present but no refill date".to_string())
    })?;

    // The same two figures the percent is computed from, published as absolute
    // counts. JetBrains states quota in units rather than requests, and a
    // consumer asking "how many units are left" would otherwise have to multiply
    // a percentage by a total it was never given.
    //
    // Whole numbers only, via the shared rule: an observed payload carries
    // fractional values such as "8134.155", and a fractional count is not the
    // count it appears to be.
    let (used_count, total_count) = current
        .and_then(|c| c.trim().parse::<f64>().ok())
        .zip(maximum.and_then(|m| m.trim().parse::<f64>().ok()))
        .map_or((None, None), |(current, maximum)| {
            crate::model::window_counts(current, maximum)
        });

    Ok(Normalized {
        usage: Usage {
            unmetered_pools: None,
            primary: Some(RateWindow {
                window_kind: None,
                used_percent: used,
                raw_used_percent: None,
                resets_at: Some(resets_at),
                // `nextRefill.tariff.duration` when the window is the tariff
                // and the payload states a period; absent otherwise. The
                // observed payload splits the balance into a tariff that
                // refills on that period and a purchased top-up that does not
                // (insula#1). The window measures the tariff alone, so the
                // period is its length; the top-up is published as a pool.
                window_minutes,
                used_count,
                total_count,
                regeneration,
                breakdown: None,
                model_scope: Some(cortexkit_provider_usage::model_scope::ALL.to_string()),
            }),
            secondary: None,
            tertiary: None,
            extra_rate_windows: None,
        },
        top_up,
    })
}

/// The JetBrains usage provider.
pub struct JetBrainsProvider;

impl JetBrainsProvider {
    pub fn new() -> Self {
        Self
    }
}

impl Default for JetBrainsProvider {
    fn default() -> Self {
        Self::new()
    }
}

fn fetch_usage_from(
    bases: &[PathBuf],
    log_path: impl Fn(&Path) -> Option<PathBuf>,
) -> FetchAttempt {
    let TimedUsage {
        timestamp,
        normalized,
    } = match discover_usage_from(bases, log_path) {
        Ok(reading) => reading,
        Err(error) => return FetchAttempt::from_provider_usage(Err(error)),
    };
    let mut entry = ProviderUsage::healthy(PROVIDER_NAME, None, "api", normalized.usage);
    // Absent rather than empty when there is no top-up: an empty list
    // would state that the provider reports none.
    entry.spend = normalized.top_up.map(|pool| vec![pool]);
    FetchAttempt::from_provider_usage(Ok(entry)).with_value_observed_at(timestamp.into())
}

#[async_trait]
impl UsageProvider for JetBrainsProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
        fetch_usage_from(&config_base_dirs(), |ide| {
            log_file_path_from(ide, crate::env::home_dir(), |key| std::env::var_os(key))
        })
    }
}

#[cfg(test)]
mod tests {

    /// The first OBSERVED JetBrains payload, end to end through the normalizer.
    ///
    /// LIVE CAPTURE, not synthetic: posted on insula#1 on 2026-08-17 by a
    /// credentialed account on another host, scrubbed with key names and value
    /// shapes intact, numbers rounded, timestamps shifted, no keys dropped.
    ///
    /// Every other fixture in this file was transcribed from a reference
    /// implementation, and one of those transcriptions was wrong -- it modelled
    /// `amount`/`duration` fields as fact when no payload here had ever shown
    /// them. This one is the reason that provenance distinction is annotated:
    /// the same bytes look identical whether observed or invented.
    ///
    /// Pinning the ARITHMETIC, which was never checkable before. `current` is
    /// the amount USED and `available` the remainder, proved by the payload's
    /// own decomposition: tariff 8100 used + 991900 available = 1000000 maximum.
    /// A reading of `current` as "remaining" -- the plausible misreading --
    /// would report 99.19% used on an account that has spent under one percent.
    ///
    /// DELIBERATELY CHANGED from the original pin. This used to assert the
    /// percent over the summed balance (8100/1207000 = 0.6711%) with no window
    /// length. The window is now the refilling tariff alone (8100/1000000 =
    /// 0.81%), which makes the tariff's stated PT720H its length, and the
    /// purchased top-up that never refills is published as its own pool. Over
    /// the sum the window could not reach 100% while top-up remained, so it
    /// showed headroom once the part that refills was gone.
    #[test]
    fn the_observed_credentialed_payload_normalizes_as_measured() {
        let quota_info = r#"{"type":"Available","current":"8100.000","maximum":"1207000.000","until":"2026-11-14T21:00:00Z","tariffQuota":{"current":"8100.000","maximum":"1000000","available":"991900.000"},"topUpQuota":{"current":"0","maximum":"207000.000","available":"207000.000"}}"#;
        let next_refill = r#"{"type":"Known","next":"2026-07-15T06:00:00.000Z","tariff":{"amount":"1000000","duration":"PT720H"}}"#;
        let escape = |raw: &str| {
            raw.replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
        };
        let xml = format!(
            r#"<application><component name="AIAssistantQuotaManager2"><option name="quotaInfo" value="{}" /><option name="nextRefill" value="{}" /></component></application>"#,
            escape(quota_info),
            escape(next_refill)
        );

        let normalized = normalize(xml.as_bytes()).expect("the observed payload must normalize");
        let window = normalized.usage.primary.expect("a primary window");

        assert!(
            (window.used_percent - 0.81).abs() < 1e-9,
            "expected tariff 8100/1000000 = 0.81%, got {}",
            window.used_percent
        );
        assert_eq!(window.used_count, Some(8100.0));
        assert_eq!(
            window.total_count,
            Some(1_000_000.0),
            "the tariff's own maximum"
        );
        assert_eq!(
            window.resets_at.as_deref(),
            Some("2026-07-15T06:00:00.000Z")
        );
        // PT720H, stated by the payload and describing exactly this window.
        assert_eq!(window.window_minutes, Some(43_200));

        let pool = normalized
            .top_up
            .expect("the top-up is published as a pool");
        assert_eq!(pool.id, "topUpQuota");
        assert_eq!(pool.funding, PoolFunding::Purchased);
        assert_eq!(pool.basis, PoolBasis::Reported);
        assert_eq!(pool.resets_at, None, "the top-up does not refill");
        // "207000.000" read exactly: 207000000 thousandths.
        let quota = |minor| Amount {
            minor,
            exponent: 3,
            unit: TOP_UP_UNIT.to_string(),
        };
        assert_eq!(pool.remaining, Some(quota(207_000_000)));
        assert_eq!(pool.total, Some(quota(207_000_000)));
    }

    /// The case the split exists for: the tariff is spent, the top-up untouched.
    ///
    /// Over the summed balance this read 1000000/1207000 = 82.9% -- apparent
    /// headroom on an account whose refilling allowance is gone and which is now
    /// drawing purchased quota. The window must say 100% and the pool must show
    /// the top-up still full.
    #[test]
    fn a_spent_tariff_reads_full_while_the_top_up_stays_untouched() {
        let quota_info = r#"{"type":"Available","current":"1000000.000","maximum":"1207000.000","tariffQuota":{"current":"1000000.000","maximum":"1000000","available":"0.000"},"topUpQuota":{"current":"0","maximum":"207000.000","available":"207000.000"}}"#;
        let next_refill = r#"{"type":"Known","next":"2026-07-15T06:00:00.000Z","tariff":{"amount":"1000000","duration":"PT720H"}}"#;
        let normalized =
            normalize(observed_xml(quota_info, next_refill).as_bytes()).expect("must normalize");

        let window = normalized.usage.primary.expect("a primary window");
        assert_eq!(
            window.used_percent, 100.0,
            "the refilling part is exhausted"
        );
        let pool = normalized.top_up.expect("a top-up pool");
        assert_eq!(pool.remaining, pool.total, "the top-up is untouched");
        assert_eq!(pool.remaining.map(|a| a.minor), Some(207_000_000));
    }

    /// Without `tariffQuota` there is nothing to split, so the output is the
    /// summed window exactly as before: its percent and counts, no length, and
    /// no pool -- even when `topUpQuota` is present, since the summed window
    /// already contains the top-up and a pool would count it twice.
    #[test]
    fn without_a_tariff_split_the_summed_window_is_unchanged() {
        let quota_info = r#"{"type":"Available","current":"8100.000","maximum":"1207000.000","topUpQuota":{"current":"0","maximum":"207000.000","available":"207000.000"}}"#;
        let next_refill = r#"{"type":"Known","next":"2026-07-15T06:00:00.000Z","tariff":{"amount":"1000000","duration":"PT720H"}}"#;
        let normalized =
            normalize(observed_xml(quota_info, next_refill).as_bytes()).expect("must normalize");

        let window = normalized.usage.primary.expect("a primary window");
        assert!(
            (window.used_percent - 8100.0 / 1_207_000.0 * 100.0).abs() < 1e-9,
            "expected the summed 0.6711%, got {}",
            window.used_percent
        );
        assert_eq!(window.used_count, Some(8100.0));
        assert_eq!(window.total_count, Some(1_207_000.0));
        assert_eq!(window.window_minutes, None);
        assert!(normalized.top_up.is_none(), "{:?}", normalized.top_up);
    }

    /// A tariff window whose period the payload does not state has no length.
    /// The length is never assumed from what the observed payload happened to
    /// carry.
    #[test]
    fn a_refill_without_a_stated_duration_gives_no_window_length() {
        let quota_info = r#"{"type":"Available","current":"8100.000","maximum":"1207000.000","tariffQuota":{"current":"8100.000","maximum":"1000000","available":"991900.000"}}"#;
        let next_refill =
            r#"{"type":"Known","next":"2026-07-15T06:00:00.000Z","tariff":{"amount":"1000000"}}"#;
        let window = normalize_usage(observed_xml(quota_info, next_refill).as_bytes())
            .expect("must normalize")
            .primary
            .expect("a primary window");

        assert!(
            (window.used_percent - 0.81).abs() < 1e-9,
            "still the tariff"
        );
        assert_eq!(window.window_minutes, None);
    }

    /// A top-up figure that is not exactly a decimal number publishes no pool,
    /// and the tariff window is unaffected by it.
    #[test]
    fn an_unreadable_top_up_publishes_no_pool_and_leaves_the_window() {
        let quota_info = r#"{"type":"Available","current":"8100.000","maximum":"1207000.000","tariffQuota":{"current":"8100.000","maximum":"1000000","available":"991900.000"},"topUpQuota":{"current":"0","maximum":"207,000.000","available":"207000.000"}}"#;
        let next_refill = r#"{"type":"Known","next":"2026-07-15T06:00:00.000Z","tariff":{"amount":"1000000","duration":"PT720H"}}"#;
        let normalized = normalize(observed_xml(quota_info, next_refill).as_bytes())
            .expect("an unreadable pool must not fail the window");

        assert!(normalized.top_up.is_none(), "{:?}", normalized.top_up);
        let window = normalized.usage.primary.expect("a primary window");
        assert!((window.used_percent - 0.81).abs() < 1e-9);
        assert_eq!(window.total_count, Some(1_000_000.0));
        assert_eq!(window.window_minutes, Some(43_200));
    }

    /// The published entry passes the wire checker's pool rules, the
    /// remaining-within-total comparison among them.
    #[test]
    fn the_top_up_pool_satisfies_the_wire_rules() {
        let quota_info = r#"{"type":"Available","current":"8100.000","maximum":"1207000.000","tariffQuota":{"current":"8100.000","maximum":"1000000","available":"991900.000"},"topUpQuota":{"current":"0","maximum":"207000.000","available":"207000.000"}}"#;
        // The checker also judges the window against the clock, so the reset is
        // placed inside the 30-day period from now and the entry is stamped.
        let now = crate::wire_sanity::now();
        let reset = (now + chrono::Duration::days(10)).to_rfc3339();
        let next_refill = format!(
            r#"{{"type":"Known","next":"{reset}","tariff":{{"amount":"1000000","duration":"PT720H"}}}}"#
        );
        let normalized =
            normalize(observed_xml(quota_info, &next_refill).as_bytes()).expect("must normalize");
        let mut entry = ProviderUsage::healthy(PROVIDER_NAME, None, "api", normalized.usage);
        entry.fetched_at = Some(now.to_rfc3339());
        entry.spend = normalized.top_up.map(|pool| vec![pool]);

        let report = crate::wire_sanity::check_entries(&[entry], now);
        assert_eq!(report.pools_checked, 1);
        assert_eq!(report.pool_amounts_checked, 2);
        assert_eq!(report.pool_comparisons, 1, "remaining was bounded by total");
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    /// The observed payload's stated mechanic, ASSERTED ON THE WIRE BYTES.
    ///
    /// Deliberately not a normalizer assertion. The defect this field exists to
    /// prevent is a value escaping into the WRONG FIELD -- a replenishment
    /// projected onto `resetsAt`, which is unrecoverable once published -- so the
    /// check has to be what a consumer actually receives.
    ///
    /// Same capture as `the_observed_credentialed_payload_normalizes_as_measured`:
    /// `tariff` states a 1,000,000-unit grant on a PT720H period, arriving whole
    /// at `next`.
    #[test]
    fn the_observed_tariff_reaches_the_wire_as_a_stated_cliff() {
        let quota_info = r#"{"type":"Available","current":"8100.000","maximum":"1207000.000","tariffQuota":{"current":"8100.000","maximum":"1000000","available":"991900.000"}}"#;
        let next_refill = r#"{"type":"Known","next":"2026-07-15T06:00:00.000Z","tariff":{"amount":"1000000","duration":"PT720H"}}"#;
        let usage = normalize_usage(observed_xml(quota_info, next_refill).as_bytes())
            .expect("the observed payload must normalize");

        let json = serde_json::to_value(&usage).expect("usage must serialize");
        let window = &json["primary"];

        assert_eq!(
            window["regeneration"]["mechanic"], "cliff",
            "the payload names an amount arriving at one instant, which is a cliff"
        );
        assert_eq!(window["regeneration"]["rate"]["amount"], 1_000_000.0);
        assert_eq!(
            window["regeneration"]["rate"]["perMinutes"], 43_200,
            "PT720H is 43200 minutes"
        );

        // The period belongs in `windowMinutes` too: the window measures only
        // the tariff, so the tariff's stated period is the window's length.
        // This was once asserted absent, when the window measured the tariff
        // plus a purchased top-up that never refills. The reset instant stays
        // in `resetsAt`.
        assert_eq!(window["windowMinutes"], 43_200);
        assert_eq!(window["resetsAt"], "2026-07-15T06:00:00.000Z");
    }

    /// A payload stating only an instant emits NO mechanic.
    ///
    /// The control, and the one that keeps this consistent with the anthropic
    /// decision: an upstream giving a reset time states WHEN quota returns and
    /// nothing about HOW, and `resetsAt` already carries that. Without this case a
    /// producer stamping `cliff` on every window with a reset would pass, and it
    /// would be minting an upstream claim out of our own reading.
    #[test]
    fn a_refill_instant_alone_states_no_mechanic() {
        let quota_info = r#"{"type":"Available","current":"8100.000","maximum":"1207000.000"}"#;
        let next_refill = r#"{"type":"Known","next":"2026-07-15T06:00:00.000Z"}"#;
        let usage = normalize_usage(observed_xml(quota_info, next_refill).as_bytes())
            .expect("must normalize");
        let window = usage.primary.expect("a primary window");

        assert!(
            window.regeneration.is_none(),
            "a bare instant is not a statement about how quota returns"
        );
        assert!(
            window.resets_at.is_some(),
            "the instant itself still publishes"
        );
    }

    /// An unreadable period keeps the mechanic and drops the rate.
    ///
    /// The shipped type documents this shape as real and common -- a mechanic
    /// described without a quantity. The alternative, dropping the whole object,
    /// would discard a fact the payload does state (the grant arrives whole at an
    /// instant) because a second fact was unreadable.
    #[test]
    fn an_unparseable_period_keeps_the_mechanic_without_a_rate() {
        let quota_info = r#"{"type":"Available","current":"8100.000","maximum":"1207000.000"}"#;
        let next_refill = r#"{"type":"Known","next":"2026-07-15T06:00:00.000Z","tariff":{"amount":"1000000","duration":"P1M"}}"#;
        let usage = normalize_usage(observed_xml(quota_info, next_refill).as_bytes())
            .expect("must normalize");
        let regeneration = usage
            .primary
            .expect("a primary window")
            .regeneration
            .expect("an amount was stated, so the mechanic stands");

        assert_eq!(regeneration.mechanic, "cliff");
        assert!(
            regeneration.rate.is_none(),
            "P1M is months, which has no fixed length in minutes"
        );
    }

    /// `M` means months before the T and minutes after it.
    ///
    /// A factor of about forty-four thousand between two strings one character
    /// apart, and only position separates them. Months are refused rather than
    /// approximated: thirty days is a guess, and this parser feeds a field whose
    /// entire purpose is carrying what the upstream STATED.
    #[test]
    fn the_duration_parser_reads_periods_and_refuses_ambiguous_ones() {
        assert_eq!(iso8601_duration_minutes("PT720H"), Some(43_200));
        assert_eq!(iso8601_duration_minutes("PT90M"), Some(90));
        assert_eq!(iso8601_duration_minutes("P30D"), Some(43_200));
        assert_eq!(iso8601_duration_minutes("P1DT2H30M"), Some(1_590));
        assert_eq!(iso8601_duration_minutes("P1W"), Some(10_080));

        // Refused, not approximated.
        assert_eq!(
            iso8601_duration_minutes("P1M"),
            None,
            "months are not fixed"
        );
        assert_eq!(iso8601_duration_minutes("P1Y"), None, "years are not fixed");
        // Malformed rather than ambiguous.
        assert_eq!(iso8601_duration_minutes("720H"), None, "no P prefix");
        assert_eq!(
            iso8601_duration_minutes("PT720"),
            None,
            "digits with no unit"
        );
        assert_eq!(iso8601_duration_minutes("PTXH"), None);
    }

    /// Build the IDE's XML around two JSON blobs, escaped as the IDE escapes them.
    fn observed_xml(quota_info: &str, next_refill: &str) -> String {
        let escape = |raw: &str| {
            raw.replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
        };
        format!(
            r#"<application><component name="AIAssistantQuotaManager2"><option name="quotaInfo" value="{}" /><option name="nextRefill" value="{}" /></component></application>"#,
            escape(quota_info),
            escape(next_refill)
        )
    }

    /// A fractional unit balance publishes the percent and no counts.
    ///
    /// The observed capture was rounded for posting, but the reporter stated the
    /// real values are fractional (`"8134.155"`). The percent stays computable
    /// from fractions; the counts must not be invented from them.
    #[test]
    fn a_fractional_unit_balance_publishes_no_counts() {
        let quota_info = r#"{"type":"Available","current":"8134.155","maximum":"1207000.000"}"#;
        let next_refill = r#"{"type":"Known","next":"2026-07-15T06:00:00.000Z"}"#;
        let escape = |raw: &str| {
            raw.replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
        };
        let xml = format!(
            r#"<application><component name="AIAssistantQuotaManager2"><option name="quotaInfo" value="{}" /><option name="nextRefill" value="{}" /></component></application>"#,
            escape(quota_info),
            escape(next_refill)
        );

        let window = normalize_usage(xml.as_bytes())
            .expect("a fractional balance is still a valid quota")
            .primary
            .expect("a primary window");

        assert!(window.used_percent > 0.0, "the percent stays computable");
        assert_eq!(window.used_count, None, "a fractional count is not a count");
        assert_eq!(window.total_count, None, "both or neither");
    }

    /// The degraded refill payload this host actually writes yields no reset.
    ///
    /// LIVE CAPTURE, 2026-08-15, DataGrip 2026.2 on an account with no active AI
    /// quota: `nextRefill` carries `{"exception","previous","type"}`. No `next`,
    /// and two keys neither this module nor CodexBar models.
    ///
    /// Pinned because this file's header once described the object as
    /// `{type, next, amount, duration}` -- transcribed from CodexBar's optional
    /// model, then read back in a wire-design argument as though it described
    /// what JetBrains sends. This fixture is the only shape anyone here has
    /// actually observed.
    #[test]
    fn the_observed_degraded_refill_payload_yields_no_reset() {
        let refill: super::NextRefill = serde_json::from_str(
            r#"{"type":"Error","exception":"quota unavailable","previous":null}"#,
        )
        .expect(
            "unmodelled keys must not fail the parse: this upstream sends fields we do not model",
        );

        assert!(
            refill.next.is_none(),
            "this payload states no refill time, and inventing one would publish a \
             reset the upstream never gave"
        );
    }

    /// The Windows roaming directory is a candidate, and only there.
    ///
    /// JetBrains is the one third-party source here that follows host
    /// convention, so this branch is the difference between finding a live
    /// quota file on Windows and reporting "no active quota" -- which is what a
    /// host with no IDE installed also reports, so the failure carries no
    /// signal of its own.
    #[test]
    fn the_windows_roaming_directory_is_searched() {
        let env = |key: &str| match key {
            "APPDATA" => Some(std::ffi::OsString::from(r"C:\Users\qta\AppData\Roaming")),
            _ => None,
        };
        let dirs = config_base_dirs_from(Some(PathBuf::from(r"C:\Users\qta")), env);

        assert!(
            dirs.iter()
                .any(|d| d.ends_with("JetBrains") && d.to_string_lossy().contains("AppData")),
            "no roaming candidate in {dirs:?}"
        );
    }

    /// A stripped environment still reaches the roaming directory.
    ///
    /// `APPDATA` is normally set by the OS, so the fallback exists for a
    /// service-style environment where it is not. It reconstructs the literal
    /// value `APPDATA` would have held rather than guessing a different layout.
    #[test]
    fn a_missing_appdata_falls_back_to_the_profile() {
        let env = |key: &str| match key {
            "USERPROFILE" => Some(std::ffi::OsString::from(r"C:\Users\qta")),
            _ => None,
        };
        let dirs = config_base_dirs_from(None, env);

        let found = dirs.iter().find(|d| d.ends_with("JetBrains"));
        let found = found.expect("no candidate built from USERPROFILE");
        let shown = found.to_string_lossy().replace('\\', "/");
        assert!(
            shown.ends_with("AppData/Roaming/JetBrains"),
            "fallback built the wrong shape: {shown}"
        );
    }

    /// `APPDATA` wins when both are present, rather than both being added.
    ///
    /// The two describe the same directory, so emitting both would search it
    /// twice -- harmless but misleading to anyone reading the candidate list to
    /// understand where this looks.
    #[test]
    fn appdata_is_preferred_over_the_profile_fallback() {
        let env = |key: &str| match key {
            "APPDATA" => Some(std::ffi::OsString::from(r"D:\roaming")),
            "USERPROFILE" => Some(std::ffi::OsString::from(r"C:\Users\qta")),
            _ => None,
        };
        let dirs = config_base_dirs_from(None, env);

        let windows: Vec<_> = dirs.iter().filter(|d| d.ends_with("JetBrains")).collect();
        assert_eq!(windows.len(), 1, "expected one windows candidate: {dirs:?}");
        assert!(
            windows[0].to_string_lossy().starts_with("D:"),
            "{windows:?}"
        );
    }

    /// The Unix candidates survive the Windows branch being added.
    ///
    /// The regression this pins is a Windows fix written as a `cfg` swap rather
    /// than an addition, which would take macOS and Linux dark to light up a
    /// platform nobody here runs.
    #[test]
    fn the_unix_candidates_are_still_searched() {
        let dirs = config_base_dirs_from(Some(PathBuf::from("/home/qta")), |_| None);
        let shown: Vec<_> = dirs
            .iter()
            .map(|d| d.to_string_lossy().into_owned())
            .collect();

        assert!(
            shown
                .iter()
                .any(|d| d.contains("Library/Application Support/JetBrains")),
            "macOS candidate missing: {shown:?}"
        );
        assert!(
            shown.iter().any(|d| d.ends_with(".config/JetBrains")),
            "Linux candidate missing: {shown:?}"
        );
    }

    use super::*;
    use crate::model::Amount;

    // CodexBar v0.73.0 Tests/CodexBarTests/JetBrainsQuotaLogReaderTests.swift:
    // olderQuotaLine, latestQuotaLine and refillLine, kept verbatim.
    const OLDER_QUOTA_LINE: &str = concat!(
        "2026-10-05 15:06:48,538 [1828154]   INFO - #c.i.m.l.c.q.QuotaManager2Impl - New quota state is: ",
        "Available(current=300000, maximum=6489986.397, until=2028-09-22T21:00:00Z, ",
        "tariffQuota=QuotaDetails(current=300000, maximum=1000000, available=700000), ",
        "topUpQuota=QuotaDetails(current=0, maximum=5489986.397, available=5489986.397))"
    );
    const LATEST_QUOTA_LINE: &str = concat!(
        "2026-10-05 15:27:49,811 [   8326]   INFO - #c.i.m.l.c.q.QuotaManager2Impl - New quota state is: ",
        "Available(current=346495.294, maximum=6489986.397, until=2028-09-22T21:00:00Z, ",
        "tariffQuota=QuotaDetails(current=346495.294, maximum=1000000, available=653504.706), ",
        "topUpQuota=QuotaDetails(current=0, maximum=5489986.397, available=5489986.397))"
    );
    const REFILL_LINE: &str = concat!(
        "2026-10-05 15:21:27,386 [2707002]   INFO - #c.i.m.l.c.q.QuotaManager2Impl - New quota refill state is: ",
        "Known(next=2026-10-11T17:00:30.231Z, tariff=QuotaRefillInfoTariff(amount=1000000, duration=30d))"
    );

    // Transcribed from CodexBar v0.77.0 JetBrainsQuotaLogReaderTests.swift.
    // These preserve the distinct tariff and purchased balances in each layout.
    const JUNIE_QUOTA_LINE: &str = concat!(
        "2026-10-12 04:47:16,090 [  67837]   INFO - #c.i.m.l.a.m.AiaActivationTransmitter - ",
        "Received message from junie: quota_update:{\"license\":\"TESTLICENSE\",",
        "\"current\":{\"amount\":\"16966.18\"},\"maximum\":{\"amount\":\"6489986.397\"},",
        "\"until\":1853269200000,\"quotaID\":{\"quotaId\":\"TESTLICENSE\"},",
        "\"tariffQuota\":{\"current\":{\"amount\":\"16966.18\"},\"maximum\":{\"amount\":\"1000000.0\"},",
        "\"available\":{\"amount\":\"983033.82\"}},",
        "\"topUpQuota\":{\"current\":{\"amount\":\"0.0\"},\"maximum\":{\"amount\":\"5489986.397\"},",
        "\"available\":{\"amount\":\"5489986.397\"}}}"
    );
    const AIR_MIGRATION_REFILL_LINE: &str = concat!(
        "2026-10-12 04:51:20,481 [ 312228]   INFO - #c.i.m.l.c.q.QuotaManager2Impl - New quota refill state is: ",
        "Error(exception=com.intellij.ml.llm.core.AIAssistantForbiddenException: Usage of AI Assistant is ",
        "prohibited by machine-wide settings (AirMigration))"
    );
    const JBAI_QUOTA_LINE: &str = concat!(
        "2026-10-12 04:47:42,704 [  28196]   INFO - #c.i.m.l.c.q.QuotaManager2Impl - New quota state is: ",
        "Available(quota=JbaiQuota(license=TESTLICENSE, current=16966.18, maximum=6489986.397, ",
        "quotaID=JbaiQuotaId(quotaId=TESTLICENSE, userId=null), until=2028-09-22T21:00:00Z, ",
        "tariffQuota=Details(current=16966.18, maximum=1000000, available=983033.82), ",
        "topUpQuota=Details(current=0, maximum=5489986.397, available=5489986.397)))"
    );
    const JBAI_REFILL_LINE: &str = concat!(
        "2026-10-12 04:47:51,747 [  37239]   INFO - #c.i.m.l.c.q.QuotaManager2Impl - New quota refill state is: ",
        "Known(refill=JbaiQuotaRefill(tariff=JbaiQuotaTariff(amount=1000000, period=30d), ",
        "next=2026-11-10T17:00:32.124Z, last=2026-10-11T17:00:32.124Z))"
    );
    const AIR_MIGRATION_QUOTA_LINE: &str = concat!(
        "2026-10-12 04:51:43,486 [ 335233]   INFO - #c.i.m.l.c.q.QuotaManager2Impl - New quota state is: ",
        "Error(exception=com.intellij.ml.llm.core.AIAssistantForbiddenException: Usage of AI Assistant is ",
        "prohibited by machine-wide settings (AirMigration))"
    );

    fn log_fixture() -> String {
        format!("{OLDER_QUOTA_LINE}\n{REFILL_LINE}\n{LATEST_QUOTA_LINE}\n")
    }

    fn log_fixture_time() -> SystemTime {
        (Local
            .with_ymd_and_hms(2026, 10, 5, 15, 27, 49)
            .single()
            .unwrap()
            + chrono::Duration::milliseconds(811))
        .into()
    }

    struct IdeFiles {
        home: PathBuf,
    }

    impl IdeFiles {
        fn new() -> Self {
            let home =
                std::env::temp_dir().join(format!("insula-jetbrains-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&home).unwrap();
            Self { home }
        }

        fn base(&self) -> PathBuf {
            self.home.join(".config/JetBrains")
        }

        fn install(&self, product: &str) -> PathBuf {
            let ide = self.base().join(product);
            std::fs::create_dir_all(ide.join("options")).unwrap();
            ide
        }

        fn xml(&self, product: &str, xml: &str, mtime: SystemTime) {
            let path = self.install(product).join(QUOTA_FILE_REL);
            std::fs::write(&path, xml).unwrap();
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(mtime))
                .unwrap();
        }

        fn log_path(&self, ide: &Path) -> Option<PathBuf> {
            log_file_path_from(ide, Some(self.home.clone()), |_| None)
        }

        fn log(&self, product: &str, content: impl AsRef<[u8]>) -> PathBuf {
            let path = self.log_path(&self.install(product)).unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            path
        }

        fn fetch(&self) -> Result<Normalized, FetchError> {
            discover_usage_from(&[self.base()], |ide| self.log_path(ide))
                .map(|reading| reading.normalized)
        }
    }

    impl Drop for IdeFiles {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.home).unwrap();
        }
    }

    #[test]
    fn a_newer_log_wins_over_an_older_xml() {
        let files = IdeFiles::new();
        files.xml(
            "DataGrip2026.2",
            ACTIVE_XML,
            log_fixture_time() - std::time::Duration::from_secs(86400),
        );
        let path = files.log("DataGrip2026.2", log_fixture());
        // Log mtime is deliberately older; only the quota-line time proves freshness.
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH))
            .unwrap();
        let normalized = files.fetch().unwrap();
        let primary = normalized.usage.primary.unwrap();
        assert!((primary.used_percent - 34.6495294).abs() < 0.000001);
        assert_eq!(
            primary.resets_at.as_deref(),
            Some("2026-10-11T17:00:30.231Z")
        );
        assert_eq!(primary.used_count, None);
        assert_eq!(primary.total_count, None);
        let pool = normalized.top_up.unwrap();
        assert_eq!(pool.funding, PoolFunding::Purchased);
        assert_eq!(pool.remaining.as_ref().unwrap().minor, 5489986397);
        assert_eq!(pool.remaining.as_ref().unwrap().exponent, 3);
        assert_eq!(pool.remaining.as_ref().unwrap().unit, "jetbrains-ai-quota");
    }

    #[test]
    fn an_older_or_equal_log_loses_to_a_newer_xml() {
        for delay in [0, 86400] {
            let files = IdeFiles::new();
            files.xml(
                "DataGrip2026.2",
                ACTIVE_XML,
                log_fixture_time() + std::time::Duration::from_secs(delay),
            );
            files.log("DataGrip2026.2", log_fixture());
            assert_eq!(
                files.fetch().unwrap().usage,
                normalize_usage(ACTIVE_XML.as_bytes()).unwrap()
            );
        }
    }

    #[test]
    fn no_xml_plus_a_valid_log_publishes_the_log() {
        let files = IdeFiles::new();
        files.log("DataGrip2026.2", log_fixture());
        files.log(
            "PhpStorm2026.2",
            format!("{REFILL_LINE}\n{OLDER_QUOTA_LINE}\n"),
        );
        let primary = files.fetch().unwrap().usage.primary.unwrap();
        assert!((primary.used_percent - 34.6495294).abs() < 0.000001);
        assert_eq!(
            primary.resets_at.as_deref(),
            Some("2026-10-11T17:00:30.231Z")
        );
    }

    #[test]
    fn external_audit_finding_13_stale_local_sources_are_not_current_readings() {
        let stale_xml = IdeFiles::new();
        let xml_time = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        stale_xml.xml("DataGrip2026.2", ACTIVE_XML, xml_time);
        let stale_log = IdeFiles::new();
        stale_log.log("DataGrip2026.2", log_fixture());

        for (files, expected) in [(&stale_xml, xml_time), (&stale_log, log_fixture_time())] {
            let attempt = fetch_usage_from(&[files.base()], |ide| files.log_path(ide));
            assert!(
                attempt.usage.is_ok(),
                "age alone does not invalidate the reading"
            );
            assert_eq!(attempt.value_observed_at, Some(expected.into()));
        }
    }

    #[test]
    fn an_invalid_absent_or_unreadable_log_publishes_xml_unchanged() {
        let files = IdeFiles::new();
        files.xml("DataGrip2026.2", ACTIVE_XML, SystemTime::UNIX_EPOCH);
        let expected = normalize_usage(ACTIVE_XML.as_bytes()).unwrap();
        assert_eq!(files.fetch().unwrap().usage, expected);
        let path = files.log("DataGrip2026.2", "invalid\n");
        assert_eq!(files.fetch().unwrap().usage, expected);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(files.fetch().unwrap().usage, expected);
    }

    #[test]
    fn an_unreadable_installation_root_does_not_report_no_login() {
        let files = IdeFiles::new();
        let missing = files.home.join("missing");
        let base = files.home.join("not-a-directory");
        let probe = || fetch_usage_from(&[missing.clone(), base.clone()], |_| None);

        assert_eq!(
            probe().usage.unwrap_err().error_class(),
            "credential_absent"
        );

        std::fs::write(&base, b"not a directory").unwrap();
        assert_eq!(
            probe().usage.unwrap_err().error_class(),
            "local_source_unavailable"
        );
    }

    /// One of two places can't be looked into. The other one's reading is shown,
    /// whichever comes first. Without a reading there, nothing is known.
    #[test]
    fn an_unreadable_installation_root_does_not_hide_the_readable_one() {
        let files = IdeFiles::new();
        files.log("DataGrip2026.2", log_fixture());
        let unreadable = files.home.join("not-a-directory");
        std::fs::write(&unreadable, b"not a directory").unwrap();
        let mut bases = [unreadable, files.base()];
        let read = |bases: &[PathBuf]| fetch_usage_from(bases, |ide| files.log_path(ide)).usage;
        let expected = read(&[files.base()]).unwrap();
        for _ in 0..2 {
            assert_eq!(read(&bases).unwrap(), expected, "{bases:?}");
            bases.reverse();
        }

        files.log("DataGrip2026.2", "");
        files.xml("DataGrip2026.2", "<application/>", SystemTime::UNIX_EPOCH);
        let error = read(&bases).unwrap_err();
        assert_eq!(error.error_class(), "local_source_unavailable");
        let error = read(&[files.base()]).unwrap_err();
        assert_eq!(error.error_class(), "credential_absent");
    }

    #[test]
    fn an_unreadable_log_without_usable_xml_does_not_report_no_login() {
        let files = IdeFiles::new();
        files.install("DataGrip2026.2");
        let probe = || fetch_usage_from(&[files.base()], |ide| files.log_path(ide));
        assert_eq!(
            probe().usage.unwrap_err().error_class(),
            "credential_absent"
        );

        let path = files.log("DataGrip2026.2", "");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(
            probe().usage.unwrap_err().error_class(),
            "local_source_unavailable"
        );

        files.xml("DataGrip2026.2", "<application/>", SystemTime::UNIX_EPOCH);
        assert_eq!(
            probe().usage.unwrap_err().error_class(),
            "local_source_unavailable"
        );
    }

    // Port of v0.73.0 JetBrainsStatusProbeTests.swift:
    // `auto-detect does not combine another IDE log with selected XML`.
    #[test]
    fn a_log_from_a_different_installation_is_never_used() {
        for selected_has_log in [false, true] {
            let files = IdeFiles::new();
            files.xml(
                "DataGrip2026.2",
                ACTIVE_XML,
                SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1),
            );
            files.xml("PhpStorm2026.2", UNKNOWN_XML, SystemTime::UNIX_EPOCH);
            files.log("PhpStorm2026.2", log_fixture());
            if selected_has_log {
                files.log(
                    "DataGrip2026.2",
                    format!("{REFILL_LINE}\n{OLDER_QUOTA_LINE}\n"),
                );
            }
            let primary = files.fetch().unwrap().usage.primary.unwrap();
            assert_eq!(
                primary.used_percent,
                if selected_has_log { 30.0 } else { 25.0 }
            );
            assert_eq!(
                primary.resets_at.as_deref(),
                Some(if selected_has_log {
                    "2026-10-11T17:00:30.231Z"
                } else {
                    "2026-07-01T00:00:00Z"
                })
            );
        }
    }

    #[test]
    fn malformed_xml_can_fall_back_only_to_its_own_newer_log() {
        let malformed = r#"<option name="quotaInfo" value="not JSON" />"#;
        let files = IdeFiles::new();
        files.xml(
            "DataGrip2026.2",
            malformed,
            log_fixture_time() - std::time::Duration::from_secs(86400),
        );
        files.log("DataGrip2026.2", log_fixture());
        assert!(
            (files.fetch().unwrap().usage.primary.unwrap().used_percent - 34.6495294).abs()
                < 0.000001
        );
        for delay in [0, 86400] {
            files.xml(
                "DataGrip2026.2",
                malformed,
                log_fixture_time() + std::time::Duration::from_secs(delay),
            );
            assert!(matches!(files.fetch(), Err(FetchError::Decode(_))));
        }
    }

    #[test]
    fn newer_no_quota_xml_does_not_revive_an_old_account_log() {
        let files = IdeFiles::new();
        files.xml(
            "DataGrip2026.2",
            UNKNOWN_XML,
            log_fixture_time() + std::time::Duration::from_secs(86400),
        );
        files.log("DataGrip2026.2", log_fixture());
        assert_eq!(
            files.fetch().unwrap_err().error_class(),
            "no_quota_reported"
        );
    }

    #[test]
    fn log_roots_resolve_for_macos_linux_and_windows_on_any_host() {
        let home = PathBuf::from("/users/test");
        for (config, log) in [
            (
                "Library/Application Support/JetBrains",
                "Library/Logs/JetBrains/DataGrip2026.2/idea.log",
            ),
            (
                ".config/JetBrains",
                ".cache/JetBrains/DataGrip2026.2/log/idea.log",
            ),
            (
                ".local/share/JetBrains",
                ".cache/JetBrains/DataGrip2026.2/log/idea.log",
            ),
        ] {
            assert_eq!(
                log_file_path_from(
                    &home.join(config).join("DataGrip2026.2"),
                    Some(home.clone()),
                    |_| None
                ),
                Some(home.join(log))
            );
        }
        let lookup = |key: &str| match key {
            "APPDATA" => Some(std::ffi::OsString::from("R:/roaming")),
            "LOCALAPPDATA" => Some(std::ffi::OsString::from("L:/local")),
            "USERPROFILE" => Some(std::ffi::OsString::from("C:/Users/test")),
            _ => None,
        };
        assert_eq!(
            log_file_path_from(
                Path::new("R:/roaming/JetBrains/DataGrip2026.2"),
                None,
                lookup
            ),
            Some(PathBuf::from(
                "L:/local/JetBrains/DataGrip2026.2/log/idea.log"
            ))
        );
        assert_eq!(
            log_file_path_from(
                Path::new("C:/Users/test/AppData/Roaming/JetBrains/DataGrip2026.2"),
                None,
                |key| { (key == "USERPROFILE").then(|| std::ffi::OsString::from("C:/Users/test")) }
            ),
            Some(PathBuf::from(
                "C:/Users/test/AppData/Local/JetBrains/DataGrip2026.2/log/idea.log"
            ))
        );
        assert!(log_file_path_from(
            Path::new("/copy/JetBrains/DataGrip2026.2"),
            Some(home.clone()),
            lookup
        )
        .is_none());
        assert!(log_file_path_from(
            Path::new("/users/test/.config/JetBrains/../DataGrip2026.2"),
            Some(home),
            |_| None
        )
        .is_none());
    }

    #[test]
    fn a_big_log_reads_only_the_bounded_tail() {
        struct CountedReader {
            cursor: std::io::Cursor<Vec<u8>>,
            bytes_read: usize,
        }
        impl Read for CountedReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let count = self.cursor.read(buf)?;
                self.bytes_read += count;
                Ok(count)
            }
        }
        impl Seek for CountedReader {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.cursor.seek(pos)
            }
        }
        let mut bytes = log_fixture().into_bytes();
        bytes.extend(vec![b'x'; 2 * LOG_TAIL_BYTES as usize]);
        bytes.push(b'\n');
        let end = bytes.len() as u64;
        let mut reader = CountedReader {
            cursor: std::io::Cursor::new(bytes),
            bytes_read: 0,
        };
        let tail = read_log_tail(&mut reader, end).unwrap().unwrap();
        assert_eq!(reader.bytes_read, 4 * 1024 * 1024);
        assert_eq!(reader.cursor.position(), end);
        assert!(
            latest_log_entry_in(&tail).is_none(),
            "quota before the tail must not publish"
        );
    }

    #[test]
    fn a_growing_log_is_read_only_through_the_captured_end() {
        // Port of upstream `tail stops at captured file size even when the file grows`.
        let files = IdeFiles::new();
        let path = files.log("DataGrip2026.2", "unrelated\n");
        let mut file = std::fs::File::options()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let end = file.seek(SeekFrom::End(0)).unwrap();
        std::io::Write::write_all(&mut file, log_fixture().as_bytes()).unwrap();
        assert_eq!(
            read_log_tail(&mut file, end).unwrap().as_deref(),
            Some("unrelated\n")
        );
        assert_eq!(file.stream_position().unwrap(), end);
    }

    #[test]
    fn the_tail_discards_split_utf8_and_refuses_incomplete_or_invalid_writes() {
        // Port of upstream split UTF-8 / incomplete final write fixtures.
        let files = IdeFiles::new();
        let suffix = format!("\n{}", log_fixture());
        let cap = LOG_TAIL_BYTES as usize;
        let mut bytes = vec![b'x'; cap];
        bytes.extend([0xF0, 0x9F, 0xA6, 0x9E]);
        bytes.extend(vec![b'x'; cap - suffix.len() - 3]);
        bytes.extend(suffix.as_bytes());
        let path = files.log("DataGrip2026.2", bytes);
        assert!(latest_log_entry(&path).unwrap().is_some());
        files.log("DataGrip2026.2", log_fixture().trim_end());
        assert!(latest_log_entry(&path).unwrap().is_none());
        files.log("DataGrip2026.2", [0xff, b'\n']);
        assert!(latest_log_entry(&path).unwrap().is_none());
    }

    #[test]
    fn an_invalid_latest_quota_never_resurrects_older_account_records() {
        // Invalid-state variants from CodexBar v0.73.0 JetBrainsQuotaLogReaderTests.swift.
        let files = IdeFiles::new();
        files.xml("DataGrip2026.2", ACTIVE_XML, SystemTime::UNIX_EPOCH);
        for invalid in [
            LATEST_QUOTA_LINE.replace("current=346495.294", "current=346..495"),
            LATEST_QUOTA_LINE
                .split_once("Available(")
                .unwrap()
                .0
                .to_string()
                + "Available(current=346495.294, maximum=6489986.397",
            LATEST_QUOTA_LINE.replace(
                "tariffQuota=QuotaDetails(current=",
                "tariffQuota=QuotaDetails(spent=",
            ),
            LATEST_QUOTA_LINE.replace("maximum=1000000", "maximum=1e999"),
            LATEST_QUOTA_LINE.replace("maximum=1000000", "maximum=0"),
            LATEST_QUOTA_LINE.replace("current=346495.294", "current=-1"),
            LATEST_QUOTA_LINE.replace("2026-10-05", "2026-02-30"),
            LATEST_QUOTA_LINE.replace("2028-09-22T21:00:00Z", "invalid"),
            LATEST_QUOTA_LINE
                .split_once("Available(")
                .unwrap()
                .0
                .to_string()
                + "Unknown",
        ] {
            files.log(
                "DataGrip2026.2",
                format!("{OLDER_QUOTA_LINE}\n{REFILL_LINE}\n{invalid}\n"),
            );
            assert_eq!(
                files.fetch().unwrap().usage,
                normalize_usage(ACTIVE_XML.as_bytes()).unwrap(),
                "invalid latest state: {invalid}"
            );
        }
    }

    #[test]
    fn log_reset_is_not_borrowed_from_xml_or_a_superseded_account() {
        let files = IdeFiles::new();
        files.xml("DataGrip2026.2", ACTIVE_XML, SystemTime::UNIX_EPOCH);
        let unknown = OLDER_QUOTA_LINE
            .split_once("Available(")
            .unwrap()
            .0
            .to_string()
            + "Unknown";
        let bad_refill = REFILL_LINE.replace("amount=1000000", "amount=1..0");
        for content in [
            format!("{LATEST_QUOTA_LINE}\n"),
            format!("{REFILL_LINE}\n{unknown}\n{LATEST_QUOTA_LINE}\n"),
            format!("{REFILL_LINE}\n{LATEST_QUOTA_LINE}\n{bad_refill}\n"),
        ] {
            files.log("DataGrip2026.2", content);
            assert_eq!(
                files.fetch().unwrap().usage,
                normalize_usage(ACTIVE_XML.as_bytes()).unwrap()
            );
        }
    }

    #[test]
    fn an_absent_log_top_up_stays_unknown_and_tariff_math_stays_monthly() {
        let line = LATEST_QUOTA_LINE
            .split_once(", topUpQuota=")
            .unwrap()
            .0
            .to_string()
            + ")";
        let entry = latest_log_entry_in(&format!("{REFILL_LINE}\n{line}\n")).unwrap();
        assert!(entry.normalized.top_up.is_none());
        let primary = entry.normalized.usage.primary.unwrap();
        assert!((primary.used_percent - 34.6495294).abs() < 0.000001);
        assert_eq!(
            primary.window_minutes, None,
            "30d is not an ISO-8601 duration"
        );
        assert_eq!(primary.regeneration.unwrap().rate, None);
        let iso_refill = REFILL_LINE.replace("duration=30d", "duration=PT720H");
        let entry = latest_log_entry_in(&format!("{iso_refill}\n{line}\n")).unwrap();
        let primary = entry.normalized.usage.primary.unwrap();
        assert_eq!(primary.window_minutes, Some(43200));
        assert_eq!(
            primary.regeneration.unwrap().rate.unwrap().amount,
            1000000.0
        );
    }

    #[test]
    fn a_newer_junie_quota_wins_over_legacy_records() {
        let files = IdeFiles::new();
        files.xml("DataGrip2026.2", ACTIVE_XML, SystemTime::UNIX_EPOCH);
        files.log(
            "DataGrip2026.2",
            format!(
                "{}{JUNIE_QUOTA_LINE}\n{AIR_MIGRATION_REFILL_LINE}\n",
                log_fixture()
            ),
        );
        let normalized = files
            .fetch()
            .expect("Junie quota must supersede the older log and XML");
        let primary = normalized.usage.primary.unwrap();
        assert!((primary.used_percent - 1.696618).abs() < 0.000001);
        assert_eq!(primary.resets_at.as_deref(), Some("2028-09-22T21:00:00Z"));
        assert_eq!(
            primary.window_minutes, None,
            "Junie states no refill period"
        );
        assert!(primary.regeneration.is_none());
        let entry = latest_log_entry_in(&format!("{JUNIE_QUOTA_LINE}\n")).unwrap();
        let expected_time = Local
            .with_ymd_and_hms(2026, 10, 12, 4, 47, 16)
            .single()
            .unwrap()
            + chrono::Duration::milliseconds(90);
        assert_eq!(entry.timestamp, SystemTime::from(expected_time));
    }

    #[test]
    fn junie_numeric_string_amounts_keep_tariff_and_top_up_separate() {
        let entry = latest_log_entry_in(JUNIE_QUOTA_LINE).unwrap();
        let primary = entry.normalized.usage.primary.unwrap();
        assert!((primary.used_percent - 1.696618).abs() < 0.000001);
        assert_eq!(
            primary.used_count, None,
            "fractional balances are not whole counts"
        );
        assert_eq!(primary.total_count, None);
        let pool = entry.normalized.top_up.unwrap();
        assert_eq!(pool.id, "topUpQuota");
        assert_eq!(pool.funding, PoolFunding::Purchased);
        let remaining = pool.remaining.unwrap();
        assert_eq!(remaining.minor, 5489986397);
        assert_eq!(remaining.exponent, 3);
        assert_eq!(remaining.unit, "jetbrains-ai-quota");
        assert_eq!(pool.total.unwrap().minor, 5489986397);
    }

    #[test]
    fn junie_numeric_amounts_and_absent_top_up_do_not_invent_a_pool() {
        let (prefix, payload) = JUNIE_QUOTA_LINE.split_once("quota_update:").unwrap();
        let mut payload: serde_json::Value = serde_json::from_str(payload).unwrap();
        payload.as_object_mut().unwrap().remove("topUpQuota");
        for field in ["current", "maximum", "available"] {
            let amount = &mut payload["tariffQuota"][field]["amount"];
            *amount = serde_json::from_str(amount.as_str().unwrap()).unwrap();
        }
        let line = format!("{prefix}quota_update:{payload}");
        let entry = latest_log_entry_in(&line).unwrap();
        assert!(
            entry.normalized.top_up.is_none(),
            "absent top-up is unknown, not zero"
        );
        let primary = entry.normalized.usage.primary.unwrap();
        assert!((primary.used_percent - 1.696618).abs() < 0.000001);
        assert_eq!(primary.resets_at.as_deref(), Some("2028-09-22T21:00:00Z"));
    }

    #[test]
    fn a_newer_legacy_quota_wins_over_junie_updates() {
        let later = LATEST_QUOTA_LINE.replace("2026-10-05 15:27:49,811", "2026-10-12 05:00:00,000");
        let entry =
            latest_log_entry_in(&format!("{JUNIE_QUOTA_LINE}\n{REFILL_LINE}\n{later}\n")).unwrap();
        let primary = entry.normalized.usage.primary.unwrap();
        assert!((primary.used_percent - 34.6495294).abs() < 0.000001);
        assert_eq!(
            primary.resets_at.as_deref(),
            Some("2026-10-11T17:00:30.231Z")
        );
    }

    #[test]
    fn disabled_assistant_errors_do_not_hide_junie_quota() {
        let log = format!(
            "{LATEST_QUOTA_LINE}\n{AIR_MIGRATION_QUOTA_LINE}\n{JUNIE_QUOTA_LINE}\n{AIR_MIGRATION_QUOTA_LINE}\n{AIR_MIGRATION_REFILL_LINE}\n{AIR_MIGRATION_QUOTA_LINE}\n"
        );
        let entry =
            latest_log_entry_in(&log).expect("the disabled assistant must not hide Junie quota");
        let primary = entry.normalized.usage.primary.unwrap();
        assert!((primary.used_percent - 1.696618).abs() < 0.000001);
        assert_eq!(primary.resets_at.as_deref(), Some("2028-09-22T21:00:00Z"));
    }

    #[test]
    fn unsupported_latest_states_do_not_resurrect_junie_quota() {
        // Only the disabled-assistant exception may be skipped: any other
        // forbidden exception, or any other newest state, invalidates the older
        // quota.
        for exception in [
            "com.intellij.ml.llm.core.OtherForbiddenException",
            "java.net.SocketTimeoutException",
            "Unknown",
        ] {
            let error = AIR_MIGRATION_QUOTA_LINE.replace(
                "com.intellij.ml.llm.core.AIAssistantForbiddenException",
                exception,
            );
            assert!(
                latest_log_entry_in(&format!("{JUNIE_QUOTA_LINE}\n{error}\n")).is_none(),
                "unsupported newest state: {exception}"
            );
        }
    }

    #[test]
    fn invalid_latest_junie_quota_never_revives_older_quota() {
        let prefix = JUNIE_QUOTA_LINE.split_once("quota_update:").unwrap().0;
        for payload in [
            r#"{"tariffQuota":{}}"#,
            "not json",
            r#"{"until":1,"tariffQuota":{"current":{"amount":"1"},"maximum":{"amount":"0"},"available":{"amount":"0"}}}"#,
            r#"{"until":1,"tariffQuota":{"current":{"amount":"1"},"maximum":{"amount":"10"}}}"#,
        ] {
            let line = format!("{prefix}quota_update:{payload}");
            assert!(
                latest_log_entry_in(&format!("{}{line}\n", log_fixture())).is_none(),
                "invalid latest Junie state: {payload}"
            );
        }
        for invalid in [
            JUNIE_QUOTA_LINE.replace("1853269200000", "-1"),
            JUNIE_QUOTA_LINE.replace("1853269200000", "null"),
            JUNIE_QUOTA_LINE.replace("\"until\":1853269200000,", ""),
            JUNIE_QUOTA_LINE.replace("16966.18", "-1"),
            JUNIE_QUOTA_LINE.replace("16966.18", "NaN"),
            JUNIE_QUOTA_LINE.replace("1000000.0", "1e999"),
            JUNIE_QUOTA_LINE.replace("5489986.397", "-1"),
            JUNIE_QUOTA_LINE.replace("2026-10-12", "2026-02-30"),
        ] {
            assert!(
                latest_log_entry_in(&format!("{}{invalid}\n", log_fixture())).is_none(),
                "unreadable newest Junie record must not expose an older quota"
            );
        }
    }

    #[test]
    fn jbai_quota_and_refill_keep_tariff_and_top_up_separate() {
        let log = format!("{}{JBAI_QUOTA_LINE}\n{JBAI_REFILL_LINE}\n", log_fixture());
        let entry = latest_log_entry_in(&log).unwrap();
        let expected_time = Local
            .with_ymd_and_hms(2026, 10, 12, 4, 47, 42)
            .single()
            .unwrap()
            + chrono::Duration::milliseconds(704);
        assert_eq!(entry.timestamp, SystemTime::from(expected_time));
        let primary = entry.normalized.usage.primary.unwrap();
        assert!((primary.used_percent - 1.696618).abs() < 0.000001);
        assert_eq!(
            primary.resets_at.as_deref(),
            Some("2026-11-10T17:00:32.124Z")
        );
        assert_eq!(
            primary.window_minutes, None,
            "30d is not an ISO-8601 duration"
        );
        let pool = entry.normalized.top_up.unwrap();
        assert_eq!(pool.remaining.unwrap().minor, 5489986397);
        assert_eq!(pool.total.unwrap().minor, 5489986397);

        let refill = JBAI_REFILL_LINE.replace("period=30d", "period=PT720H");
        let entry = latest_log_entry_in(&format!("{JBAI_QUOTA_LINE}\n{refill}\n")).unwrap();
        let primary = entry.normalized.usage.primary.unwrap();
        assert_eq!(primary.window_minutes, Some(43200));
        assert_eq!(
            primary.regeneration.unwrap().rate.unwrap().amount,
            1000000.0
        );
    }

    #[test]
    fn a_jbai_quota_without_top_up_publishes_no_pool() {
        let line = JBAI_QUOTA_LINE
            .split_once(", topUpQuota=")
            .unwrap()
            .0
            .to_string()
            + "))";
        let entry = latest_log_entry_in(&format!("{line}\n{JBAI_REFILL_LINE}\n")).unwrap();
        assert!(entry.normalized.top_up.is_none());
        assert!((entry.normalized.usage.primary.unwrap().used_percent - 1.696618).abs() < 0.000001);
    }

    #[test]
    fn malformed_latest_jbai_records_never_revive_older_quota_or_refill() {
        for invalid in [
            JBAI_QUOTA_LINE.replace("tariffQuota=Details(", "tariffQuota=Other("),
            JBAI_QUOTA_LINE.replace("maximum=1000000", "maximum=0"),
            JBAI_QUOTA_LINE.replace("JbaiQuotaId(", "OtherId("),
            JBAI_QUOTA_LINE.replace("license=TESTLICENSE", "license=(TESTLICENSE)"),
            JBAI_QUOTA_LINE.replace("2028-09-22T21:00:00Z", "invalid"),
        ] {
            assert!(
                latest_log_entry_in(&format!("{}{invalid}\n", log_fixture())).is_none(),
                "invalid newest wrapped quota: {invalid}"
            );
        }
        for invalid in [
            JBAI_REFILL_LINE.replace("amount=1000000", "amount=1..0"),
            JBAI_REFILL_LINE.replace("next=2026-11-10T17:00:32.124Z", "next=invalid"),
            JBAI_REFILL_LINE.replace("period=30d", "period=bad period"),
            JBAI_REFILL_LINE.replace("last=2026-10-11T17:00:32.124Z", "last="),
        ] {
            assert!(
                latest_log_entry_in(&format!(
                    "{JBAI_REFILL_LINE}\n{JBAI_QUOTA_LINE}\n{invalid}\n"
                ))
                .is_none(),
                "invalid newest wrapped refill must not reuse an older refill: {invalid}"
            );
        }
    }

    /// CodexBar-shaped active quota: numbers are STRINGS, JSON is HTML-entity
    /// encoded inside the option value, dates are ISO8601.
    const ACTIVE_XML: &str = r#"<application>
  <component name="AIAssistantQuotaManager2">
    <option name="nextRefill" value="{&#10;    &quot;type&quot;: &quot;Available&quot;,&#10;    &quot;next&quot;: &quot;2026-07-01T00:00:00Z&quot;&#10;}" />
    <option name="quotaInfo" value="{&#10;    &quot;type&quot;: &quot;Ready&quot;,&#10;    &quot;current&quot;: &quot;250&quot;,&#10;    &quot;maximum&quot;: &quot;1000&quot;,&#10;    &quot;tariffQuota&quot;: { &quot;available&quot;: &quot;750&quot; }&#10;}" />
  </component>
</application>"#;

    /// The real shape this machine currently writes (no active AI quota).
    const UNKNOWN_XML: &str = r#"<application>
  <component name="AIAssistantQuotaManager2">
    <option name="nextRefill" value="{&#10;    &quot;type&quot;: &quot;Error&quot;&#10;}" />
    <option name="quotaInfo" value="{&#10;    &quot;type&quot;: &quot;Unknown&quot;&#10;}" />
  </component>
</application>"#;

    #[test]
    fn normalizes_active_quota() {
        let usage = normalize_usage(ACTIVE_XML.as_bytes()).unwrap();
        let primary = usage.primary.unwrap();
        assert_eq!(primary.used_percent, 25.0); // 250/1000
        assert_eq!(primary.resets_at.as_deref(), Some("2026-07-01T00:00:00Z"));
    }

    /// The live state on a machine whose JetBrains IDE has no AI quota: the
    /// config was read and the account simply has nothing to report. Nothing is
    /// broken and nothing is fixable, so this must not be classed with the
    /// failures a user is expected to act on -- a permanent entry in that
    /// bucket would keep the count above zero when nothing is wrong.
    #[test]
    fn an_account_with_no_ai_quota_reports_no_quota_rather_than_a_failure() {
        let error =
            normalize_usage(UNKNOWN_XML.as_bytes()).expect_err("no quota means no usage windows");
        assert!(matches!(error, FetchError::NoQuotaReported(_)), "{error:?}");
        assert_eq!(error.error_class(), "no_quota_reported");
    }

    #[test]
    fn active_quota_without_refill_is_decode_error() {
        let xml = r#"<application><component name="AIAssistantQuotaManager2">
            <option name="quotaInfo" value="{&quot;type&quot;:&quot;Ready&quot;,&quot;current&quot;:&quot;1&quot;,&quot;maximum&quot;:&quot;10&quot;}" />
        </component></application>"#;
        assert!(matches!(
            normalize_usage(xml.as_bytes()),
            Err(FetchError::Decode(_))
        ));
    }

    #[test]
    fn missing_component_degrades() {
        assert!(matches!(
            normalize_usage(b"<application></application>"),
            Err(FetchError::NoSession(_))
        ));
    }

    #[test]
    fn entity_decode_roundtrip() {
        assert_eq!(decode_html_entities("a&quot;b&#10;c"), "a\"b\nc");
        // Every entity JetBrains writes, once each.
        assert_eq!(
            decode_html_entities("&#10;&quot;&lt;&gt;&apos;&amp;"),
            "\n\"<>'&"
        );
        // `&amp;` is decoded last, so an escaped entity stays escaped once
        // rather than being decoded twice.
        assert_eq!(decode_html_entities("&amp;lt;"), "&lt;");
    }
}
