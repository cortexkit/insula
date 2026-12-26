//! On-disk diagnostics that can run without the daemon.

use std::{
    ffi::OsString,
    fs::{self, Metadata, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};

use cortexkit_doctor::{
    module::{self, CheckError, FixOutcome, FixRefusal, PreflightError},
    DecodeError, Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, PathCategory, Severity,
};
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};

use crate::{quota_config_path_from, settings_file, DEFAULT_MODULE_ID};

// Insula writes no module-local logs today. The daemon captures its stderr at
// run/logs/insula.stderr.log, outside the module data directory where reports
// look, so the manifest's data-relative glob does not pick it up.
const MANIFEST: &str = include_str!("../doctor-manifest.json");

pub(super) fn run(args: &[OsString]) -> ExitCode {
    module::run(
        args,
        check,
        |_| Err(PreflightError::Failed),
        |_| FixOutcome::refused(FixRefusal::PlanChanged),
        MANIFEST,
    )
}

fn check(_mode: Mode) -> Result<Vec<Finding>, CheckError> {
    // Both modes check the same files. The saved-reset journal is under
    // XDG_STATE_HOME, which the doctor runner does not supply.
    let Some(settings) = quota_config_path_from(
        |key| {
            (key == "XDG_CONFIG_HOME")
                .then(|| std::env::var_os(key))
                .flatten()
                .filter(|root| Path::new(root).is_absolute())
        },
        false,
        DEFAULT_MODULE_ID,
    ) else {
        return Ok(Vec::new());
    };
    let config_dir = settings.parent().ok_or(CheckError)?;
    // Do not follow a link from the given configuration root to another tree.
    if !fs::symlink_metadata(config_dir).is_ok_and(|meta| meta.is_dir() && !is_link(&meta)) {
        return Ok(Vec::new());
    }

    let mut findings = Vec::new();
    findings.extend(check_settings(&settings).map_err(|_| CheckError)?);
    findings.extend(check_legacy(&settings_file::legacy_path(&settings)).map_err(|_| CheckError)?);
    Ok(findings)
}

/// Why the settings file can't be used, as a code. The running module asks the
/// same question before it uses a saved reset, so what this finding says about
/// resets holds. A missing file is in order.
pub(super) fn settings_problem(path: &Path) -> Option<&'static str> {
    match read_config(path) {
        Ok(None) => None,
        Err(_) => Some("unreadable"),
        Ok(Some(text)) if is_jsonc(&text) => None,
        Ok(Some(_)) => Some("not_jsonc"),
    }
}

fn check_settings(path: &Path) -> Result<Option<Finding>, DecodeError> {
    let Some(code) = settings_problem(path) else {
        return Ok(None);
    };
    finding(
        "settings.unreadable",
        Severity::Error,
        "Usage Limits can't read its settings file, so automatic saved resets stay off until it's fixed. Correct the file shown, or set the values again in Settings in Alfonso Desktop.",
        vec![
            config_path(path)?,
            Evidence::new("code", EvidenceValue::Code(code.into()))?,
        ],
    )
    .map(Some)
}

fn check_legacy(path: &Path) -> Result<Option<Finding>, DecodeError> {
    if fs::symlink_metadata(path).is_err() {
        return Ok(None);
    }
    finding(
        "settings.legacy_file",
        Severity::Info,
        "An old Usage Limits settings file, ck-quota.jsonc, is still here. Usage Limits no longer reads it, so you can delete it once its values are in Settings.",
        vec![config_path(path)?],
    )
    .map(Some)
}

fn finding(
    id: &str,
    severity: Severity,
    summary: &str,
    evidence: Vec<Evidence>,
) -> Result<Finding, DecodeError> {
    Finding::new(
        FindingId::new(id)?,
        severity,
        summary,
        evidence,
        Fix::none(false),
    )
}

fn config_path(path: &Path) -> Result<Evidence, DecodeError> {
    let text = path.to_string_lossy();
    // Path evidence in a doctor finding is limited to 4096 UTF-8 bytes.
    let text = if text.len() <= 4096 {
        text.into_owned()
    } else {
        PathBuf::from("cortexkit")
            .join(path.file_name().unwrap_or_default())
            .to_string_lossy()
            .into_owned()
    };
    Evidence::new(
        "path",
        EvidenceValue::Path {
            category: PathCategory::Config,
            path: text,
        },
    )
}

fn is_jsonc(text: &str) -> bool {
    // Schema problems are reported by the daemon; diagnose syntax only here.
    subc_jsonc::jsonc_to_json(text)
        .is_ok_and(|json| serde_json::from_str::<UniqueKeys>(&json).is_ok())
}

/// Any JSON in which no key stands twice in one object.
///
/// The daemon refuses a file with a repeated key and goes on with the settings
/// that it approved before. Somebody who adds a second line to switch automatic
/// resets off, and leaves the first one, must not end up with them on.
struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Self)
    }
}

impl<'de> Visitor<'de> for UniqueKeys {
    type Value = Self;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("JSON without repeated keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut seen = std::collections::HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(A::Error::custom("a key stands twice"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Self, A::Error> {
        while items.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }
}

fn read_config(path: &Path) -> io::Result<Option<String>> {
    const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
    let require_regular = |meta: &Metadata| {
        if meta.is_file() && !is_link(meta) && meta.len() <= MAX_CONFIG_BYTES {
            Ok(())
        } else {
            Err(io::Error::from(io::ErrorKind::InvalidData))
        }
    };
    match fs::symlink_metadata(path) {
        Ok(meta) => require_regular(&meta)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut options = OpenOptions::new();
    options.read(true);
    // The path can change after the metadata check; do not follow a replaced
    // file or wait for a FIFO writer.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    require_regular(&file.metadata()?)?;
    let mut text = String::new();
    if file.take(MAX_CONFIG_BYTES + 1).read_to_string(&mut text)? as u64 > MAX_CONFIG_BYTES {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(Some(text))
}

fn is_link(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}
