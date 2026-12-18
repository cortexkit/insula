//! Adopt the old quota file without replacing anything at the new location.

use std::{
    fs,
    io::{self, Write},
    path::Path,
};

use quota_core::LOG_TAG;

use crate::parse_quota_config;

pub(super) fn legacy_path(path: &Path) -> std::path::PathBuf {
    path.with_file_name("ck-quota.jsonc")
}

pub(super) fn migrate(path: &Path) -> io::Result<()> {
    let old = legacy_path(path);
    if path == old || !exists(&old)? {
        return Ok(());
    }
    if exists(path)? {
        eprintln!("{LOG_TAG} both quota settings files exist; leaving both unchanged");
        return Ok(());
    }

    let archived = old.with_extension("jsonc.migrated");
    if exists(&archived)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "a quota settings migration backup already exists",
        ));
    }
    let bytes = fs::read(&old)?;
    if !std::str::from_utf8(&bytes).is_ok_and(|text| parse_quota_config(text).is_ok()) {
        eprintln!(
            "{LOG_TAG} legacy quota settings are invalid; preserving their bytes for correction"
        );
    }

    let dir = path
        .parent()
        .expect("quota settings file has a parent directory");
    let mut temporary = tempfile::NamedTempFile::new_in(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    temporary.write_all(&bytes)?;
    temporary.as_file().sync_all()?;
    // The operator or daemon may have created the new file while we prepared
    // the copy. The old file stays in place unless our copy was installed.
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    fs::rename(old, archived)
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}
