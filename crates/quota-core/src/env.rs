//! Small helpers shared across providers.
//!
//! `first_env` resolves a credential from a priority-ordered list of env var
//! names (the `api-key-env` archetype: a provider accepts several env var
//! aliases, first non-empty wins). `epoch_to_iso8601` converts epoch seconds to
//! the RFC 3339 / ISO 8601 UTC string the consumer's `Date.parse` expects.

use chrono::{TimeZone, Utc};
use std::path::PathBuf;

/// The current user's home directory.
///
/// Every provider that reads a credential from disk starts here, so this is the
/// one place the platform difference is expressed. Unix publishes `$HOME`;
/// Windows normally does not, and a bare `HOME` read there returns `None` for
/// every provider at once -- which this module reports as a host where nothing
/// is configured. That failure is silent and looks exactly like the truth on a
/// machine where the user has genuinely logged into nothing, so it is worth
/// resolving centrally rather than at nine call sites.
///
/// Unix uses `HOME`; Windows prefers `USERPROFILE` to shell-specific `HOME`,
/// matching the Node CLIs whose credential stores we read. The shared resolver
/// refuses relative homes rather than reading credentials under the working directory.
///
/// Note this resolves OUR home directory, not where another tool keeps its
/// files. Several third-party CLIs this module reads from are Node programs
/// that build POSIX-shaped paths under the home directory on every platform, so
/// their locations are `home_dir().join(".config/...")` even on Windows --
/// following the host convention there instead would look correct and find
/// nothing.
pub fn home_dir() -> Option<PathBuf> {
    home_dir_from(non_empty)
}

/// The resolution order, over an arbitrary environment.
///
/// Split from [`home_dir`] so tests supply their own environment. Mutating the
/// process environment races other provider tests and can redirect real-file reads.
pub(crate) fn home_dir_from(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    cortexkit_paths::with_env(&LookupEnv(lookup)).home().ok()
}

pub(crate) struct LookupEnv<F>(pub(crate) F);

impl<F: Fn(&str) -> Option<std::ffi::OsString>> cortexkit_paths::EnvSource for LookupEnv<F> {
    fn var_os(&self, key: &str) -> Option<std::ffi::OsString> {
        (self.0)(key)
    }
}

/// Read an environment variable, treating an empty value as absent.
///
/// An empty `HOME` is not a home directory, and letting it through would build
/// paths relative to the process's current directory rather than failing.
fn non_empty(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

/// The first env var in `names` that holds a value, as [`first_env_from`] reads it.
pub fn first_env(names: &[&str]) -> Option<String> {
    first_env_from(names, |key| std::env::var_os(key))
}

/// Resolve the first value over an arbitrary environment.
///
/// Spaces around a value and one pair of quotes around it are not part of it. A shell
/// removes such quotes, but an env file or a service definition can pass them on, and a
/// provider would refuse the key sent with them. A variable with nothing else in it
/// counts as not set, so the next name is read.
pub(crate) fn first_env_from(
    names: &[&str],
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<String> {
    for name in names {
        if let Some(value) = lookup(name) {
            if let Some(value) = crate::text::strip_wrapping_quotes(&value.to_string_lossy()) {
                return Some(value);
            }
        }
    }
    None
}

/// Convert epoch seconds to an RFC 3339 / ISO 8601 UTC string (`...Z`).
///
/// Returns `None` for an out-of-range timestamp so a provider drops the window
/// rather than emit a malformed `resetsAt`.
/// Read a local credential file, describing a failure by the file's NAME rather
/// than its path.
///
/// Credential files live under the account's home directory, and a read failure
/// becomes the `error` string of a degraded entry, which is published to other
/// processes. Interpolating the path would put the operating-system username in
/// that string.
///
/// Nothing is lost by omitting it: `std::io::Error` does not name the path it
/// failed on (a missing file reports only `No such file or directory (os error
/// 2)`), so the path in these messages was contributed entirely by the caller's
/// own formatting.
///
/// Callers pass a `description` instead of the path, which is why this exists as
/// a helper rather than as a rule to remember: the unsafe version cannot be
/// written through it.
pub fn read_credential_file(
    path: &std::path::Path,
    description: &str,
    program: crate::causes::Program,
) -> Result<Vec<u8>, crate::provider::FetchError> {
    use crate::{
        causes::{FileLegacy, KnownCause},
        local_file::ReadError,
        provider::FetchError,
    };
    crate::local_file::read(path).map_err(|error| match error {
        ReadError::Missing(error) => {
            FetchError::NoSession(format!("reading {description}: {error}"))
        }
        ReadError::Io(error) => FetchError::known(
            format!("reading {description}: {error}"),
            KnownCause::LocalFileUnreadable(program, FileLegacy::Unusable),
        ),
        ReadError::Refused(reason) => FetchError::known(
            format!("reading {description}: {reason}"),
            KnownCause::unreadable_file(program),
        ),
    })
}

/// Render an epoch second as an RFC 3339 string for the wire.
///
/// Uses an explicit format rather than `to_rfc3339`, and that is the reason it
/// is safe to key on: `to_rfc3339` chooses precision from the VALUE, so a whole
/// second prints with no fractional part, nanoseconds ending in three zeros
/// print six digits, and everything else prints nine. One instant then has
/// several valid spellings and string equality stops meaning instant equality.
///
/// An explicit format cannot vary that way. Anything formatting a timestamp for
/// the wire should use either this or `rfc3339_canonical`, never the default.
///
/// Zero and negative values are `None`. Servers send them for "nothing is
/// scheduled", and publishing them would state a reset in 1970.
pub fn epoch_to_iso8601(epoch_secs: i64) -> Option<String> {
    if epoch_secs <= 0 {
        return None;
    }
    match Utc.timestamp_opt(epoch_secs, 0) {
        chrono::LocalResult::Single(dt) => Some(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_env_picks_first_non_empty() {
        let values = |name: &str| match name {
            "QUOTA_TEST_A" => Some(std::ffi::OsString::from("")),
            "QUOTA_TEST_B" => Some(std::ffi::OsString::from("  bee  ")),
            "QUOTA_TEST_C" => Some(std::ffi::OsString::from("see")),
            _ => None,
        };
        assert_eq!(
            first_env_from(&["QUOTA_TEST_A", "QUOTA_TEST_B", "QUOTA_TEST_C"], values).as_deref(),
            Some("bee")
        );
    }

    #[test]
    fn a_value_loses_one_pair_of_wrapping_quotes() {
        for (raw, expected) in [
            ("sk-fixture", "sk-fixture"),
            (r#""sk-fixture""#, "sk-fixture"),
            ("'sk-fixture'", "sk-fixture"),
            (r#"  "sk-fixture"  "#, "sk-fixture"),
            (r#"" sk-fixture ""#, "sk-fixture"),
            (r#"""sk-fixture"""#, r#""sk-fixture""#),
            // A quote without its partner belongs to the value.
            (r#""sk-fixture"#, r#""sk-fixture"#),
            (r#"sk-fixture""#, r#"sk-fixture""#),
            (r#""sk-fixture'"#, r#""sk-fixture'"#),
            // Nothing is left, so the next name is read.
            (r#""""#, "second"),
            ("''", "second"),
            (r#"" ""#, "second"),
            ("   ", "second"),
        ] {
            let lookup = |name: &str| match name {
                "QUOTA_TEST_A" => Some(std::ffi::OsString::from(raw)),
                "QUOTA_TEST_B" => Some(std::ffi::OsString::from("second")),
                _ => None,
            };
            assert_eq!(
                first_env_from(&["QUOTA_TEST_A", "QUOTA_TEST_B"], lookup).as_deref(),
                Some(expected),
                "{raw}"
            );
        }
    }

    #[test]
    fn first_env_none_when_all_absent() {
        assert_eq!(
            first_env_from(&["QUOTA_TEST_DEFINITELY_UNSET_XYZ"], |_| None),
            None
        );
    }

    /// A missing credential file and an unreadable one are different states,
    /// and only the second is worth anyone's attention. Both used to report as
    /// absent, which filed a real problem under "nothing to fix".
    #[test]
    fn an_unreadable_credential_file_is_not_reported_as_an_absent_one() {
        let dir = std::env::temp_dir().join(format!(
            "qta-credfile-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");

        let absent = read_credential_file(
            &dir.join("nothing-here.json"),
            "test creds",
            crate::causes::Program::Codex,
        )
        .expect_err("a missing file must fail");
        assert_eq!(absent.error_class(), "credential_absent");

        let refused = read_credential_file(&dir, "test creds", crate::causes::Program::Codex)
            .expect_err("reading a directory as a file must fail");
        assert_eq!(refused.error_class(), "local_source_unavailable");

        // An embedded NUL yields an ordinary I/O error on Unix and Windows.
        let unusable = read_credential_file(
            &dir.join("invalid\0name.json"),
            "test creds",
            crate::causes::Program::Codex,
        )
        .expect_err("invalid path must fail");
        assert_eq!(unusable.error_class(), "credential_unusable");

        // Not vacuous: both still describe the failure, so this cannot pass by
        // returning an empty or identical message.
        assert!(absent.to_string().contains("test creds"));
        assert!(refused.to_string().contains("test creds"));
        assert!(unusable.to_string().contains("test creds"));

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A fake environment, so the Windows branches run on every platform.
    fn env_of<'a>(
        pairs: &'a [(&'a str, &'a str)],
    ) -> impl Fn(&str) -> Option<std::ffi::OsString> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(key, value)| *key == name && !value.is_empty())
                .map(|(_, value)| std::ffi::OsString::from(*value))
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn home_wins_over_the_windows_variables() {
        let resolved = home_dir_from(env_of(&[
            ("HOME", "/Users/someone"),
            ("USERPROFILE", r"C:\Users\someone"),
            ("HOMEDRIVE", "C:"),
            ("HOMEPATH", r"\Users\someone"),
        ]));
        assert_eq!(resolved, Some(PathBuf::from("/Users/someone")));
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_home_bytes_match_the_old_injected_lookup() {
        let home = std::env::temp_dir().join("home with spaces");
        let env = |key: &str| match key {
            "HOME" => Some(home.clone().into_os_string()),
            "USERPROFILE" => Some(std::ffi::OsString::from("ignored-profile")),
            _ => None,
        };
        let old = env("HOME").map(PathBuf::from);
        assert_eq!(
            home_dir_from(env).map(PathBuf::into_os_string),
            old.map(PathBuf::into_os_string)
        );
    }

    #[cfg(windows)]
    #[test]
    fn native_profile_wins_over_shell_home() {
        let env = env_of(&[
            ("HOME", r"C:\shell-home"),
            ("USERPROFILE", r"C:\Users\someone"),
        ]);
        assert_eq!(home_dir_from(env), Some(PathBuf::from(r"C:\Users\someone")));
    }

    /// The ordinary Windows case: no `HOME`, so `USERPROFILE` answers.
    ///
    /// Without this branch every credential path on Windows resolves to `None`
    /// at once, and the module reports a host where nothing is configured --
    /// indistinguishable from the truth on a machine nobody has logged in on.
    #[cfg(windows)]
    #[test]
    fn userprofile_answers_when_home_is_absent() {
        let resolved = home_dir_from(env_of(&[
            ("USERPROFILE", r"C:\Users\someone"),
            ("HOMEDRIVE", "C:"),
            ("HOMEPATH", r"\Users\other"),
        ]));
        assert_eq!(resolved, Some(PathBuf::from(r"C:\Users\someone")));
    }

    /// The domain-joined fallback, and it needs BOTH halves.
    ///
    /// A drive with no path, or a path with no drive, does not name a directory:
    /// joining a relative credential path to either produces a location that
    /// resolves against the process's current directory instead of failing.
    #[cfg(windows)]
    #[test]
    fn homedrive_and_homepath_answer_only_together() {
        assert_eq!(
            home_dir_from(env_of(&[
                ("HOMEDRIVE", "C:"),
                ("HOMEPATH", r"\Users\someone")
            ])),
            Some(PathBuf::from(r"C:\Users\someone"))
        );
        assert_eq!(home_dir_from(env_of(&[("HOMEDRIVE", "C:")])), None);
        assert_eq!(
            home_dir_from(env_of(&[("HOMEPATH", r"\Users\someone")])),
            None
        );
    }

    /// An empty value is not a home directory.
    ///
    /// A variable set to the empty string reads as present, and joining a
    /// relative credential path to it produces a path resolved against the
    /// process's working directory instead of a failure -- so a read would land
    /// wherever the process happened to start.
    #[test]
    fn an_empty_value_is_treated_as_absent() {
        let resolved = home_dir_from(env_of(&[
            ("HOME", ""),
            ("USERPROFILE", r"C:\Users\someone"),
        ]));
        assert_eq!(
            resolved,
            if cfg!(windows) {
                Some(PathBuf::from(r"C:\Users\someone"))
            } else {
                None
            }
        );

        assert_eq!(home_dir_from(env_of(&[("HOME", "")])), None);
    }

    #[test]
    fn epoch_converts_to_utc_iso8601() {
        // 1782135879 is the epoch-seconds value for 2026-06-22T13:44:39Z.
        assert_eq!(
            epoch_to_iso8601(1782135879).as_deref(),
            Some("2026-06-22T13:44:39Z")
        );
    }

    #[test]
    fn an_epoch_at_or_below_zero_is_no_date() {
        // -62135596800 is 0001-01-01T00:00:00Z, the zero date of Go and Swift.
        for epoch in [0, -1, -62_135_596_800, i64::MIN] {
            assert_eq!(epoch_to_iso8601(epoch), None, "{epoch}");
        }
        assert_eq!(epoch_to_iso8601(1).as_deref(), Some("1970-01-01T00:00:01Z"));
    }

    /// A failed credential read is published to consumers, so it must describe
    /// the file without naming where it lives: the path runs through the
    /// account's home directory.
    #[test]
    fn a_failed_credential_read_names_the_file_and_not_its_path() {
        let path = std::path::Path::new("nonexistent-home-dir/alice/.gemini/oauth_creds.json");
        let error = read_credential_file(
            path,
            "gemini oauth_creds.json",
            crate::causes::Program::Codex,
        )
        .expect_err("a path that cannot exist must fail to read");

        let published = error.to_string();
        assert!(
            !published.contains("alice") && !published.contains("nonexistent-home-dir"),
            "the path reached the wire: {published}"
        );
        // Not vacuous: the message must still identify the file and carry the
        // reason, so this cannot pass by returning something empty or generic.
        assert!(published.contains("gemini oauth_creds.json"), "{published}");

        // The reason is compared against what this platform actually says rather
        // than against a fixed string. Every operating system words a missing
        // file differently, so asserting one wording tests the host it was
        // written on and fails everywhere else -- while asserting nothing about
        // the reason would let an empty or generic message pass.
        let os_wording = std::fs::read_to_string(path)
            .expect_err("the same read must fail the same way")
            .to_string();
        assert!(published.contains(&os_wording), "{published}");
    }
}
