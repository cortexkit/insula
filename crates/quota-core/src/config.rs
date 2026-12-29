//! Configuration for quota providers, reloaded while the module runs.
//!
//! The wire module owns the file path and the JSONC parser. This crate defines
//! the plain, subc-independent configuration, the [`LiveQuotaConfig`] handle that
//! every consumer reads at the moment it decides, and the [`ConfigReloader`]
//! that keeps the handle in step with the file.
//!
//! Edits apply without a restart. A file the reloader cannot read or parse
//! suspends automatic resets, which spend real credit. Other settings keep
//! their last good values. A missing file applies all defaults.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer};

use crate::saved_resets::settings::{Rule, SavedResetChoice, SavedResetTimes};
use crate::saved_resets::SavedResetUse;
use crate::LOG_TAG;

/// Configuration for all providers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct QuotaConfig {
    pub codex: CodexConfig,
    pub claude: ClaudeConfig,
    pub muse: MuseConfig,
    pub litellm: LiteLLMConfig,
    /// The times used by the shared rule for saved resets.
    pub saved_resets: SavedResetTimes,
}

/// All LiteLLM keys on this host belong to this explicitly chosen proxy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct LiteLLMConfig {
    pub base_url: Option<String>,
}

/// The team is an explicit choice: a web session can see several subscriptions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct MuseConfig {
    pub team_id: Option<String>,
}

/// Codex saved-reset choice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodexConfig {
    pub saved_resets: SavedResetChoice,
}

/// Claude saved-reset choice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaudeConfig {
    pub saved_resets: SavedResetChoice,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct WrittenResetChoice {
    saved_resets: SavedResetChoice,
    auto_use_resets: serde_json::Value,
}

impl WrittenResetChoice {
    fn resolve(self, fallback: SavedResetUse) -> SavedResetChoice {
        if self.saved_resets == SavedResetChoice::Default
            && self
                .auto_use_resets
                .as_u64()
                .is_some_and(|number| number > 0)
        {
            SavedResetChoice::FromOldNumber(fallback)
        } else {
            self.saved_resets
        }
    }
}

impl<'de> Deserialize<'de> for CodexConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self {
            saved_resets: WrittenResetChoice::deserialize(deserializer)?
                .resolve(SavedResetUse::WhenWorkStops),
        })
    }
}

impl<'de> Deserialize<'de> for ClaudeConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self {
            saved_resets: WrittenResetChoice::deserialize(deserializer)?
                .resolve(SavedResetUse::BeforeExpiry),
        })
    }
}

fn saved_resets_summary(config: &QuotaConfig) -> String {
    [
        ("codex", config.codex.saved_resets),
        ("claude", config.claude.saved_resets),
    ]
    .map(|(provider, choice)| {
        let word = Rule::new(choice, config.saved_resets).choice.as_str();
        let source = if matches!(choice, SavedResetChoice::FromOldNumber(_)) {
            " (from the old setting)"
        } else {
            ""
        };
        format!("{provider}.saved_resets: {word}{source}")
    })
    .join("; ")
}

/// Why a part of `config` can't be used, although the file can.
fn unusable_fields(config: &QuotaConfig) -> Option<String> {
    let mut errors = Vec::new();
    for (provider, choice) in [
        ("codex", config.codex.saved_resets),
        ("claude", config.claude.saved_resets),
    ] {
        if choice == SavedResetChoice::Unknown {
            errors.push(format!(
                "{provider}.saved_resets must be one of {}; no saved reset is used by itself",
                SavedResetUse::ALL.map(SavedResetUse::as_str).join(", ")
            ));
        }
    }
    let times = &config.saved_resets;
    for (name, value) in [
        ("before_expiry_secs", times.before_expiry_secs),
        (
            "at_limit_before_expiry_secs",
            times.at_limit_before_expiry_secs,
        ),
        ("min_wait_secs", times.min_wait_secs),
    ] {
        if value.is_none() {
            errors.push(format!(
                "saved_resets.{name} must be a nonnegative integer; no saved reset is used by itself"
            ));
        }
    }
    (!errors.is_empty()).then(|| errors.join("; "))
}

/// What the live handle holds: the config in force and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveConfigStatus {
    pub config: QuotaConfig,
    pub source: ConfigSource,
    /// When a usable view or file (including a missing file) last applied.
    pub loaded_at: Option<DateTime<Utc>>,
    /// Why the latest view, file or field could not be used.
    pub last_error: Option<String>,
    /// What is wrong with the person's settings file, if automatic resets would be
    /// on and only that holds them back.
    pub held_back_by_user_file: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSource {
    File,
    Daemon,
}

/// Whether the person's own settings file can be used, or why not. A missing file
/// is in order.
pub type UserFileCheck = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// What the live handle stores: the settings as delivered, and what the last
/// check of the person's file found.
#[derive(Debug)]
struct Held {
    delivered: LiveConfigStatus,
    user_file_error: Option<String>,
}

/// The one shared copy of the configuration in force.
///
/// Cloning shares it: every clone sees a reload. A consumer must read it at
/// the moment it decides rather than keep a copy, or a reload never reaches
/// that decision. Built from a plain [`QuotaConfig`] when
/// nothing will reload it (tests, examples).
#[derive(Clone)]
pub struct LiveQuotaConfig {
    inner: Arc<RwLock<Held>>,
    user_file: Option<UserFileCheck>,
}

impl std::fmt::Debug for LiveQuotaConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LiveQuotaConfig")
            .field("inner", &self.inner)
            .field("user_file", &self.user_file.is_some())
            .finish()
    }
}

impl LiveQuotaConfig {
    pub fn new(config: QuotaConfig) -> Self {
        Self::with_source(config, ConfigSource::File)
    }

    /// Managed settings start disarmed until the daemon supplies a usable view.
    pub fn daemon_managed() -> Self {
        Self::with_source(QuotaConfig::default(), ConfigSource::Daemon)
    }

    fn with_source(config: QuotaConfig, source: ConfigSource) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Held {
                delivered: LiveConfigStatus {
                    config,
                    source,
                    loaded_at: None,
                    last_error: None,
                    held_back_by_user_file: None,
                },
                user_file_error: None,
            })),
            user_file: None,
        }
    }

    /// Switch automatic resets off while `check` fails.
    ///
    /// The daemon goes on delivering the last approved settings when somebody
    /// breaks the file by hand. That edit may have been meant to switch the
    /// resets off, so nothing is used until the file is right again.
    pub fn with_user_file(mut self, check: UserFileCheck) -> Self {
        self.user_file = Some(check);
        self.check_user_file();
        self
    }

    /// Look at the person's settings file now. Everything read from this handle
    /// afterwards goes by the result, so call it just before a reset is used.
    /// Without a file to look at it does nothing.
    pub fn check_user_file(&self) {
        let Some(check) = &self.user_file else { return };
        let error = check().err();
        let mut held = self.write();
        if held.user_file_error == error {
            return;
        }
        match &error {
            Some(error) => eprintln!(
                "{LOG_TAG} warning: {error}; no saved reset is used by itself until it's fixed"
            ),
            None => eprintln!("{LOG_TAG} the settings file can be used again"),
        }
        held.user_file_error = error;
    }

    /// Replace the managed settings and status together. A refused view is not
    /// authority to spend, so it switches automatic resets off until a usable one
    /// arrives. The other settings keep their last good values.
    pub fn apply_managed(&self, result: Result<QuotaConfig, String>) {
        match result {
            Ok(config) => {
                let before = self.apply(config.clone(), Utc::now(), None);
                for (provider, choice, previous) in [
                    (
                        "codex",
                        config.codex.saved_resets,
                        before.codex.saved_resets,
                    ),
                    (
                        "claude",
                        config.claude.saved_resets,
                        before.claude.saved_resets,
                    ),
                ] {
                    if let SavedResetChoice::FromOldNumber(choice) = choice {
                        if previous != SavedResetChoice::FromOldNumber(choice) {
                            let choice = config.saved_reset_use(provider);
                            eprintln!(
                                "{LOG_TAG} {provider}.saved_resets: {} (from the old setting)",
                                choice.as_str()
                            );
                        }
                    }
                }
            }
            Err(reason) => {
                self.record_error(&reason);
            }
        }
    }

    /// The config in force right now.
    #[cfg(test)]
    pub fn current(&self) -> QuotaConfig {
        self.status().config
    }

    /// The shared rule in force right now.
    pub(crate) fn saved_reset_rule(&self, provider: &str) -> Rule {
        let status = self.status();
        status.config.saved_reset_rule(provider)
    }

    /// When insula uses this provider's saved resets by itself.
    pub fn saved_reset_use(&self, provider: &str) -> SavedResetUse {
        self.saved_reset_rule(provider).choice
    }

    pub fn muse(&self) -> MuseConfig {
        self.read().delivered.config.muse.clone()
    }

    pub fn litellm(&self) -> LiteLLMConfig {
        self.read().delivered.config.litellm.clone()
    }

    /// The config in force, when it was loaded, and any pending load error.
    pub fn status(&self) -> LiveConfigStatus {
        let held = self.read();
        let mut status = held.delivered.clone();
        if let Some(error) = &held.user_file_error {
            let of = |config: &QuotaConfig| {
                [crate::codex::PROVIDER_NAME, crate::anthropic::PROVIDER_NAME]
                    .into_iter()
                    .any(|provider| config.saved_reset_use(provider).before_expiry())
            };
            status.held_back_by_user_file = of(&status.config).then(|| error.clone());
            switch_resets_off(&mut status.config);
            status.last_error = Some(match status.last_error {
                Some(delivered) => format!("{delivered}; {error}"),
                None => error.clone(),
            });
        }
        status
    }

    // A poisoned lock means a writer panicked while holding it. Every write
    // here is a plain field assignment that cannot panic halfway, so the
    // status is still whole: keep serving it rather than taking every
    // provider down with the panicked task.
    fn read(&self) -> std::sync::RwLockReadGuard<'_, Held> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Held> {
        self.inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Put `config` in force as loaded at `at`, returning the config it replaces.
    fn apply(&self, config: QuotaConfig, at: DateTime<Utc>, error: Option<String>) -> QuotaConfig {
        let mut held = self.write();
        let status = &mut held.delivered;
        status.loaded_at = Some(at);
        status.last_error = error;
        std::mem::replace(&mut status.config, config)
    }

    /// Settings that can't be read or fetched cannot authorize spending. Keep
    /// unrelated settings.
    fn record_error(&self, reason: &str) {
        let mut held = self.write();
        let status = &mut held.delivered;
        status.last_error = Some(reason.to_string());
        switch_resets_off(&mut status.config);
    }
}

/// Automatic use needs settings that can be read.
fn switch_resets_off(config: &mut QuotaConfig) {
    config.codex = CodexConfig::default();
    config.claude = ClaudeConfig::default();
}

impl QuotaConfig {
    fn saved_reset_rule(&self, provider: &str) -> Rule {
        let choice = match provider {
            crate::codex::PROVIDER_NAME => self.codex.saved_resets,
            crate::anthropic::PROVIDER_NAME => self.claude.saved_resets,
            _ => return Rule::OFF,
        };
        Rule::new(choice, self.saved_resets)
    }

    pub fn saved_reset_use(&self, provider: &str) -> SavedResetUse {
        self.saved_reset_rule(provider).choice
    }
}

impl From<QuotaConfig> for LiveQuotaConfig {
    fn from(config: QuotaConfig) -> Self {
        Self::new(config)
    }
}

/// A settings file that a test can break and repair with the flag.
#[cfg(test)]
pub(crate) fn breakable_file() -> (Arc<std::sync::atomic::AtomicBool>, UserFileCheck) {
    let broken = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let file = Arc::clone(&broken);
    let check = move || {
        if file.load(std::sync::atomic::Ordering::SeqCst) {
            Err("the settings file is broken".to_string())
        } else {
            Ok(())
        }
    };
    (broken, Arc::new(check))
}

/// Turns the config file's text into a config, or says why it cannot.
pub type ConfigParser = Box<dyn Fn(&str) -> Result<QuotaConfig, String> + Send>;

/// The file facts compared between checks to decide whether to read it again.
///
/// The file's bytes, not its length and modification time. Windows doesn't
/// reliably advance a file's modification time on a quick rewrite, so a
/// same-length edit such as `3600` to `7200` could go unnoticed and leave a
/// stale setting live. The file is a few hundred bytes read once per check, so
/// comparing its contents costs nothing, and only a real change is parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FileStamp {
    Missing,
    Present(Vec<u8>),
    /// The file could not be read for a reason other than absence (a
    /// permission error, say).
    Unreadable(String),
}

fn stamp_of(path: &Path) -> FileStamp {
    match std::fs::read(path) {
        Ok(bytes) => FileStamp::Present(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => FileStamp::Missing,
        Err(error) => FileStamp::Unreadable(format!("read failed: {error}")),
    }
}

/// What one look at the file found.
enum FileRead {
    /// No file: the documented default, so the defaults apply.
    Missing,
    Loaded(QuotaConfig),
    /// The file could not be statted, read or parsed.
    Failed(String),
}

/// Keeps a [`LiveQuotaConfig`] in step with the config file.
///
/// Polled rather than watched: a check reads the small file, and it is parsed
/// again only when its bytes changed. Each change of
/// state produces exactly one log line, returned from [`Self::check`].
///
/// A failure disables automatic spending without resetting unrelated settings.
/// A missing file is the documented "no overrides" state and applies all defaults.
pub struct ConfigReloader {
    path: PathBuf,
    parse: ConfigParser,
    live: LiveQuotaConfig,
    /// The file as last examined. `None` before the first check.
    seen: Option<FileStamp>,
    /// Whether an ongoing failure has been logged, until the file recovers.
    reported_failure: bool,
}

impl ConfigReloader {
    pub fn new(path: PathBuf, parse: ConfigParser, live: LiveQuotaConfig) -> Self {
        Self {
            path,
            parse,
            live,
            seen: None,
            reported_failure: false,
        }
    }

    #[cfg(test)]
    fn live(&self) -> &LiveQuotaConfig {
        &self.live
    }

    /// Look at the file once and bring the live config in step with it.
    ///
    /// Returns the line to log when something changed: the config itself, or
    /// whether the file can be used. `None` when the file is as it was at the
    /// last check (it is then not read at all), or when it was rewritten with
    /// the same settings.
    pub fn check(&mut self) -> Option<String> {
        let stamp = stamp_of(&self.path);
        if self.seen.as_ref() == Some(&stamp) {
            return None;
        }
        let first = self.seen.is_none();
        // Recorded before reading so a file that stays broken is not read and
        // reported again on every check. A file still being written when it is
        // read changes its stamp once the write lands, so it is read again then.
        self.seen = Some(stamp.clone());
        let read = match stamp {
            FileStamp::Missing => FileRead::Missing,
            FileStamp::Unreadable(reason) => FileRead::Failed(reason),
            FileStamp::Present(bytes) => match std::str::from_utf8(&bytes) {
                Ok(contents) => match (self.parse)(contents) {
                    Ok(config) => FileRead::Loaded(config),
                    Err(error) => FileRead::Failed(format!("parse failed: {error}")),
                },
                Err(error) => FileRead::Failed(format!("not UTF-8: {error}")),
            },
        };
        match read {
            FileRead::Missing => self.adopt(QuotaConfig::default(), first, true),
            FileRead::Loaded(config) => self.adopt(config, first, false),
            FileRead::Failed(reason) => self.keep_last_good(reason, first),
        }
    }

    fn adopt(&mut self, config: QuotaConfig, first: bool, missing: bool) -> Option<String> {
        let error = unusable_fields(&config);
        let replaced = self.live.apply(config.clone(), Utc::now(), error.clone());
        let choices = saved_resets_summary(&config);
        let recovered = std::mem::take(&mut self.reported_failure);
        let path = self.path.display();
        if let Some(error) = error {
            return Some(format!(
                "{LOG_TAG} warning: config {path}: {error}; {choices}"
            ));
        }
        let origin = if missing && !first {
            format!("config {path} removed; defaults apply")
        } else if missing {
            format!("config {path} absent; defaults apply")
        } else if first {
            format!("config loaded from {path}")
        } else if recovered {
            format!("config {path} readable again")
        } else if config != replaced {
            format!("config {path} reloaded")
        } else {
            return None;
        };
        Some(format!("{LOG_TAG} {origin}: {choices}"))
    }

    fn keep_last_good(&mut self, reason: String, first: bool) -> Option<String> {
        self.live.record_error(&reason);
        if self.reported_failure {
            return None;
        }
        // At the first check nothing was ever loaded, so what is kept is the
        // defaults the handle started with.
        let what = if first {
            "defaults"
        } else {
            "last good config"
        };
        let line = format!(
            "{LOG_TAG} warning: config {} unreadable or malformed ({reason}); keeping other \
              settings from {what}; no saved reset is used by itself",
            self.path.display()
        );
        self.reported_failure = true;
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const AUTOMATIC_CODEX: &str = r#"{"codex":{"saved_resets":"when_work_stops"}}"#;

    fn parse(input: &str) -> QuotaConfig {
        serde_json::from_str(input).unwrap()
    }

    /// A reloader over `path` whose parser counts its calls, so a test can tell
    /// a file that was parsed again from one that was left alone.
    fn counting_reloader(path: &Path) -> (ConfigReloader, Arc<AtomicUsize>) {
        let parses = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&parses);
        let reloader = ConfigReloader::new(
            path.to_path_buf(),
            Box::new(move |text: &str| {
                counter.fetch_add(1, Ordering::SeqCst);
                serde_json::from_str(text).map_err(|error| error.to_string())
            }),
            LiveQuotaConfig::new(QuotaConfig::default()),
        );
        (reloader, parses)
    }

    /// A broken edit suspends automatic spending but preserves unrelated settings.
    #[test]
    fn an_unparseable_edit_disarms_resets_keeps_other_settings_and_logs_once() {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-quota-config", "unparseable");
        let path = temp.path().join("ck-quota.jsonc");
        let armed_with_muse =
            r#"{"codex":{"auto_use_resets":3600},"muse":{"team_id":"synthetic-team"}}"#;
        std::fs::write(&path, armed_with_muse).unwrap();
        let (mut reloader, _) = counting_reloader(&path);
        reloader.check();
        assert_eq!(
            reloader.live().saved_reset_use("codex"),
            SavedResetUse::WhenWorkStops
        );

        // A different length from the good file, so the edit is seen whatever
        // the filesystem's timestamp resolution.
        std::fs::write(&path, r#"{"codex":{"auto_use_resets":0"#).unwrap();
        let line = reloader.check().expect("a broken edit must be logged");
        assert!(
            line.contains(&path.display().to_string()) && line.contains("parse failed"),
            "the log line must name the file and the reason: {line}"
        );
        assert!(
            line.contains(
                "keeping other settings from last good config; no saved reset is used by itself"
            ),
            "the log line must say what stays in force: {line}"
        );
        assert_eq!(
            reloader.live().saved_reset_use("codex"),
            SavedResetUse::ByHand,
            "an unparseable edit must disarm automatic spending"
        );
        assert_eq!(
            reloader.live().muse().team_id.as_deref(),
            Some("synthetic-team")
        );
        assert!(reloader
            .live()
            .status()
            .last_error
            .is_some_and(|error| error.contains("parse failed")));
        assert_eq!(
            reloader.check(),
            None,
            "a file that stays broken is reported once, not on every check"
        );

        std::fs::write(&path, armed_with_muse).unwrap();
        let line = reloader.check().expect("recovery must be logged");
        assert!(line.contains("readable again"), "{line}");
        assert_eq!(
            reloader.live().saved_reset_use("codex"),
            SavedResetUse::WhenWorkStops
        );
        assert_eq!(reloader.live().status().last_error, None);
    }

    #[test]
    fn external_audit_failed_reload_suspends_automatic_resets() {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-quota-config", "reload-failure");
        let path = temp.path().join("ck-quota.jsonc");
        std::fs::write(&path, AUTOMATIC_CODEX).unwrap();
        let (mut reloader, _) = counting_reloader(&path);
        reloader.check();
        assert!(reloader.live().saved_reset_use("codex").before_expiry());

        std::fs::write(&path, r#"{"codex":{"auto_use_resets":0"#).unwrap();
        reloader.check();
        drop(temp);
        assert!(reloader.live().status().last_error.is_some());
        assert!(
            !reloader.live().saved_reset_use("codex").before_expiry(),
            "an unusable reload must suspend automatic authorization"
        );
    }

    /// A deleted file applies the defaults, which disarm resets.
    ///
    /// Unlike an unreadable file, absence is a state the file documents: no
    /// config means no overrides. Keeping the last value would leave a host
    /// spending credit after its operator removed the setting.
    #[test]
    fn deleting_the_config_file_disarms_resets() {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-quota-config", "deleted");
        let path = temp.path().join("ck-quota.jsonc");
        std::fs::write(&path, AUTOMATIC_CODEX).unwrap();
        let (mut reloader, _) = counting_reloader(&path);
        reloader.check();
        assert!(reloader.live().saved_reset_use("codex").before_expiry());

        std::fs::remove_file(&path).unwrap();
        let line = reloader.check().expect("the removal must be logged");
        assert!(
            line.contains("codex.saved_resets: by_hand") && line.contains("removed"),
            "{line}"
        );
        assert!(!reloader.live().saved_reset_use("codex").before_expiry());
        assert!(reloader.live().status().loaded_at.is_some());
    }

    /// A check that finds the file as it was does not read it again.
    ///
    /// The check runs every few seconds for the life of the process; parsing
    /// an unchanged file each time is wasted work, and would log again for a
    /// file that stays broken.
    #[test]
    fn an_unchanged_config_file_is_not_parsed_again() {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-quota-config", "unchanged");
        let path = temp.path().join("ck-quota.jsonc");
        std::fs::write(&path, AUTOMATIC_CODEX).unwrap();
        let (mut reloader, parses) = counting_reloader(&path);
        assert!(
            reloader.check().is_some(),
            "the first check logs what it loaded"
        );
        assert_eq!(parses.load(Ordering::SeqCst), 1);

        for _ in 0..3 {
            assert_eq!(reloader.check(), None);
        }
        assert_eq!(
            parses.load(Ordering::SeqCst),
            1,
            "an unchanged file must not be parsed again"
        );

        // Not vacuous: a changed file is parsed, so the count above is not
        // stuck at one for some other reason.
        std::fs::write(&path, r#"{"codex":{"saved_resets":"before_expiry"}}"#).unwrap();
        assert!(reloader.check().is_some());
        assert_eq!(parses.load(Ordering::SeqCst), 2);
        assert_eq!(
            reloader.live().saved_reset_use("codex"),
            SavedResetUse::BeforeExpiry
        );
    }

    const CLAUDE_ARMED: &str = r#"{"claude":{"auto_use_resets":86400}}"#;

    #[test]
    fn claude_resets_are_off_after_an_unusable_file_or_view() {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-quota-config", "claude-unusable");
        let path = temp.path().join("ck-quota.jsonc");
        std::fs::write(&path, CLAUDE_ARMED).unwrap();
        let (mut reloader, _) = counting_reloader(&path);
        reloader.check();
        assert_eq!(
            reloader.live().saved_reset_use("claude"),
            SavedResetUse::BeforeExpiry
        );
        std::fs::write(&path, "{").unwrap();
        let line = reloader.check().unwrap();
        assert_eq!(
            reloader.live().saved_reset_use("claude"),
            SavedResetUse::ByHand
        );
        assert!(line.ends_with("no saved reset is used by itself"), "{line}");

        let live = LiveQuotaConfig::daemon_managed();
        live.apply_managed(Ok(parse(CLAUDE_ARMED)));
        assert_eq!(live.saved_reset_use("claude"), SavedResetUse::BeforeExpiry);
        live.apply_managed(Err("test refusal".into()));
        assert_eq!(live.saved_reset_use("claude"), SavedResetUse::ByHand);
    }

    /// The settings as delivered stay in force for everything else, and come back
    /// as soon as the file can be read.
    #[test]
    fn an_unreadable_user_file_holds_every_automatic_use_back() {
        for (choice, on) in [
            (r#"{"codex":{"auto_use_resets":3600}}"#, true),
            (r#"{"claude":{"auto_use_resets":3600}}"#, true),
            (r#"{"codex":{"saved_resets":"when_work_stops"}}"#, true),
            (r#"{"claude":{"saved_resets":"before_expiry"}}"#, true),
            (r#"{"claude":{"saved_resets":"by_hand"}}"#, false),
        ] {
            let (broken, check) = breakable_file();
            let live = LiveQuotaConfig::daemon_managed().with_user_file(check);
            let uses = |live: &LiveQuotaConfig| {
                ["codex", "claude"].map(|provider| live.saved_reset_use(provider))
            };
            live.apply_managed(Ok(parse(choice)));
            let before = uses(&live);
            assert_eq!(before != [SavedResetUse::ByHand; 2], on, "{choice}");

            broken.store(true, Ordering::SeqCst);
            live.check_user_file();
            // The daemon delivers the same approved settings again.
            live.apply_managed(Ok(parse(choice)));
            assert_eq!(uses(&live), [SavedResetUse::ByHand; 2], "{choice}");
            let status = live.status();
            assert_eq!(
                status.last_error.as_deref(),
                Some("the settings file is broken")
            );
            assert_eq!(status.held_back_by_user_file.is_some(), on, "{choice}");

            broken.store(false, Ordering::SeqCst);
            live.check_user_file();
            assert_eq!(uses(&live), before, "{choice}");
            assert_eq!(live.status().last_error, None);
        }
    }

    #[test]
    fn a_failed_managed_view_switches_resets_off_and_keeps_the_other_settings() {
        let live = LiveQuotaConfig::daemon_managed();
        let good = parse(
            r#"{"codex":{"auto_use_resets":3600},"claude":{"saved_resets":"before_expiry"},
                "muse":{"team_id":"team"},"litellm":{"base_url":"https://proxy.example"}}"#,
        );
        live.apply_managed(Ok(good.clone()));
        assert_eq!(live.current(), good);

        live.apply_managed(Err("test refusal".into()));
        let kept = live.current();
        assert_eq!((kept.muse, kept.litellm), (good.muse, good.litellm));
        assert_eq!(kept.codex, CodexConfig::default());
        assert_eq!(kept.claude, ClaudeConfig::default());
        assert_eq!(live.status().last_error.as_deref(), Some("test refusal"));
    }
}
