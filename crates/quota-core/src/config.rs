//! Configuration for quota providers, reloaded while the module runs.
//!
//! The wire module owns the file path and the JSONC parser. This crate defines
//! the plain, subc-independent configuration, the [`LiveQuotaConfig`] handle that
//! every consumer reads at the moment it decides, and the [`ConfigReloader`]
//! that keeps the handle in step with the file.
//!
//! A reload changes behaviour with no restart: the Codex provider reads
//! `codex.auto_use_resets` from the handle on every tick, so once the reloader
//! has applied an edit that sets it to 0, no later tick redeems, and once it
//! applies one that sets it back, later ticks may. The Claude provider reads
//! `claude.auto_use_resets` the same way after each poll. A file the reloader cannot
//! read or parse suspends automatic resets, which spend real credit. Other
//! settings keep their last good values. A missing file applies all defaults.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer};

use crate::saved_resets::settings::{SavedResetChoice, SavedResetPolicy, SavedResetTimes};
use crate::saved_resets::SavedResetUse;
use crate::LOG_TAG;

/// Longest useful reset-expiry threshold: banked credits expire after 30 days.
pub const MAX_AUTO_USE_RESETS_SECS: u64 = 30 * 24 * 60 * 60;

/// Configuration for all providers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct QuotaConfig {
    pub codex: CodexConfig,
    pub claude: ClaudeConfig,
    pub muse: MuseConfig,
    pub litellm: LiteLLMConfig,
    /// The times of the shared rule for saved resets, for every provider whose
    /// own `saved_resets` is set.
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

/// Codex banked-reset policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct CodexConfig {
    /// Seconds before credit expiry at which a used window may consume a reset.
    /// Zero disables both mutation and relaxed reporting.
    #[serde(default, deserialize_with = "deserialize_auto_use_resets")]
    pub auto_use_resets: u64,
    /// Minimum time before a walled account's natural reset for it to redeem
    /// despite a sibling with room. Zero disables this exception.
    pub redeem_on_account_wall_min_reset_secs: AccountWallMinResetSecs,
    /// When insula uses a saved reset by itself. Once it's set, the two older
    /// settings above are ignored.
    pub saved_resets: SavedResetChoice,
}

impl CodexConfig {
    /// Whether the older settings use saved resets and relax the reading.
    pub fn is_enabled(&self) -> bool {
        self.auto_use_resets > 0 && self.saved_resets.is_absent()
    }

    /// Whether any setting, old or new, lets insula use a reset by itself.
    fn uses_resets_by_itself(&self) -> bool {
        self.is_enabled() || self.saved_resets.uses_resets_by_itself()
    }

    pub fn account_wall_min_reset_secs(&self) -> u64 {
        self.redeem_on_account_wall_min_reset_secs.0.unwrap_or(0)
    }
}

/// Claude saved-reset policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ClaudeConfig {
    /// Seconds before a saved reset ends at which it may be used. Zero is off.
    #[serde(default, deserialize_with = "deserialize_whole_auto_use_resets")]
    pub auto_use_resets: u64,
    /// When insula uses a saved reset by itself. Once it's set,
    /// `auto_use_resets` is ignored.
    pub saved_resets: SavedResetChoice,
}

impl ClaudeConfig {
    /// Whether the older setting uses saved resets.
    pub fn is_enabled(&self) -> bool {
        self.older_limit_secs() > 0
    }

    /// Whether any setting, old or new, lets insula use a reset by itself.
    fn uses_resets_by_itself(&self) -> bool {
        self.is_enabled() || self.saved_resets.uses_resets_by_itself()
    }

    /// `auto_use_resets` while it applies, else 0, which is off.
    pub(crate) fn older_limit_secs(&self) -> u64 {
        if self.saved_resets.is_absent() {
            self.auto_use_resets
        } else {
            0
        }
    }

    /// What a config log line adds after the Codex value. Empty while the
    /// setting is and stays off, so those lines keep the text that other tools
    /// read.
    fn log_suffix(&self, previous: &Self) -> String {
        let (now, before) = (self.auto_use_resets, previous.auto_use_resets);
        let armed = armed_word(self.is_enabled());
        if now != before {
            format!("; claude.auto_use_resets {before} -> {now} ({armed})")
        } else if now > 0 {
            format!("; claude.auto_use_resets {now}s ({armed})")
        } else {
            String::new()
        }
    }
}

/// Keeps an invalid field distinguishable from an explicit zero for reload
/// diagnostics. Both are off; neither can authorize a redemption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountWallMinResetSecs(Option<u64>);

impl Default for AccountWallMinResetSecs {
    fn default() -> Self {
        Self(Some(0))
    }
}

impl<'de> Deserialize<'de> for AccountWallMinResetSecs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(Self(value.as_u64()))
    }
}

/// What a log line adds about `saved_resets`. Empty while no provider has it, so
/// those lines keep the text that other tools read.
fn saved_resets_suffix(now: &QuotaConfig, before: &QuotaConfig) -> String {
    let mut suffix = String::new();
    for (provider, now, before) in [
        ("codex", now.codex.saved_resets, before.codex.saved_resets),
        (
            "claude",
            now.claude.saved_resets,
            before.claude.saved_resets,
        ),
    ] {
        if now != before {
            let (before, now) = (before.word(), now.word());
            suffix.push_str(&format!("; {provider}.saved_resets {before} -> {now}"));
        } else if !now.is_absent() {
            suffix.push_str(&format!("; {provider}.saved_resets {}", now.word()));
        }
    }
    suffix
}

/// Why a part of `config` can't be used, although the file can.
fn unusable_fields(config: &QuotaConfig) -> Option<String> {
    let mut errors = Vec::new();
    if config
        .codex
        .redeem_on_account_wall_min_reset_secs
        .0
        .is_none()
    {
        errors.push(format!(
            "{ACCOUNT_WALL_SETTING} must be a nonnegative integer; using 0 (off)"
        ));
    }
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

const ACCOUNT_WALL_SETTING: &str = "codex.redeem_on_account_wall_min_reset_secs";

fn deserialize_auto_use_resets<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    let seconds = value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|seconds| seconds.is_finite() && *seconds > 0.0)
            .map(|seconds| seconds as u64)
    });
    Ok(seconds.unwrap_or_default().min(MAX_AUTO_USE_RESETS_SECS))
}

/// Whole non-negative seconds, or off. Unlike the Codex setting a fraction is
/// not cut to a whole number: a value that is not understood spends nothing.
fn deserialize_whole_auto_use_resets<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(value
        .as_u64()
        .unwrap_or_default()
        .min(MAX_AUTO_USE_RESETS_SECS))
}

/// "armed" or "disarmed", the word every config log line uses for a
/// reset policy, so an operator can grep one term for both directions.
fn armed_word(enabled: bool) -> &'static str {
    if enabled {
        "armed"
    } else {
        "disarmed"
    }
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
/// that decision. Built from a plain [`QuotaConfig`] or [`CodexConfig`] when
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
                self.apply(config, Utc::now(), None);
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

    /// The Codex reset policy in force right now.
    pub fn codex(&self) -> CodexConfig {
        self.status().config.codex
    }

    /// The Claude saved-reset policy in force right now.
    pub fn claude(&self) -> ClaudeConfig {
        self.status().config.claude
    }

    /// Who decides about `provider`'s saved resets right now, and how. Read it
    /// at the moment of deciding.
    pub(crate) fn saved_reset_policy(&self, provider: &str) -> SavedResetPolicy {
        let status = self.status();
        let choice = match provider {
            crate::codex::PROVIDER_NAME => status.config.codex.saved_resets,
            crate::anthropic::PROVIDER_NAME => status.config.claude.saved_resets,
            _ => SavedResetChoice::Unknown,
        };
        SavedResetPolicy::new(choice, status.config.saved_resets)
    }

    /// When insula uses `provider`'s saved resets by itself, as published. The
    /// older settings count as `before_expiry` when they are on.
    pub fn saved_reset_use(&self, provider: &str) -> SavedResetUse {
        match self.saved_reset_policy(provider) {
            SavedResetPolicy::Rule(rule) => rule.choice,
            SavedResetPolicy::OlderSettings if self.older_reset_settings_on(provider) => {
                SavedResetUse::BeforeExpiry
            }
            SavedResetPolicy::OlderSettings => SavedResetUse::ByHand,
        }
    }

    fn older_reset_settings_on(&self, provider: &str) -> bool {
        match provider {
            crate::codex::PROVIDER_NAME => self.codex().is_enabled(),
            crate::anthropic::PROVIDER_NAME => self.claude().is_enabled(),
            _ => false,
        }
    }

    /// The older settings of `provider` that are written and have no effect,
    /// because `saved_resets` is set.
    pub(crate) fn ignored_reset_settings(&self, provider: &str) -> Vec<&'static str> {
        if self.saved_reset_policy(provider) == SavedResetPolicy::OlderSettings {
            return Vec::new();
        }
        let status = self.status();
        let (codex, claude) = (&status.config.codex, &status.config.claude);
        let written = match provider {
            crate::codex::PROVIDER_NAME => vec![
                (codex.auto_use_resets, "codex.auto_use_resets"),
                (codex.account_wall_min_reset_secs(), ACCOUNT_WALL_SETTING),
            ],
            _ => vec![(claude.auto_use_resets, "claude.auto_use_resets")],
        };
        let written = written.into_iter().filter(|(secs, _)| *secs > 0);
        written.map(|(_, name)| name).collect()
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
                config.codex.uses_resets_by_itself() || config.claude.uses_resets_by_itself()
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
    /// Returns the Claude policy this turned off.
    fn record_error(&self, reason: &str) -> ClaudeConfig {
        let mut held = self.write();
        let status = &mut held.delivered;
        status.last_error = Some(reason.to_string());
        switch_resets_off(&mut status.config)
    }
}

/// Automatic use needs settings that can be read. Returns the Claude policy
/// that this turned off.
fn switch_resets_off(config: &mut QuotaConfig) -> ClaudeConfig {
    config.codex = CodexConfig::default();
    std::mem::take(&mut config.claude)
}

impl From<QuotaConfig> for LiveQuotaConfig {
    fn from(config: QuotaConfig) -> Self {
        Self::new(config)
    }
}

impl From<CodexConfig> for LiveQuotaConfig {
    fn from(codex: CodexConfig) -> Self {
        Self::new(QuotaConfig {
            codex,
            ..QuotaConfig::default()
        })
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
        let next = config.codex.clone();
        let claude = config.claude.clone();
        let error = unusable_fields(&config);
        let times_changed = config.saved_resets != self.live.status().config.saved_resets;
        let replaced = self.live.apply(config.clone(), Utc::now(), error.clone());
        let saved_resets = saved_resets_suffix(&config, &config);
        let claude_change = claude.log_suffix(&replaced.claude)
            + &saved_resets_suffix(&config, &replaced)
            + if times_changed {
                "; saved_resets times changed"
            } else {
                ""
            };
        let previous = replaced.codex;
        let recovered = std::mem::take(&mut self.reported_failure);
        let path = self.path.display();
        if let Some(error) = error {
            return Some(format!(
                "{LOG_TAG} warning: config {path}: {error}{claude_change}"
            ));
        }
        let wall_min = next.account_wall_min_reset_secs();
        let wall_value = if wall_min > 0 {
            format!("; {ACCOUNT_WALL_SETTING} {wall_min}s")
        } else {
            String::new()
        };
        let value = format!(
            "codex.auto_use_resets {}s ({}){wall_value}{}",
            next.auto_use_resets,
            armed_word(next.is_enabled()),
            // The whole policy in force, not a change to it.
            claude.log_suffix(&claude) + &saved_resets
        );
        if first {
            let origin = if missing {
                format!("config {path} absent; defaults apply")
            } else {
                format!("config loaded from {path}")
            };
            return Some(format!(
                "{LOG_TAG} {origin}: {value}; edits apply without a restart; \
                 arm one host per account"
            ));
        }
        if (previous != next || replaced.claude != claude || times_changed) && !recovered {
            let previous_wall_min = previous.account_wall_min_reset_secs();
            let wall_change = if previous_wall_min != wall_min {
                format!("; {ACCOUNT_WALL_SETTING} {previous_wall_min} -> {wall_min}")
            } else {
                String::new()
            };
            let removed = if missing {
                format!(" ({path} removed; defaults apply)")
            } else {
                String::new()
            };
            return Some(format!(
                "{LOG_TAG} config reloaded: codex.auto_use_resets {} -> {} ({}){wall_change}{claude_change}{removed}",
                previous.auto_use_resets,
                next.auto_use_resets,
                armed_word(next.is_enabled())
            ));
        }
        if missing {
            Some(format!(
                "{LOG_TAG} config {path} removed; defaults already in force: {value}"
            ))
        } else if recovered {
            Some(format!("{LOG_TAG} config {path} readable again: {value}"))
        } else {
            None
        }
    }

    fn keep_last_good(&mut self, reason: String, first: bool) -> Option<String> {
        let before = self.live.status().config;
        let turned_off = self.live.record_error(&reason);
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
             settings from {what}; codex.auto_use_resets 0s (disarmed){}{}",
            self.path.display(),
            ClaudeConfig::default().log_suffix(&turned_off),
            saved_resets_suffix(&self.live.status().config, &before)
        );
        self.reported_failure = true;
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> QuotaConfig {
        serde_json::from_str(input).unwrap()
    }

    #[test]
    fn auto_use_resets_validates_and_clamps_without_rejecting_the_file() {
        assert_eq!(
            parse(r#"{"codex":{"auto_use_resets":86400}}"#)
                .codex
                .auto_use_resets,
            86_400
        );
        assert_eq!(
            parse(r#"{"codex":{"auto_use_resets":-1}}"#)
                .codex
                .auto_use_resets,
            0
        );
        assert_eq!(
            parse(r#"{"codex":{"auto_use_resets":"soon"}}"#)
                .codex
                .auto_use_resets,
            0
        );
        // Compared against a literal rather than against the constant. Asserting
        // the clamped value equals `MAX_AUTO_USE_RESETS_SECS` is satisfied by
        // any ceiling at all -- both sides move together, so the test proves
        // clamping happens and never that it happens at a useful size. A ceiling
        // raised past a credit's 30-day lifetime would arm the feature
        // permanently: every credit is always "about to expire", so one is spent
        // on the first tick that finds any.
        assert_eq!(
            parse(r#"{"codex":{"auto_use_resets":999999999}}"#)
                .codex
                .auto_use_resets,
            2_592_000,
            "a config value above the ceiling must clamp to 30 days"
        );
        assert_eq!(
            parse(r#"{"codex":{"auto_use_resets":1e30}}"#)
                .codex
                .auto_use_resets,
            2_592_000,
            "a float beyond u64 range must clamp to 30 days, not wrap"
        );
    }

    #[test]
    fn absent_and_unknown_fields_keep_the_feature_off() {
        assert_eq!(parse("{}").codex, CodexConfig::default());
        assert_eq!(
            parse(r#"{"unknown":true,"codex":{"future_option":1}}"#).codex,
            CodexConfig::default()
        );
    }

    /// Banked resets must default to disabled (0 seconds).
    ///
    /// Comparing against `CodexConfig::default()` alone only asserts agreement;
    /// if the default is raised above zero, both sides move together and the
    /// test passes while the feature arms unconditionally on every unconfigured
    /// account -- spending real user credit without opt-in.
    #[test]
    fn codex_banked_resets_default_to_disabled_and_zero_seconds() {
        assert_eq!(CodexConfig::default().auto_use_resets, 0);
        assert!(!CodexConfig::default().is_enabled());

        let empty = parse("{}");
        assert_eq!(empty.codex.auto_use_resets, 0);
        assert!(!empty.codex.is_enabled());

        let explicit_empty = parse(r#"{"codex":{}}"#);
        assert_eq!(explicit_empty.codex.auto_use_resets, 0);
        assert!(!explicit_empty.codex.is_enabled());
    }

    // ---- live reload ----

    use std::sync::atomic::{AtomicUsize, Ordering};

    const ARMED_3600: &str = r#"{"codex":{"auto_use_resets":3600}}"#;
    const ARMED_ACCOUNT_WALL: &str =
        r#"{"codex":{"auto_use_resets":3600,"redeem_on_account_wall_min_reset_secs":86400}}"#;

    #[test]
    fn account_wall_policy_defaults_to_zero_without_capping_valid_values() {
        for text in [
            "{}",
            ARMED_3600,
            r#"{"codex":{"redeem_on_account_wall_min_reset_secs":0}}"#,
        ] {
            assert_eq!(parse(text).codex.account_wall_min_reset_secs(), 0);
        }
        let text = r#"{"codex":{"redeem_on_account_wall_min_reset_secs":18446744073709551615}}"#;
        assert_eq!(parse(text).codex.account_wall_min_reset_secs(), u64::MAX);
    }

    #[test]
    fn account_wall_policy_reports_invalid_values_without_disarming_automation() {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-quota-config", "invalid-wall-min");
        let path = temp.path().join("ck-quota.jsonc");
        std::fs::write(&path, ARMED_ACCOUNT_WALL).unwrap();
        let (mut reloader, _) = counting_reloader(&path);
        reloader.check();
        assert_eq!(
            reloader.live().codex().account_wall_min_reset_secs(),
            86_400
        );

        for invalid in ["1.5", "-1"] {
            std::fs::write(&path, ARMED_ACCOUNT_WALL.replace("86400", invalid)).unwrap();
            let line = reloader.check().expect("invalid threshold must be logged");
            assert!(line.contains(ACCOUNT_WALL_SETTING), "{line}");
            let status = reloader.live().status();
            assert_eq!(
                status.config.codex.account_wall_min_reset_secs(),
                0,
                "{invalid}"
            );
            assert_eq!(status.config.codex.auto_use_resets, 3600, "{invalid}");
            assert!(status
                .last_error
                .unwrap()
                .contains("must be a nonnegative integer"));
        }
        std::fs::write(&path, ARMED_ACCOUNT_WALL).unwrap();
        reloader.check();
        assert_eq!(reloader.live().status().last_error, None);
        assert_eq!(
            reloader.live().codex().account_wall_min_reset_secs(),
            86_400
        );
    }

    #[test]
    fn account_wall_policy_disarms_on_unreadable_or_malformed_config() {
        for unreadable in [false, true] {
            let temp =
                crate::tests::ResetTempDir::with_prefix("ck-quota-config", "unusable-wall-min");
            let path = temp.path().join("ck-quota.jsonc");
            std::fs::write(&path, ARMED_ACCOUNT_WALL).unwrap();
            let (mut reloader, _) = counting_reloader(&path);
            reloader.check();
            assert_eq!(
                reloader.live().codex().account_wall_min_reset_secs(),
                86_400
            );
            assert_eq!(reloader.live().codex().auto_use_resets, 3600);

            if unreadable {
                std::fs::remove_file(&path).unwrap();
                std::fs::create_dir(&path).unwrap();
            } else {
                std::fs::write(&path, "{").unwrap();
            }
            reloader.check();
            let status = reloader.live().status();
            assert_eq!(status.config.codex.account_wall_min_reset_secs(), 0);
            assert_eq!(status.config.codex.auto_use_resets, 0);
            assert!(status.last_error.unwrap().contains(if unreadable {
                "read failed"
            } else {
                "parse failed"
            }));
        }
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
        assert_eq!(reloader.live().codex().auto_use_resets, 3600);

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
                "keeping other settings from last good config; codex.auto_use_resets 0s (disarmed)"
            ),
            "the log line must say what stays in force: {line}"
        );
        assert_eq!(
            reloader.live().codex().auto_use_resets,
            0,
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
        assert_eq!(reloader.live().codex().auto_use_resets, 3600);
        assert_eq!(reloader.live().status().last_error, None);
    }

    #[test]
    fn external_audit_failed_reload_suspends_automatic_resets() {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-quota-config", "reload-failure");
        let path = temp.path().join("ck-quota.jsonc");
        std::fs::write(&path, ARMED_3600).unwrap();
        let (mut reloader, _) = counting_reloader(&path);
        reloader.check();
        assert!(reloader.live().codex().is_enabled());

        std::fs::write(&path, r#"{"codex":{"auto_use_resets":0"#).unwrap();
        reloader.check();
        drop(temp);
        assert!(reloader.live().status().last_error.is_some());
        assert!(
            !reloader.live().codex().is_enabled(),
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
        std::fs::write(&path, ARMED_3600).unwrap();
        let (mut reloader, _) = counting_reloader(&path);
        reloader.check();
        assert!(reloader.live().codex().is_enabled());

        std::fs::remove_file(&path).unwrap();
        let line = reloader.check().expect("the removal must be logged");
        assert!(
            line.contains("codex.auto_use_resets 3600 -> 0 (disarmed)") && line.contains("removed"),
            "{line}"
        );
        assert_eq!(reloader.live().codex(), CodexConfig::default());
        assert!(!reloader.live().codex().is_enabled());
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
        std::fs::write(&path, ARMED_3600).unwrap();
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
        std::fs::write(&path, r#"{"codex":{"auto_use_resets":7200}}"#).unwrap();
        assert!(reloader.check().is_some());
        assert_eq!(parses.load(Ordering::SeqCst), 2);
        assert_eq!(reloader.live().codex().auto_use_resets, 7200);
    }

    const CLAUDE_ARMED: &str = r#"{"claude":{"auto_use_resets":86400}}"#;

    #[test]
    fn claude_resets_setting_takes_whole_non_negative_seconds_only() {
        for (value, seconds) in [
            ("86400", 86_400),
            ("0", 0),
            ("-1", 0),
            ("\"soon\"", 0),
            ("null", 0),
            ("90.5", 0),
            ("1e30", 0),
            ("999999999", 2_592_000),
        ] {
            let config = parse(&format!(r#"{{"claude":{{"auto_use_resets":{value}}}}}"#));
            assert_eq!(config.claude.auto_use_resets, seconds, "{value}");
            assert_eq!(config.codex, CodexConfig::default(), "{value}");
        }
        assert_eq!(parse("{}").claude.auto_use_resets, 0);
        assert_eq!(parse(r#"{"claude":{}}"#).claude.auto_use_resets, 0);
        assert_eq!(parse(ARMED_3600).claude.auto_use_resets, 0);
    }

    #[test]
    fn claude_resets_setting_is_in_the_load_and_reload_lines_when_set_or_changed() {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-quota-config", "claude-lines");
        let path = temp.path().join("ck-quota.jsonc");
        let shown = path.display();
        let both = r#"{"codex":{"auto_use_resets":3600},"claude":{"auto_use_resets":86400}}"#;
        std::fs::write(&path, CLAUDE_ARMED).unwrap();
        let (mut reloader, _) = counting_reloader(&path);
        let mut line_after = |text: &str| {
            std::fs::write(&path, text).unwrap();
            reloader.check().unwrap_or_default()
        };
        assert_eq!(
            line_after(CLAUDE_ARMED),
            format!(
                "[insula] config loaded from {shown}: codex.auto_use_resets 0s (disarmed); \
                 claude.auto_use_resets 86400s (armed); edits apply without a restart; \
                 arm one host per account"
            )
        );
        assert_eq!(
            line_after(both),
            "[insula] config reloaded: codex.auto_use_resets 0 -> 3600 (armed); \
             claude.auto_use_resets 86400s (armed)"
        );
        assert_eq!(
            line_after(ARMED_3600),
            "[insula] config reloaded: codex.auto_use_resets 3600 -> 3600 (armed); \
             claude.auto_use_resets 86400 -> 0 (disarmed)"
        );
        // With no Claude setting before or after, the line is the old one.
        assert_eq!(
            line_after("{}"),
            "[insula] config reloaded: codex.auto_use_resets 3600 -> 0 (disarmed)"
        );
    }

    #[test]
    fn claude_resets_are_off_after_an_unusable_file_or_view() {
        let temp = crate::tests::ResetTempDir::with_prefix("ck-quota-config", "claude-unusable");
        let path = temp.path().join("ck-quota.jsonc");
        std::fs::write(&path, CLAUDE_ARMED).unwrap();
        let (mut reloader, _) = counting_reloader(&path);
        reloader.check();
        assert_eq!(reloader.live().claude().auto_use_resets, 86_400);
        std::fs::write(&path, "{").unwrap();
        let line = reloader.check().unwrap();
        assert_eq!(reloader.live().claude().auto_use_resets, 0);
        assert!(
            line.ends_with(
                "codex.auto_use_resets 0s (disarmed); claude.auto_use_resets 86400 -> 0 (disarmed)"
            ),
            "{line}"
        );

        let live = LiveQuotaConfig::daemon_managed();
        live.apply_managed(Ok(parse(CLAUDE_ARMED)));
        assert_eq!(live.claude().auto_use_resets, 86_400);
        live.apply_managed(Err("test refusal".into()));
        assert_eq!(live.claude().auto_use_resets, 0);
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
            assert!(!live.codex().is_enabled() && !live.claude().is_enabled());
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
