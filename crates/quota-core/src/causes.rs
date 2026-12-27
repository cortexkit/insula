//! Structured facts for readers. Legacy error classes still drive insula.

use crate::credential_source::VaultGetError;
use crate::provider::{CredentialHandle, FetchAttempt, FetchError};
use chrono::{DateTime, Utc};
pub use cortexkit_causes::Started;
use cortexkit_causes::{Cause, CauseDefinition, CauseList, Causes, Value, ValueSpec, ValueType};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Program {
    Codex,
    OpenCode,
    Muse,
    Cursor,
    JetBrains,
    Antigravity,
    Grok,
}

impl Program {
    fn id(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Muse => "muse",
            Self::Cursor => "cursor",
            Self::JetBrains => "jetbrains",
            Self::Antigravity => "antigravity",
            Self::Grok => "grok",
        }
    }
}

macro_rules! field_type {
    (provider) => { String };
    (program) => { Program };
    (time) => { u64 };
    (time_opt) => { Option<u64> };
    (name_opt) => { Option<&'static str> };
    (quote_opt) => { Option<String> };
}

macro_rules! field_spec {
    ($name:expr, provider) => {
        ValueSpec::thing($name, "provider")
    };
    ($name:expr, program) => {
        ValueSpec::thing($name, "program")
    };
    ($name:expr, time) => {
        ValueSpec::new($name, ValueType::Time)
    };
    ($name:expr, time_opt) => {
        ValueSpec::new($name, ValueType::Time).optional()
    };
    ($name:expr, name_opt) => {
        ValueSpec::new($name, ValueType::Name).optional()
    };
    ($name:expr, quote_opt) => {
        ValueSpec::new($name, ValueType::Quote).optional()
    };
}

macro_rules! field_value {
    ($value:expr, provider) => {
        Some(Value::thing($value.as_str()))
    };
    ($value:expr, program) => {
        Some(Value::thing($value.id()))
    };
    ($value:expr, time) => {
        Some(Value::time(*$value))
    };
    ($value:expr, time_opt) => {
        $value.map(Value::time)
    };
    ($value:expr, name_opt) => {
        $value.map(Value::name)
    };
    ($value:expr, quote_opt) => {
        $value.as_deref().map(Value::quote)
    };
}

#[cfg(test)]
macro_rules! example_value {
    (provider) => {
        "codex".to_owned()
    };
    (program) => {
        Program::Codex
    };
    (time) => {
        20
    };
    (time_opt) => {
        Some(20)
    };
    (name_opt) => {
        Some("SYNTHETIC_SETTING")
    };
    (quote_opt) => {
        Some("synthetic refusal".to_owned())
    };
}

macro_rules! catalog {
    ($($variant:ident $({$($field:ident : $kind:ident),+ $(,)?})? => $code:literal, $group:literal, $about:literal;)+) => {
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub enum UsageCause {
            $($variant $({$($field: field_type!($kind)),+})?,)+
        }

        impl UsageCause {
            pub fn code(&self) -> &'static str {
                match self { $(Self::$variant $({$($field: _),+})? => $code,)+ }
            }

            pub fn group(&self) -> &'static str {
                match self { $(Self::$variant $({$($field: _),+})? => $group,)+ }
            }

            pub fn entry(&self) -> Cause {
                let entry = Cause::new(self.code(), self.group());
                match self {
                    $(Self::$variant $({$($field),+})? => {
                        $($(let entry = match field_value!($field, $kind) {
                            Some(value) => entry.with_value(stringify!($field), value),
                            None => entry,
                        };)+)?
                        entry
                    })+
                }
            }
        }

        pub fn list() -> CauseList {
            CauseList::new("insula")$(.with_cause({
                let definition = CauseDefinition::new($code, $group, $about);
                $($(let definition = definition.with_value(field_spec!(stringify!($field), $kind));)+)?
                definition
            }))+
        }

        #[cfg(test)]
        fn examples() -> Vec<UsageCause> {
            vec![$(UsageCause::$variant $({$($field: example_value!($kind)),+})?,)+]
        }
    };
}

catalog! {
    AccountGone => "account_gone", "not_found",
        "The chosen account isn't there any more. The person chooses another one.";
    AddressNotAllowed { provider: provider } => "address_not_allowed", "settings",
        "The address in the settings can't be used, for example without https. The person corrects it.";
    AnswerNotUnderstood { provider: provider } => "answer_not_understood", "update",
        "The provider answered in a form that this version doesn't know. A newer version may help.";
    FailedInside => "failed_inside", "defect",
        "A part of Usage Limits failed inside, so its figures can't be trusted. The CortexKit service restarts it by itself.";
    InternalFault => "internal_fault", "defect",
        "Usage Limits failed inside while it read this account. It tries again by itself.";
    KeyLacksRight { provider: provider } => "key_lacks_right", "permission",
        "The key works but isn't allowed to read limits. The person gives it that right at the provider or stores another key.";
    KeyRefused { provider: provider } => "key_refused", "sign_in",
        "The provider refuses the stored key. The person stores a new one.";
    KeyUnreadable { provider: provider } => "key_unreadable", "sign_in",
        "What is stored under this key's name isn't a key. The person stores the key again.";
    KindNeeded => "kind_needed", "input",
        "The account has several kinds of saved resets, and the request didn't say which. The person chooses one.";
    LocalFileUnreadable { program: program } => "local_file_unreadable", "disk",
        "The file in which another program keeps its sign-in can't be read. Signing in again there usually writes it anew.";
    LocalLoginEnded { provider: provider, program: program } => "local_login_ended", "sign_in",
        "The sign-in that another program keeps on the computer has ended. The person signs in again in that program.";
    NeedsOwner { provider: provider } => "needs_owner", "permission",
        "The account is a member of an organization and may not see its billing. An owner can allow it.";
    NoLimits { provider: provider } => "no_limits", "other",
        "The provider answered and states no limits for this account, for example without a plan. Nothing to do.";
    NoRecentReading { program: program } => "no_recent_reading", "wait",
        "The figures come from a program on the computer, and there are none, or only old ones. They return when the program is used again.";
    NoResetLeft { provider: provider } => "no_reset_left", "limit",
        "The account has no saved reset that can be used. Nothing was used.";
    NotFromHere => "not_from_here", "permission",
        "Only Alfonso, on the computer or on a phone, may use saved resets by hand.";
    NotSetUp { provider: provider } => "not_set_up", "not_found",
        "No sign-in or key of this provider is stored. The person stores one if they want its limits.";
    OldSettingsFile => "old_settings_file", "settings",
        "A settings file from an old version is still there. It isn't read any more, and the person can delete it.";
    PaymentMethodMissing { provider: provider } => "payment_method_missing", "provider",
        "The provider wants a payment method before it states limits. The person adds one at the provider.";
    PersonNeeded => "person_needed", "input",
        "Several people share this workspace, and the request didn't say whose reset to use. The person chooses one.";
    ProgramNotRunning { program: program } => "program_not_running", "wait",
        "The figures come from a program that isn't running. They return when it is started.";
    ProviderAsksToWait { provider: provider, until: time_opt } => "provider_asks_to_wait", "wait",
        "The provider refuses more questions for a while. Usage Limits asks again by itself.";
    ProviderHasAFault { provider: provider } => "provider_has_a_fault", "provider",
        "The provider answered with a fault of its own. Usage Limits asks again by itself.";
    ProviderUnreachable { provider: provider } => "provider_unreachable", "connection",
        "The provider didn't answer. Usage Limits asks again by itself.";
    ReadingsStopped { since: time } => "readings_stopped", "defect",
        "No limits have been read for a long time, although accounts are there. Restarting the module helps.";
    Refused { provider: provider } => "refused", "provider",
        "The provider answers but refuses to show the limits of this account, without saying that the sign-in is wrong. Nothing is known that helps.";
    ResetAnswerMissing { provider: provider } => "reset_answer_missing", "connection",
        "The request to use a saved reset was sent, and no answer came that says what happened. It may have been used. The person looks at the account first.";
    ResetNotOnPlan { provider: provider } => "reset_not_on_plan", "provider",
        "The provider doesn't allow a saved reset with this account's plan. Nothing was used, and trying again doesn't change that.";
    ResetNotRecorded { provider: provider } => "reset_not_recorded", "disk",
        "The provider used the saved reset, but Usage Limits couldn't write that down. The account has its new limits. A second request could use another reset.";
    ResetRefused { provider: provider, said: quote_opt } => "reset_refused", "provider",
        "The provider refused to use the saved reset. Nothing was used.";
    ResetUsedRecently { provider: provider, until: time_opt } => "reset_used_recently", "wait",
        "A saved reset of this account was used a short time ago, and a second one has to wait. Nothing was used now.";
    ResetsHeldBack => "resets_held_back", "settings",
        "A setting can't be read, so no saved reset is used by itself. The person corrects the setting.";
    SettingsIncomplete { provider: provider, setting: name_opt } => "settings_incomplete", "settings",
        "A setting that this provider needs is missing. The person adds it.";
    SignInEnded { provider: provider } => "sign_in_ended", "sign_in",
        "The provider or the vault says that this sign-in has ended. The person signs in again.";
    VaultLocked => "vault_locked", "vault_locked",
        "The Credential Vault is locked, so sign-ins and keys can't be read. The person unlocks it.";
    VaultNoAccess => "vault_no_access", "permission",
        "The Credential Vault gives Usage Limits no sign-in and no key. The person opens its permissions.";
    VaultRefused { provider: provider } => "vault_refused", "sign_in",
        "The Credential Vault doesn't hand out this sign-in or key, and asking again won't change that. The person stores it again.";
    VaultSilent => "vault_silent", "wait",
        "The Credential Vault doesn't answer. Usage Limits asks again by itself.";
    WebLoginEnded { provider: provider } => "web_login_ended", "sign_in",
        "The stored web session (cookies) is no longer accepted. The person signs in on the website and stores the session again.";
    WorkspaceClosed { provider: provider } => "workspace_closed", "sign_in",
        "The provider has closed this workspace. The person removes its sign-in.";
}

impl UsageCause {
    pub fn to_wire(&self, started: Option<Started>) -> Causes {
        let entry = self.entry();
        let entry = match started {
            Some(started) => entry.with_started(started),
            None => entry,
        };
        Causes::new(vec![entry]).expect("one cause is a valid list")
    }
}

/// Old error shapes, independent of the facts a reader can explain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Legacy {
    Unusable,
    Unauthorized,
    LocalUnavailable,
    Upstream,
}

impl Legacy {
    pub(crate) fn class(self) -> &'static str {
        match self {
            Self::Unusable => "credential_unusable",
            Self::Unauthorized => "credential_rejected",
            Self::LocalUnavailable => "local_source_unavailable",
            Self::Upstream => "upstream_failed",
        }
    }

    pub(crate) fn prefix(self) -> &'static str {
        match self {
            Self::Unusable => "credential unusable",
            Self::Unauthorized => "unauthorized",
            Self::LocalUnavailable => "local source unavailable",
            Self::Upstream => "upstream error",
        }
    }
}

/// Where the same explanation used to travel under two different classes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LoginLegacy {
    Unusable,
    Unauthorized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FileLegacy {
    Unavailable,
    Unusable,
}

impl From<LoginLegacy> for Legacy {
    fn from(value: LoginLegacy) -> Self {
        match value {
            LoginLegacy::Unusable => Self::Unusable,
            LoginLegacy::Unauthorized => Self::Unauthorized,
        }
    }
}

/// Specific findings an adapter can establish itself. The provider id is added
/// at publication, where the registry knows which adapter made the finding.
#[derive(Clone, Debug)]
pub(crate) enum KnownCause {
    AddressNotAllowed,
    KeyLacksRight,
    KeyRefused,
    KeyUnreadable,
    LocalFileUnreadable(Program, FileLegacy),
    LocalLoginEnded(Program, LoginLegacy),
    NeedsOwner,
    NoRecentReading(Program),
    PaymentMethodMissing,
    ProgramNotRunning(Program),
    ProviderAsksToWait(Option<u64>),
    Refused,
    SettingsIncomplete(Option<&'static str>),
    SignInEnded,
    WebLoginEnded(LoginLegacy),
    WorkspaceClosed,
}

impl KnownCause {
    pub(crate) fn legacy(&self) -> Legacy {
        match *self {
            Self::AddressNotAllowed
            | Self::KeyLacksRight
            | Self::KeyUnreadable
            | Self::NeedsOwner
            | Self::PaymentMethodMissing
            | Self::SettingsIncomplete(_)
            | Self::WorkspaceClosed => Legacy::Unusable,
            Self::KeyRefused | Self::SignInEnded => Legacy::Unauthorized,
            Self::LocalFileUnreadable(_, FileLegacy::Unusable) => Legacy::Unusable,
            Self::LocalFileUnreadable(_, FileLegacy::Unavailable)
            | Self::NoRecentReading(_)
            | Self::ProgramNotRunning(_) => Legacy::LocalUnavailable,
            Self::ProviderAsksToWait(_) | Self::Refused => Legacy::Upstream,
            Self::LocalLoginEnded(_, class) | Self::WebLoginEnded(class) => class.into(),
        }
    }

    fn cause(&self, provider: String) -> UsageCause {
        match *self {
            Self::AddressNotAllowed => UsageCause::AddressNotAllowed { provider },
            Self::KeyLacksRight => UsageCause::KeyLacksRight { provider },
            Self::KeyRefused => UsageCause::KeyRefused { provider },
            Self::KeyUnreadable => UsageCause::KeyUnreadable { provider },
            Self::LocalFileUnreadable(program, _) => UsageCause::LocalFileUnreadable { program },
            Self::LocalLoginEnded(program, _) => UsageCause::LocalLoginEnded { provider, program },
            Self::NeedsOwner => UsageCause::NeedsOwner { provider },
            Self::NoRecentReading(program) => UsageCause::NoRecentReading { program },
            Self::PaymentMethodMissing => UsageCause::PaymentMethodMissing { provider },
            Self::ProgramNotRunning(program) => UsageCause::ProgramNotRunning { program },
            Self::ProviderAsksToWait(until) => UsageCause::ProviderAsksToWait { provider, until },
            Self::Refused => UsageCause::Refused { provider },
            Self::SettingsIncomplete(setting) => {
                UsageCause::SettingsIncomplete { provider, setting }
            }
            Self::SignInEnded => UsageCause::SignInEnded { provider },
            Self::WebLoginEnded(_) => UsageCause::WebLoginEnded { provider },
            Self::WorkspaceClosed => UsageCause::WorkspaceClosed { provider },
        }
    }

    pub(crate) fn unreadable_file(program: Program) -> Self {
        Self::LocalFileUnreadable(program, FileLegacy::Unavailable)
    }
}

#[derive(Clone, Debug)]
pub struct Known {
    pub(crate) cause: KnownCause,
    pub(crate) detail: String,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum CredentialKind {
    Key,
    SignIn,
    Web,
    Local(Program),
}

impl Program {
    pub(crate) fn for_provider(provider: &str) -> Option<Self> {
        match provider {
            "codex" => Some(Self::Codex),
            "opencode" | "opencodego" => Some(Self::OpenCode),
            "muse" => Some(Self::Muse),
            "cursor" => Some(Self::Cursor),
            "jetbrains" => Some(Self::JetBrains),
            "antigravity" => Some(Self::Antigravity),
            "grok" => Some(Self::OpenCode),
            _ => None,
        }
    }
}

impl CredentialKind {
    /// What a person stored in the vault under this handle's id.
    pub(crate) fn of_vault_record(handle: &CredentialHandle) -> Self {
        let id = handle.vault_credential_id().unwrap_or_default();
        let is = |kind| {
            id.split_once(':').is_some_and(|(prefix, _)| prefix == kind)
                || handle.vault_credential_type() == Some(kind)
        };
        // OpenAI's platform key family holds the key of a browser session.
        if id == "apikey:openai-session" || id.starts_with("apikey:openai-session:") {
            Self::Web
        } else if is("apikey") {
            Self::Key
        } else if is("cookie") {
            Self::Web
        } else {
            Self::SignIn
        }
    }

    fn for_fetch(provider: &str, handle: &CredentialHandle, source: Option<&str>) -> Self {
        if handle.is_vault() {
            Self::of_vault_record(handle)
        } else if source == Some("cookie") || provider == "opencode" {
            Self::Web
        } else if matches!(source, Some("api" | "env"))
            || (provider == "opencodego" && handle.stable_id() != "opencode-cli")
        {
            Self::Key
        } else if let Some(program) = Program::for_provider(provider) {
            Self::Local(program)
        } else if source == Some("oauth") {
            Self::SignIn
        } else {
            Self::Key
        }
    }

    fn rejected(self, provider: String) -> UsageCause {
        match self {
            Self::Key => UsageCause::KeyRefused { provider },
            Self::SignIn => UsageCause::SignInEnded { provider },
            Self::Web => UsageCause::WebLoginEnded { provider },
            Self::Local(program) => UsageCause::LocalLoginEnded { provider, program },
        }
    }

    fn unusable(self, provider: String) -> UsageCause {
        match self {
            Self::Key | Self::Web => UsageCause::KeyUnreadable { provider },
            Self::SignIn | Self::Local(_) => UsageCause::SignInEnded { provider },
        }
    }
}

pub fn unix_millis(time: DateTime<Utc>) -> Option<u64> {
    u64::try_from(time.timestamp_millis())
        .ok()
        .filter(|&time| time <= cortexkit_causes::MAX_SAFE_INTEGER)
}

fn wait_until(delay: Duration) -> Option<u64> {
    unix_millis(Utc::now().checked_add_signed(chrono::Duration::from_std(delay).ok()?)?)
}

/// Interpret an attempt for readers without feeding any of these facts back
/// into scheduling, identity or fallback decisions.
pub(crate) fn for_attempt(
    provider_id: &str,
    handle: &CredentialHandle,
    attempt: &FetchAttempt,
    vault_failure: Option<VaultGetError>,
    prior_deadline: Option<Instant>,
    completed: Instant,
) -> Option<Causes> {
    let error = attempt.usage.as_ref().err()?;
    let provider = provider_id.to_owned();
    let kind = attempt.credential_kind.unwrap_or_else(|| {
        CredentialKind::for_fetch(provider_id, handle, attempt.source.as_deref())
    });
    let known = match error {
        FetchError::Known(known) if !matches!(known.cause, KnownCause::ProviderAsksToWait(None) if attempt.rate_limited.is_some()) => {
            Some(known)
        }
        _ => None,
    };
    let cause = if let Some(known) = known {
        known.cause.cause(provider)
    } else if let Some(vault) = attempt.vault_failure.or(vault_failure) {
        match vault {
            VaultGetError::Locked => UsageCause::VaultLocked,
            VaultGetError::Transient | VaultGetError::Unreachable | VaultGetError::Unavailable => {
                UsageCause::VaultSilent
            }
            VaultGetError::AuthRequired => kind.rejected(provider),
            VaultGetError::EmptyPayload | VaultGetError::Corrupt => match kind {
                CredentialKind::Key => UsageCause::KeyUnreadable { provider },
                _ => UsageCause::SignInEnded { provider },
            },
            VaultGetError::Permanent | VaultGetError::FailClosed => {
                UsageCause::VaultRefused { provider }
            }
            VaultGetError::NotFound => UsageCause::NotSetUp { provider },
        }
    } else if attempt.rate_limited.is_some()
        || matches!(error, FetchError::ProviderStatus(429, _))
        || attempt.retry_after.is_some()
    {
        let delay = attempt.retry_after.or_else(|| {
            u64::try_from(attempt.rate_limited?.retry_after_secs?)
                .ok()
                .map(Duration::from_secs)
                .filter(|&delay| delay <= crate::refresh::RETRY_AFTER_SANITY_LIMIT)
        });
        UsageCause::ProviderAsksToWait {
            provider,
            until: delay.and_then(wait_until),
        }
    } else if let Some(wait) = prior_deadline
        .and_then(|until| until.checked_duration_since(completed))
        .filter(|delay| !delay.is_zero())
    {
        UsageCause::ProviderAsksToWait {
            provider,
            until: wait_until(wait),
        }
    } else {
        match error {
            FetchError::NoSession(_) => UsageCause::NotSetUp { provider },
            FetchError::ProviderStatus(403, _) => match kind {
                CredentialKind::Key => UsageCause::KeyLacksRight { provider },
                _ => UsageCause::Refused { provider },
            },
            // The common HTTP helper preserves the historical Unauthorized
            // variant for both statuses. Its 403 prefix is generated locally.
            FetchError::Unauthorized(detail) if detail.starts_with("HTTP 403") => match kind {
                CredentialKind::Key => UsageCause::KeyLacksRight { provider },
                _ => UsageCause::Refused { provider },
            },
            FetchError::Unauthorized(_) | FetchError::ProviderStatus(401, _) => {
                kind.rejected(provider)
            }
            FetchError::CredentialUnusable(_) => kind.unusable(provider),
            FetchError::Unreachable(_) => UsageCause::ProviderUnreachable { provider },
            FetchError::Upstream(_) | FetchError::ProviderStatus(..) => {
                UsageCause::ProviderHasAFault { provider }
            }
            FetchError::Decode(_) => UsageCause::AnswerNotUnderstood { provider },
            FetchError::NoQuotaReported(_) => UsageCause::NoLimits { provider },
            FetchError::Internal(_) => UsageCause::InternalFault,
            FetchError::LocalSourceUnavailable(_) | FetchError::UpstreamAction(_) => return None,
            FetchError::Known(_) => {
                unreachable!("known failures and HTTP waits were handled above")
            }
        }
    };
    Some(cause.to_wire(None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_deposit_asks_for_what_the_person_stored() {
        for (id, code) in [
            ("apikey:openai-session:work", "web_login_ended"),
            ("apikey:openai", "key_refused"),
            ("apikey:deepseek:work", "key_refused"),
            ("cookie:ollama.com:work", "web_login_ended"),
            ("oauth:anthropic", "sign_in_ended"),
        ] {
            let kind = id.split(':').next().unwrap();
            let handle = CredentialHandle::scoped(id, kind);
            let cause = CredentialKind::for_fetch("fixture", &handle, Some("vault"))
                .rejected("fixture".into());
            assert_eq!(cause.code(), code, "{id}");
        }
    }

    #[test]
    fn cause_catalog_matches_the_committed_list_and_contract() {
        let bytes = include_str!("../../quota-module/causes-insula.json");
        let committed = CauseList::parse(bytes).unwrap();
        let actual = list();
        assert!(cortexkit_causes::compatible(&committed, &actual).is_empty());
        assert_eq!(actual.to_json(), bytes);

        let samples = examples();
        assert_eq!(samples.len(), committed.causes.len());
        for (sample, expected) in samples.iter().zip(&committed.causes) {
            let wire = sample.to_wire(None);
            wire.check().unwrap();
            assert_eq!(wire[0].code, expected.code);
            committed.allows(&wire[0]).unwrap();
        }

        // Git on Windows checks the document out with CRLF.
        let docs = include_str!("../../../docs/consumer-contract.md").replace("\r\n", "\n");
        let rows: Vec<_> = docs
            .split("| Code | Group | Values |\n")
            .nth(1)
            .unwrap()
            .lines()
            .skip(1)
            .take_while(|line| line.starts_with('|'))
            .map(|line| {
                let mut cells = line.split('|').skip(1);
                (
                    cells.next().unwrap().trim().trim_matches('`'),
                    cells.next().unwrap().trim().trim_matches('`'),
                    cells.next().unwrap().trim().to_owned(),
                )
            })
            .collect();
        let listed: Vec<_> = committed
            .causes
            .iter()
            .map(|cause| {
                let values = if cause.values.is_empty() {
                    "—".to_owned()
                } else {
                    let mut values: Vec<_> = cause.values.iter().collect();
                    // The explanation reads provider before program; the list
                    // uses canonical value-name ordering instead.
                    values.sort_by_key(|value| (value.name != "provider", value.name.as_str()));
                    values
                        .into_iter()
                        .map(|value| {
                            format!(
                                "`{}`{}",
                                value.name,
                                if value.optional { " (optional)" } else { "" }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                (cause.code.as_str(), cause.group.as_str(), values)
            })
            .collect();
        assert_eq!(rows, listed);
    }
}
