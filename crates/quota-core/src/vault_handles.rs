//! In-memory routing for the credential snapshot installed by the refresher.
//!
//! Providers enumerate synchronously, so the scheduler performs the one async
//! scoped-list call and installs its result here before asking any provider for
//! handles. Reads never perform I/O and never clear the retained snapshot.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::credential_source::{ScopedRowState, ScopedSnapshot};
use crate::provider::{CredentialHandle, FetchError, HandlesError};

pub(crate) const SILICONFLOW_CN_COOKIE: &str = "cookie:cloud.siliconflow.cn";
pub(crate) const MIMO_CONSOLE_COOKIE: &str = "cookie:mimo.mi.com";
/// Sessions of the console MiMo moved away from. They are never read or sent,
/// only recognised so the provider can ask for a new sign-in.
pub(crate) const MIMO_RETIRED_CONSOLE_COOKIE: &str = "cookie:xiaomimimo.com";
/// The Token Plan keys of MiMo's two regions. They share the provider's one row.
const MIMO_TOKEN_PLANS: &[&str] = &[
    "apikey:xiaomi-token-plan-cn",
    "apikey:xiaomi-token-plan-sgp",
];

/// Credential-id families consumed by this module and their registry providers.
pub const CREDENTIAL_FAMILIES: &[(&str, &str)] = &[
    ("chatgpt:openai", "codex"),
    ("oauth:anthropic", "claude"),
    ("cookie:claude.ai", "claude"),
    ("cookie:platform.claude.com", "claude-console"),
    ("oauth:xai", "grok"),
    ("copilot:github", "copilot"),
    ("antigravity:google", "antigravity"),
    ("kimi-for-coding", "kimi-for-coding"),
    ("apikey:kimi-for-coding", "kimi-for-coding"),
    ("oauth:kimi", "kimi-for-coding"),
    ("apikey:kimi-code-plan-cn", "kimi-for-coding"),
    ("cookie:ampcode.com", "amp"),
    ("oauth:cursor", "cursor"),
    ("cookie:cursor.com", "cursor"),
    ("cookie:qwencloud.com", "qwen-cloud"),
    ("cookie:qoder.com", "qoder"),
    ("cookie:factory.ai", "factory"),
    ("cookie:langdock.com", "langdock"),
    ("cookie:amr-api.open-design.ai", "opendesign"),
    ("cookie:console.typesafe.ai", "typesafe"),
    // Trae CN's dashboard and API share session cookies set on the parent
    // domain `trae.cn`. The deposit is sent only to `api.trae.cn`.
    ("cookie:trae.cn", "traecn"),
    ("cookie:mimo.mi.com", "mimo"),
    // MiMo's old console host: recognised to ask for a new sign-in, never sent.
    ("cookie:xiaomimimo.com", "mimo"),
    ("apikey:xiaomi-token-plan-cn", "mimo"),
    ("apikey:xiaomi-token-plan-sgp", "mimo"),
    ("cookie:ollama.com", "ollama"),
    ("apikey:ollama-cloud", "ollama"),
    ("cookie:opencode.ai", "opencode"),
    ("cookie:opencode.ai", "opencodego"),
    // The OpenCode Go usage API's key. Routed to opencodego only: `opencode`
    // (the Zen balance) has no API-key lane.
    ("apikey:opencode-go", "opencodego"),
    ("apikey:deepseek", "deepseek"),
    // Regional models.dev names bind each key to one official origin.
    ("apikey:siliconflow", "siliconflow"),
    ("apikey:siliconflow-cn", "siliconflow-cn"),
    ("cookie:cloud.siliconflow.cn", "siliconflow-cn"),
    ("apikey:synthetic", "synthetic"),
    ("apikey:neuralwatt", "neuralwatt"),
    ("apikey:zai", "zai"),
    ("apikey:zhipu-coding-plan", "zai"),
    ("apikey:openrouter", "openrouter"),
    // Browser session keys can act on the whole organization: exact grants only,
    // never a shared category. Ordinary and Admin API keys cannot read billing.
    ("apikey:openai-session", "openai-platform"),
    // These names hold Token Plan keys. The ordinary inference key is not a
    // Token Plan credential and is not sent to the plan's endpoint.
    ("apikey:minimax-coding-plan", "minimax"),
    ("apikey:minimax-code", "minimax"),
    ("apikey:minimax-code-cn", "minimax"),
    // The Muse CLI's device-code login token (`dca:…`), deposited by hand: the
    // CLI keeps it in the macOS Keychain, which insula doesn't read.
    ("apikey:muse", "muse"),
    ("cookie:dev.meta.ai", "muse"),
    // The Vercel AI Gateway key reads the team's credit balance. A separate
    // family, not an account suffix of this one, holds the access token and
    // team id for the personal budget: the two credentials go to different
    // hosts and are read by different providers.
    ("apikey:vercel", "vercel"),
    ("apikey:vercel-ai-gateway", "vercel"),
    ("apikey:vercel-budget", "vercel-budget"),
    // A Soniox organization API key. Project keys cannot read organization
    // billing, so a project key deposited here reads as credential_rejected.
    ("apikey:soniox", "soniox"),
    // An ElevenLabs API key. Reading the subscription needs the `user_read`
    // permission on the key.
    ("apikey:elevenlabs", "elevenlabs"),
    // An abliteration.ai API key, which reads the account's USD credits.
    ("apikey:abliteration", "abliteration"),
    ("apikey:tripo", "tripo"),
    ("apikey:meshy", "meshy"),
    ("apikey:trustedrouter", "trustedrouter"),
    ("apikey:morse", "morse"),
    ("apikey:venice", "venice"),
    ("apikey:mistral", "mistral"),
    ("apikey:litellm", "litellm"),
    ("apikey:cline-pass", "clinepass"),
    // A Chatbox AI license key. Chatbox sends it as the whole Authorization
    // header, and it also authorizes AI requests, not only quota reads.
    ("apikey:chatbox", "chatbox"),
    // A Sakana AI API key, which reads the subscription windows and the
    // pay-as-you-go balance. It replaces the environment-cookie lane.
    ("apikey:sakana", "sakana"),
];

/// Credential-id families a provider reads WITHOUT enumerating a lane for them.
///
/// These families never become usage handles or slots, even when also listed
/// in [`CREDENTIAL_FAMILIES`] for provider routing. The Kimi web console session
/// only enriches
/// kimi-for-coding's usage with optional extras; it fetches no usage of its own,
/// so as a lane it would publish a second, failing row for the same account.
/// Listed so the snapshot mapping does not report these ids as unsupported.
pub const ENRICHMENT_FAMILIES: &[(&str, &str)] = &[
    ("cookie:kimi.com", "kimi-for-coding"),
    ("cookie:claude.ai", "claude"),
    ("cookie:dev.meta.ai", "muse"),
];

/// Families that a provider reads only while the listing has nothing of the
/// families named last. A deposit that is listed but can't be used still counts:
/// the lower lane could show another account in its place.
const OUTRANKED_FAMILIES: &[(&str, &str, &[&str])] = &[
    (
        "oauth:kimi",
        "kimi-for-coding",
        &["apikey:kimi-for-coding", "kimi-for-coding"],
    ),
    (
        "apikey:kimi-code-plan-cn",
        "kimi-for-coding",
        &["apikey:kimi-for-coding", "kimi-for-coding", "oauth:kimi"],
    ),
    ("apikey:zhipu-coding-plan", "zai", &["apikey:zai"]),
    (
        "apikey:minimax-code",
        "minimax",
        &["apikey:minimax-coding-plan"],
    ),
    (
        "apikey:minimax-code-cn",
        "minimax",
        &["apikey:minimax-coding-plan", "apikey:minimax-code"],
    ),
    ("apikey:vercel-ai-gateway", "vercel", &["apikey:vercel"]),
    ("cookie:cursor.com", "cursor", &["oauth:cursor"]),
    (
        SILICONFLOW_CN_COOKIE,
        "siliconflow-cn",
        &["apikey:siliconflow-cn"],
    ),
    ("cookie:ollama.com", "ollama", &["apikey:ollama-cloud"]),
    ("cookie:opencode.ai", "opencodego", &["apikey:opencode-go"]),
    (MIMO_CONSOLE_COOKIE, "mimo", MIMO_TOKEN_PLANS),
    // Someone who deposited a session of the new console, or a key, doesn't need
    // to be told that the console moved.
    (MIMO_RETIRED_CONSOLE_COOKIE, "mimo", MIMO_TOKEN_PLANS),
    (MIMO_RETIRED_CONSOLE_COOKIE, "mimo", &[MIMO_CONSOLE_COOKIE]),
];

/// Whether a different family takes precedence for this reader. The listing,
/// not the ability to fetch a key, decides which family owns the lane.
pub fn family_is_outranked(family: &str, provider: &str, present: impl Fn(&str) -> bool) -> bool {
    OUTRANKED_FAMILIES
        .iter()
        .filter(|(lower, reader, _)| *lower == family && *reader == provider)
        .flat_map(|(_, _, better)| *better)
        .copied()
        .any(present)
}

/// Several deposits of one family whose owners can't be told apart. None of
/// them is read, which is not the same as none being stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RefusedDeposits {
    pub(crate) family: &'static str,
    count: usize,
}

impl RefusedDeposits {
    /// What to tell the person. Record ids can carry a person's name, so none is
    /// in it; `ck auth list` and the health warning show them.
    pub(crate) fn error(&self) -> FetchError {
        let deposits = if self.family.starts_with("cookie:") {
            "web sign-ins"
        } else {
            "keys"
        };
        FetchError::CredentialUnusable(format!(
            "Keep one of the {} {deposits}: `ck auth list`, `ck auth logout --id <id>`",
            self.count
        ))
    }
}

/// What the vault's listing says about the people sharing one Codex workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodexWorkspacePeople {
    /// Some row of the workspace has no person yet, or the listing has no row
    /// for it: the workspace is published as one merged row with no person.
    NotKnown,
    /// Every row names its person. The distinct persons, sorted; two or more
    /// means the workspace is split into one row per person.
    Known(BTreeSet<String>),
}

impl CodexWorkspacePeople {
    /// Whether the workspace is published as more than one row.
    pub fn is_split(&self) -> bool {
        matches!(self, Self::Known(people) if people.len() > 1)
    }
}

/// The rows of the installed listing routed to the registry provider `provider`.
fn provider_rows<'a>(state: &'a LoaderState, provider: &str) -> Vec<&'a ScopedRowState> {
    let (Some(kind), Some(snapshot)) = (provider_kind(provider), state.snapshot.as_ref()) else {
        return Vec::new();
    };
    let mapped_ids: HashSet<&str> = state
        .mapped
        .for_provider(kind)
        .iter()
        .filter_map(CredentialHandle::vault_credential_id)
        .collect();
    snapshot
        .rows
        .iter()
        .filter(|row| mapped_ids.contains(row.credential_id.as_str()))
        .collect()
}

/// The rows of the installed listing routed to Codex for the workspace
/// `account_id`, compared after the same normalisation the provider applies.
fn codex_workspace_rows<'a>(state: &'a LoaderState, account_id: &str) -> Vec<&'a ScopedRowState> {
    let Some(account) = crate::codex::canonical_account_id(Some(account_id.to_string())) else {
        return Vec::new();
    };
    let Some(snapshot) = state.snapshot.as_ref() else {
        return Vec::new();
    };
    let mapped_ids: HashSet<&str> = state
        .mapped
        .for_provider(ProviderKind::Codex)
        .iter()
        .filter_map(CredentialHandle::vault_credential_id)
        .collect();
    snapshot
        .rows
        .iter()
        .filter(|row| mapped_ids.contains(row.credential_id.as_str()))
        .filter(|row| {
            crate::codex::canonical_account_id(row.account_id.clone()).as_deref()
                == Some(account.as_str())
        })
        .collect()
}

fn workspace_people(rows: &[&ScopedRowState]) -> CodexWorkspacePeople {
    if rows.is_empty() {
        return CodexWorkspacePeople::NotKnown;
    }
    let mut people = BTreeSet::new();
    for row in rows {
        // A listing supplied directly by a credential source may not have
        // passed the wire decoder. Do not put separator characters in a seat key.
        match &row.person_id {
            Some(person)
                if !person.is_empty()
                    && !person
                        .bytes()
                        .any(|b| matches!(b, b' ' | b'\t'..=b'\r' | b'=')) =>
            {
                people.insert(person.clone());
            }
            _ => return CodexWorkspacePeople::NotKnown,
        }
    }
    CodexWorkspacePeople::Known(people)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ProviderKind {
    Codex,
    Anthropic,
    ClaudeConsole,
    Grok,
    Copilot,
    Antigravity,
    KimiForCoding,
    Amp,
    Cursor,
    QwenCloud,
    Qoder,
    Factory,
    Langdock,
    OpenDesign,
    TypeSafe,
    TraeCn,
    Mimo,
    Ollama,
    OpenCode,
    OpenCodeGo,
    DeepSeek,
    SiliconFlow,
    SiliconFlowCn,
    Synthetic,
    NeuralWatt,
    Zai,
    OpenRouter,
    OpenAIPlatform,
    MiniMax,
    Muse,
    Vercel,
    VercelBudget,
    Soniox,
    Abliteration,
    Tripo,
    Meshy,
    TrustedRouter,
    Morse,
    Venice,
    Mistral,
    LiteLLM,
    ClinePass,
    Chatbox,
    Sakana,
    ElevenLabs,
}

#[derive(Clone, Default)]
struct ProviderHandleSnapshot {
    by_provider: HashMap<ProviderKind, Vec<CredentialHandle>>,
    /// The providers whose own lane is refused. A family that a provider ignores
    /// because of a better one isn't among them.
    refused: HashMap<ProviderKind, RefusedDeposits>,
    outranked: BTreeMap<(&'static str, &'static str), usize>,
}

impl ProviderHandleSnapshot {
    fn push(&mut self, provider: ProviderKind, handle: CredentialHandle) {
        self.by_provider.entry(provider).or_default().push(handle);
    }

    fn for_provider(&self, provider: ProviderKind) -> &[CredentialHandle] {
        self.by_provider
            .get(&provider)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}

/// Whether the loader's handle mapping can be read as a verdict about this host.
///
/// Two states are not enough. An empty mapping on a process that has never heard
/// from its vault means "could not look", and reading it as "no vault
/// credentials here" makes every vault-aware provider fall back to its local
/// lane -- which collapsed five labelled accounts into one unlabelled row on a
/// cold start where the vault answered `module_warming` first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VaultHandleState {
    /// This host has no vault for this module. The mapping is empty and
    /// providers use their local lanes. The default, because every build and
    /// test without a credential source constructs a loader and never installs
    /// anything into it.
    #[default]
    NoVault,
    /// A vault is wired but has not answered an enumeration yet. Provider
    /// handle reads fail, so the scheduler treats every vault-aware provider as
    /// unfinished rather than as holding no credentials.
    Awaiting,
    /// At least one authoritative snapshot has been installed.
    Answered,
}

impl VaultHandleState {
    /// Wire spelling for the health surface.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoVault => "no_vault",
            Self::Awaiting => "awaiting",
            Self::Answered => "answered",
        }
    }
}

#[derive(Clone, Default)]
struct LoaderState {
    phase: VaultHandleState,
    snapshot: Option<ScopedSnapshot>,
    mapped: ProviderHandleSnapshot,
    installed_at: Option<Instant>,
    listing_generation: u64,
    /// Since when the first answer is awaited.
    awaited_since: Option<Instant>,
    /// The first refusal since the last answer; see [`NOT_GRANTED_GRACE`].
    refused_since: Option<Instant>,
    /// Since when the service has answered only that it has no vault module.
    absent_since: Option<Instant>,
    /// See [`VaultHandleLoader::no_vault_here`].
    no_vault_here: bool,
    /// A vault has answered since the start, even if only with a refusal. Then
    /// this computer has one, also while the service doesn't know its module.
    vault_spoke: bool,
    enumeration_failure: Option<String>,
    warning: Option<String>,
}

impl LoaderState {
    /// Something other than "no such module" came back.
    fn end_absence(&mut self) {
        self.absent_since = None;
        self.no_vault_here = false;
    }

    fn vault_answered(&mut self) {
        self.vault_spoke = true;
        self.end_absence();
    }

    /// The vault answered and gives this module nothing.
    ///
    /// A vault that keeps doing so is a real answer for a loader that never
    /// heard from it: local lanes are correct. Once a grant has been seen, it is
    /// deauthorisation and the previous snapshot is retained instead.
    fn refuse(&mut self, now: Instant) {
        self.vault_answered();
        self.enumeration_failure = Some(NOT_GRANTED.to_string());
        let since = *self.refused_since.get_or_insert(now);
        if self.phase == VaultHandleState::Awaiting
            && now.saturating_duration_since(since) >= NOT_GRANTED_GRACE
        {
            self.phase = VaultHandleState::NoVault;
        }
    }
}

/// Result of attempting to install one scoped-list reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotInstall {
    pub authoritative: bool,
    pub reactivated_ids: HashSet<String>,
}

/// The vault's record state for a credential taken out of use for good.
const RETIRED_STATE: &str = "retired";

/// The enumeration failure of a vault that answers and gives this module no
/// permission at all.
pub const NOT_GRANTED: &str = "principal is not granted";

/// The enumeration failure of a vault that waits for its password.
pub const VAULT_LOCKED: &str = "the vault is locked";

/// How long a vault may go without an answer after a start before health says so.
/// After a restart of the computer the vault and this module start together.
const FIRST_ANSWER_PATIENCE: Duration = Duration::from_secs(60);

/// How long a loader that has no answer yet keeps waiting when the vault gives
/// this module no permission. Permissions declared in the manifest begin only
/// when the daemon has recognised the module, one or two seconds after it
/// starts, and the vault refuses it until then. Reading that as "no vault here"
/// would poll the local sign-ins and could publish them as the complete set of
/// accounts.
const NOT_GRANTED_GRACE: Duration = Duration::from_secs(20);

/// How long the service must have answered only that it has no vault module
/// before this counts as a computer without a vault. While everything starts, a
/// vault that is installed can be unknown to the service for a moment.
const NO_VAULT_AFTER: Duration = Duration::from_secs(60);

/// Shared installed scoped snapshot read synchronously by every provider.
pub struct VaultHandleLoader {
    state: Mutex<LoaderState>,
}

impl Default for VaultHandleLoader {
    fn default() -> Self {
        Self {
            state: Mutex::new(LoaderState::default()),
        }
    }
}

impl VaultHandleLoader {
    /// Freeze both the listed identities and the mapping used to interpret them.
    pub(crate) fn capture_listing(&self) -> Self {
        Self {
            state: Mutex::new(self.state.lock().unwrap_or_else(|p| p.into_inner()).clone()),
        }
    }

    pub(crate) fn listing_generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .listing_generation
    }

    /// The generation of a listing that nothing speaks against, and `None` while
    /// the vault's sign-ins aren't known for sure. It's 0, the generation before
    /// any listing, on a computer without a vault.
    pub(crate) fn current_listing_generation(&self) -> Option<u64> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let listed = state.snapshot.is_some() && state.enumeration_failure.is_none();
        (listed || state.no_vault_here).then_some(state.listing_generation)
    }

    /// Whether this is a computer without a vault, so that the local sign-ins
    /// are all there are: since the start the service has answered only that it
    /// has no such module, and for at least [`NO_VAULT_AFTER`]. A vault that
    /// refuses or is locked isn't that, although local sign-ins are read then,
    /// too (`NoVault`).
    pub(crate) fn no_vault_here(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .no_vault_here
    }

    /// Declare that a real credential source is wired to this loader, so an
    /// empty mapping must not be read as "no vault credentials" until the vault
    /// has answered once.
    ///
    /// Has no effect once a snapshot has been installed: a warm loader already
    /// holds an answer, and going back to waiting would blank it.
    pub fn await_first_answer(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.phase != VaultHandleState::Answered {
            state.phase = VaultHandleState::Awaiting;
            state.awaited_since.get_or_insert_with(crate::scheduler_now);
        }
    }

    /// Whether the vault has given no usable answer since the start, for longer
    /// than starting takes.
    pub(crate) fn silent_since_start(&self, now: Instant) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.phase == VaultHandleState::Awaiting
            && state
                .awaited_since
                .is_some_and(|since| now.saturating_duration_since(since) > FIRST_ANSWER_PATIENCE)
    }

    /// Current state of the mapping, for the health surface.
    pub fn handle_state(&self) -> VaultHandleState {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .phase
    }

    #[cfg(test)]
    pub(crate) fn install_rows_for_test(&self, rows: &[(&str, &str)]) {
        self.install_snapshot(
            ScopedSnapshot {
                grants: 1,
                rows: rows
                    .iter()
                    .map(|(credential_id, credential_type)| ScopedRowState {
                        person_id: None,
                        credential_id: (*credential_id).to_string(),
                        credential_type: (*credential_type).to_string(),
                        record_version: 1,
                        state: "active".to_string(),
                        account_id: None,
                    })
                    .collect(),
            },
            Instant::now(),
        );
    }

    /// Install one authoritative list result.
    ///
    /// A zero-grant result is deauthorisation, not an inventory fact, so the
    /// previous snapshot is retained. Any positive grant count, including an
    /// explicit empty row list, is authoritative.
    pub fn install_snapshot(&self, mut snapshot: ScopedSnapshot, now: Instant) -> SnapshotInstall {
        // A retired record is one the person removed from use; the vault keeps
        // it only as history. It is not an account to poll or to publish as
        // broken, so it leaves the snapshot here, before every reader (handle
        // mapping, account ids, enrichment lookups) sees it. Only the exact
        // `retired` state is dropped: `needs_reauth` and any state this build
        // doesn't know stay, so an unreadable login is still reported.
        snapshot.rows.retain(|row| row.state != RETIRED_STATE);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if snapshot.grants == 0 {
            state.refuse(now);
            return SnapshotInstall {
                authoritative: false,
                reactivated_ids: HashSet::new(),
            };
        }

        let previous_states: HashMap<&str, &str> = state
            .snapshot
            .as_ref()
            .map(|previous| {
                previous
                    .rows
                    .iter()
                    .map(|row| (row.credential_id.as_str(), row.state.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        let reactivated_ids = snapshot
            .rows
            .iter()
            .filter(|row| {
                row.state != "needs_reauth"
                    && previous_states.get(row.credential_id.as_str()) == Some(&"needs_reauth")
            })
            .map(|row| row.credential_id.clone())
            .collect();
        let (mapped, mapping_warning) = map_handles(&snapshot.rows);
        for (&(family, provider), &count) in &mapped.outranked {
            if state.mapped.outranked.get(&(family, provider)) != Some(&count) {
                eprintln!(
                    "{} {}",
                    crate::LOG_TAG,
                    skipped_family(family, provider, count)
                );
            }
        }
        state.warning = if snapshot.rows.is_empty() {
            Some("scoped grant is empty".to_string())
        } else {
            mapping_warning
        };
        if state.snapshot.as_ref() != Some(&snapshot) {
            state.listing_generation += 1;
        }
        state.snapshot = Some(snapshot);
        state.mapped = mapped;
        state.installed_at = Some(now);
        state.enumeration_failure = None;
        state.refused_since = None;
        state.vault_answered();
        state.phase = VaultHandleState::Answered;
        SnapshotInstall {
            authoritative: true,
            reactivated_ids,
        }
    }

    /// Record a list failure that came from a vault, without disturbing the
    /// retained snapshot.
    pub fn retain_after_failure(&self, error: impl Into<String>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.enumeration_failure = Some(error.into());
        state.vault_answered();
    }

    /// Record a list that failed for the moment: nobody answered, or a vault
    /// that isn't ready. It doesn't say which, so it's no proof of a vault, but
    /// the time without one counts from the start again.
    pub fn retain_without_answer(&self, error: impl Into<String>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.enumeration_failure = Some(error.into());
        state.end_absence();
    }

    /// Record a list that the vault refused for want of any permission. The same
    /// fact as an answer with zero grants.
    pub fn note_refusal(&self, now: Instant) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .refuse(now);
    }

    /// Record a list failure that says no vault serves this module here.
    ///
    /// Moves a loader that has never been answered to `NoVault`, so the local
    /// lanes serve. A loader that HAS been answered keeps its snapshot exactly
    /// as [`Self::retain_after_failure`] would: a warm vault going away must not
    /// blank the lanes it was serving.
    pub fn mark_unavailable(&self, error: impl Into<String>, now: Instant) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.enumeration_failure = Some(error.into());
        if !state.vault_spoke {
            let since = *state.absent_since.get_or_insert(now);
            state.no_vault_here = now.saturating_duration_since(since) >= NO_VAULT_AFTER;
        }
        if state.phase == VaultHandleState::Awaiting {
            state.phase = VaultHandleState::NoVault;
        }
    }

    pub fn snapshot(&self) -> Option<ScopedSnapshot> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .snapshot
            .clone()
    }

    /// This record as the last good listing has it.
    pub(crate) fn listed_row(&self, credential_id: &str) -> Option<ScopedRowState> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rows = &state.snapshot.as_ref()?.rows;
        rows.iter()
            .find(|row| row.credential_id == credential_id)
            .cloned()
    }

    pub fn retained_snapshot_age(&self, now: Instant) -> Option<Duration> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .installed_at
            .map(|installed| now.saturating_duration_since(installed))
    }

    pub fn enumeration_failure(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .enumeration_failure
            .clone()
    }

    pub fn warning(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .warning
            .clone()
    }

    pub fn installed_credential_ids(&self) -> Vec<String> {
        self.snapshot()
            .map(|snapshot| {
                snapshot
                    .rows
                    .into_iter()
                    .map(|row| row.credential_id)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The deposits that keep `provider` from saying whose account it reads, and
    /// the handles that are still clear beside them. `None` without a conflict.
    pub(crate) fn refused_deposits(
        &self,
        provider: &str,
    ) -> Option<(RefusedDeposits, Vec<CredentialHandle>)> {
        let kind = provider_kind(provider)?;
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let refused = state.mapped.refused.get(&kind)?.clone();
        Some((refused, state.mapped.for_provider(kind).to_vec()))
    }

    pub fn codex_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Codex)
    }

    /// Account ids the vault reports for the rows of the installed snapshot that
    /// are routed to the registry provider named `provider`, skipping rows whose
    /// account is unknown. The ids are returned as the vault reported them; a
    /// caller comparing them to a provider's own ids normalises both sides.
    ///
    /// Rows are routed by the same family table the provider's handle
    /// enumeration uses, so the two can never disagree about which rows belong
    /// to which provider. Read from the retained snapshot whatever the loader
    /// phase: the answer is a statement about accounts the vault holds, not
    /// about which handles are currently enumerable, so it survives a failed
    /// listing (a vault restart) exactly when it is most needed.
    pub fn account_ids_for_provider(&self, provider: &str) -> Vec<String> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        provider_rows(&state, provider)
            .into_iter()
            .filter_map(|row| row.account_id.clone())
            .collect()
    }

    /// The listed account id of `provider` that `is_it` accepts, byte for byte as
    /// the vault reports it. If several rows spell it differently, the one whose
    /// credential id sorts first decides, whatever order the vault lists them in.
    /// Rows are chosen as in [`Self::account_ids_for_provider`].
    pub(crate) fn listed_account(
        &self,
        provider: &str,
        is_it: impl Fn(&str) -> bool,
    ) -> Option<String> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        provider_rows(&state, provider)
            .into_iter()
            .filter_map(|row| Some((&row.credential_id, row.account_id.as_ref()?)))
            .filter(|(_, account)| is_it(account))
            .min()
            .map(|(_, account)| account.clone())
    }

    /// Who the people of the Codex workspace `account_id` are, as the vault's
    /// listing says.
    ///
    /// THIS IS THE ONE PLACE A CHATGPT WORKSPACE IS SPLIT INTO SEATS. The rows
    /// that decide are every row of the installed listing routed to Codex whose
    /// account is `account_id`: signed-out, `needs_reauth` and shared-copy rows
    /// included, retired rows not (they never reach the snapshot, see
    /// [`Self::install_snapshot`]). Routing counts the same set, so a change
    /// here must keep the two identical.
    ///
    /// The workspace is known only when every one of those rows names its
    /// person. One row without a person, or no row at all, leaves the whole
    /// workspace not known: one merged row, as before the vault sent persons.
    /// The merged state is the cautious one, because it can never publish one
    /// person's allowance as two.
    pub fn codex_workspace_people(&self, account_id: &str) -> CodexWorkspacePeople {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rows = codex_workspace_rows(&state, account_id);
        workspace_people(&rows)
    }

    pub(crate) fn codex_has_multiple_people(&self, account_id: &str) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let rows = codex_workspace_rows(&state, account_id);
        let mut people = rows
            .iter()
            .filter_map(|row| row.person_id.as_deref())
            .filter(|id| !id.is_empty());
        people
            .next()
            .is_some_and(|first| people.any(|person| person != first))
    }

    /// The person the Codex vault credential `credential_id` speaks for, when
    /// its workspace `account_id` is known (see [`Self::codex_workspace_people`]).
    ///
    /// `None` whenever the workspace is not known, and for a credential the
    /// listing doesn't place in that workspace: such a slot is published in the
    /// merged form, never as one seat of a split workspace.
    pub fn codex_seat_person(&self, credential_id: &str, account_id: &str) -> Option<String> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rows = codex_workspace_rows(&state, account_id);
        if workspace_people(&rows) == CodexWorkspacePeople::NotKnown {
            return None;
        }
        rows.iter()
            .find(|row| row.credential_id == credential_id)
            .and_then(|row| row.person_id.clone())
    }

    pub fn anthropic_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Anthropic)
    }

    pub fn grok_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Grok)
    }

    pub fn copilot_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Copilot)
    }

    pub fn antigravity_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Antigravity)
    }

    pub fn kimi_for_coding_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::KimiForCoding)
    }

    pub fn amp_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Amp)
    }

    pub fn cursor_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Cursor)
    }

    pub fn mimo_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Mimo)
    }

    pub fn ollama_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Ollama)
    }

    pub fn opencode_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::OpenCode)
    }

    pub fn opencodego_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::OpenCodeGo)
    }

    pub fn deepseek_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::DeepSeek)
    }

    pub fn siliconflow_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::SiliconFlow)
    }

    pub fn siliconflow_cn_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::SiliconFlowCn)
    }

    pub fn synthetic_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Synthetic)
    }

    pub fn neuralwatt_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::NeuralWatt)
    }

    pub fn zai_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Zai)
    }

    pub fn openai_platform_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::OpenAIPlatform)
    }

    pub fn openrouter_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::OpenRouter)
    }

    pub fn minimax_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::MiniMax)
    }

    pub fn muse_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Muse)
    }

    pub fn vercel_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Vercel)
    }

    pub fn vercel_budget_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::VercelBudget)
    }

    pub fn soniox_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Soniox)
    }

    pub fn elevenlabs_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::ElevenLabs)
    }

    pub fn abliteration_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Abliteration)
    }

    pub fn tripo_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Tripo)
    }

    pub fn meshy_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Meshy)
    }

    pub fn trustedrouter_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::TrustedRouter)
    }

    pub fn morse_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Morse)
    }

    pub fn venice_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Venice)
    }

    pub fn mistral_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Mistral)
    }

    pub fn litellm_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::LiteLLM)
    }

    pub fn clinepass_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::ClinePass)
    }

    pub fn chatbox_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Chatbox)
    }

    pub fn sakana_handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        self.provider_handles(ProviderKind::Sakana)
    }

    pub fn cookie_handles(&self, family: &str) -> Result<Vec<CredentialHandle>, HandlesError> {
        let mut handles = Vec::new();
        for kind in providers_for_id(family) {
            for handle in self.provider_handles(kind)? {
                if !handles.contains(&handle) {
                    handles.push(handle);
                }
            }
        }
        Ok(handles)
    }

    fn provider_handles(
        &self,
        provider: ProviderKind,
    ) -> Result<Vec<CredentialHandle>, HandlesError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.phase {
            // An error, not an empty list: the scheduler keeps a provider whose
            // enumeration failed as unfinished and publishes nothing new for it,
            // whereas an empty list would let it fall back to a local lane and
            // replace every labelled vault account with one unlabelled row.
            VaultHandleState::Awaiting => Err(HandlesError::new(
                "credential vault has not answered an enumeration yet",
            )),
            // No vault serves this module here, so there are no vault handles
            // whatever the mapping holds. Only reachable before any
            // authoritative install, when the mapping is empty anyway; stated
            // so the state means the same thing however it was reached.
            VaultHandleState::NoVault => Ok(Vec::new()),
            VaultHandleState::Answered => Ok(state.mapped.for_provider(provider).to_vec()),
        }
    }
}

/// Which deposits a cookie provider should expose from the installed snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieLane {
    /// Account-suffixed deposits (`cookie:<domain>:<account>`). When any exist
    /// they are the lanes, and a bare deposit is not enumerated beside them.
    Suffixed(Vec<CredentialHandle>),
    /// No suffixed deposit: the bare `cookie:<domain>` deposit, if there is one.
    Bare(Option<CredentialHandle>),
}

pub fn cookie_lane(handles: Vec<CredentialHandle>, family: &str) -> CookieLane {
    let suffixed: Vec<_> = handles
        .iter()
        .filter(|handle| {
            handle
                .vault_credential_id()
                .is_some_and(|id| id != family && handle_id_names_family(id, family))
        })
        .cloned()
        .collect();
    if !suffixed.is_empty() {
        return CookieLane::Suffixed(suffixed);
    }
    CookieLane::Bare(
        handles
            .into_iter()
            .find(|handle| handle.vault_credential_id().is_some_and(|id| id == family)),
    )
}

pub fn cookie_family_for(provider: &str) -> Option<&'static str> {
    CREDENTIAL_FAMILIES
        .iter()
        .find(|(prefix, name)| *name == provider && prefix.starts_with("cookie:"))
        .map(|(prefix, _)| *prefix)
}

pub(crate) fn reads_from_vault(provider: &str) -> bool {
    CREDENTIAL_FAMILIES
        .iter()
        .any(|(_, name)| *name == provider)
}

fn provider_kind(name: &str) -> Option<ProviderKind> {
    match name {
        "codex" => Some(ProviderKind::Codex),
        "claude" => Some(ProviderKind::Anthropic),
        "claude-console" => Some(ProviderKind::ClaudeConsole),
        "grok" => Some(ProviderKind::Grok),
        "copilot" => Some(ProviderKind::Copilot),
        "antigravity" => Some(ProviderKind::Antigravity),
        "kimi-for-coding" => Some(ProviderKind::KimiForCoding),
        "amp" => Some(ProviderKind::Amp),
        "cursor" => Some(ProviderKind::Cursor),
        "qwen-cloud" => Some(ProviderKind::QwenCloud),
        "qoder" => Some(ProviderKind::Qoder),
        "factory" => Some(ProviderKind::Factory),
        "langdock" => Some(ProviderKind::Langdock),
        "opendesign" => Some(ProviderKind::OpenDesign),
        "typesafe" => Some(ProviderKind::TypeSafe),
        "traecn" => Some(ProviderKind::TraeCn),
        "mimo" => Some(ProviderKind::Mimo),
        "ollama" => Some(ProviderKind::Ollama),
        "opencode" => Some(ProviderKind::OpenCode),
        "opencodego" => Some(ProviderKind::OpenCodeGo),
        "deepseek" => Some(ProviderKind::DeepSeek),
        "siliconflow" => Some(ProviderKind::SiliconFlow),
        "siliconflow-cn" => Some(ProviderKind::SiliconFlowCn),
        "synthetic" => Some(ProviderKind::Synthetic),
        "neuralwatt" => Some(ProviderKind::NeuralWatt),
        "zai" => Some(ProviderKind::Zai),
        "openrouter" => Some(ProviderKind::OpenRouter),
        "openai-platform" => Some(ProviderKind::OpenAIPlatform),
        "minimax" => Some(ProviderKind::MiniMax),
        "muse" => Some(ProviderKind::Muse),
        "vercel" => Some(ProviderKind::Vercel),
        "vercel-budget" => Some(ProviderKind::VercelBudget),
        "soniox" => Some(ProviderKind::Soniox),
        "elevenlabs" => Some(ProviderKind::ElevenLabs),
        "abliteration" => Some(ProviderKind::Abliteration),
        "tripo" => Some(ProviderKind::Tripo),
        "meshy" => Some(ProviderKind::Meshy),
        "trustedrouter" => Some(ProviderKind::TrustedRouter),
        "morse" => Some(ProviderKind::Morse),
        "venice" => Some(ProviderKind::Venice),
        "mistral" => Some(ProviderKind::Mistral),
        "litellm" => Some(ProviderKind::LiteLLM),
        "clinepass" => Some(ProviderKind::ClinePass),
        "chatbox" => Some(ProviderKind::Chatbox),
        "sakana" => Some(ProviderKind::Sakana),
        _ => None,
    }
}

fn providers_for_id(id: &str) -> Vec<ProviderKind> {
    CREDENTIAL_FAMILIES
        .iter()
        .filter(|(prefix, _)| handle_id_names_family(id, prefix))
        .filter_map(|(_, provider)| provider_kind(provider))
        .collect()
}

pub fn handle_id_names_family(id: &str, prefix: &str) -> bool {
    id == prefix
        || id
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(':'))
}

fn map_handles(rows: &[ScopedRowState]) -> (ProviderHandleSnapshot, Option<String>) {
    let outranked = |family: &str, provider: &str| {
        family_is_outranked(family, provider, |better| {
            rows.iter()
                .any(|row| handle_id_names_family(&row.credential_id, better))
        })
    };
    let mut refused_families: Vec<(&'static str, Vec<&str>)> = CREDENTIAL_FAMILIES
        .iter()
        .filter(|(prefix, _)| prefix.starts_with("cookie:") || prefix.starts_with("apikey:"))
        .filter(|(prefix, provider)| !outranked(prefix, provider))
        // Console sessions resolve an organization UUID before publishing. Other
        // cookie/key lanes cannot distinguish two deposits from the same owner.
        .filter(|(prefix, _)| *prefix != "cookie:platform.claude.com")
        // Platform browser sessions are polled independently so each session's access
        // outcome can be diagnosed. The registry still collapses unknown owners
        // to one unlabelled row; duplicate keys must not imply distinct balances.
        .filter(|(prefix, _)| *prefix != "apikey:openai-session")
        // Old MiMo console sessions are never read, so several of them can't be
        // confused with each other. They still need the row asking for a sign-in.
        .filter(|(prefix, _)| *prefix != MIMO_RETIRED_CONSOLE_COOKIE)
        .filter(|(prefix, _)| {
            !ENRICHMENT_FAMILIES
                .iter()
                .any(|(family, _)| family == prefix)
        })
        .filter_map(|(prefix, _)| {
            let competing = if MIMO_TOKEN_PLANS.contains(prefix) {
                MIMO_TOKEN_PLANS
            } else {
                std::slice::from_ref(prefix)
            };
            let ids: Vec<_> = rows
                .iter()
                .filter(|row| {
                    competing
                        .iter()
                        .any(|family| handle_id_names_family(&row.credential_id, family))
                })
                .map(|row| row.credential_id.as_str())
                .collect();
            (ids.len() > 1).then_some((*prefix, ids))
        })
        .collect();
    let refused_ids: HashSet<&str> = refused_families
        .iter()
        .flat_map(|(_, ids)| ids.iter().copied())
        .collect();
    let mut mapped = ProviderHandleSnapshot::default();
    for (family, provider) in CREDENTIAL_FAMILIES {
        let refused = refused_families.iter().find(|(name, _)| name == family);
        let (Some((_, ids)), Some(kind)) = (refused, provider_kind(provider)) else {
            continue;
        };
        if !outranked(family, provider) {
            mapped.refused.entry(kind).or_insert(RefusedDeposits {
                family,
                count: ids.len(),
            });
        }
    }
    // A family of two providers, and MiMo's two regions, are one conflict each.
    refused_families.dedup_by(|later, earlier| later.1 == earlier.1);

    let mut unsupported = Vec::new();
    for row in rows {
        // Enrichment deposits are read from the snapshot by the matching usage
        // lane. Enumerating one would collapse labelled Claude usage into an
        // identity-less row; multiple suffixed deposits are safe only after
        // each session owner has been verified by that lane.
        if ENRICHMENT_FAMILIES
            .iter()
            .any(|(family, _)| handle_id_names_family(&row.credential_id, family))
        {
            continue;
        }
        let readers: Vec<_> = CREDENTIAL_FAMILIES
            .iter()
            .filter(|(family, _)| handle_id_names_family(&row.credential_id, family))
            .collect();
        if readers.is_empty() {
            unsupported.push(row.credential_id.clone());
            continue;
        }
        for (family, provider) in readers {
            if outranked(family, provider) {
                if family.starts_with("apikey:") || *provider == "cursor" {
                    *mapped.outranked.entry((family, provider)).or_default() += 1;
                }
                continue;
            }
            if refused_ids.contains(row.credential_id.as_str()) {
                continue;
            }
            if let Some(kind) = provider_kind(provider) {
                mapped.push(
                    kind,
                    CredentialHandle::scoped(&row.credential_id, &row.credential_type),
                );
            }
        }
    }

    let mut warnings = Vec::new();
    for (family, mut ids) in refused_families {
        ids.sort_unstable();
        warnings.push(format!(
            "multiple identity-less credentials name `{family}` [{}]",
            ids.join(",")
        ));
    }
    for (&(family, provider), &count) in &mapped.outranked {
        warnings.push(skipped_family(family, provider, count));
    }
    if !unsupported.is_empty() {
        unsupported.sort();
        warnings.push(format!(
            "ignored ids outside supported vault mapping [{}]",
            unsupported.join(",")
        ));
    }
    let warning = (!warnings.is_empty()).then(|| warnings.join("; "));
    (mapped, warning)
}

fn skipped_family(family: &str, provider: &str, count: usize) -> String {
    if provider == "cursor" {
        return format!(
            "ignored cursor cookie deposits (`{family}`, {count}) because oauth:cursor is present"
        );
    }
    format!("{provider}: skipped {count} `{family}` deposits because a preferred family is present")
}

#[cfg(test)]
mod tests {
    #[test]
    fn siliconflow_regions_route_only_at_the_family_boundary() {
        let loader = super::VaultHandleLoader::default();
        loader.install_rows_for_test(&[
            ("apikey:siliconflow:fixture", "apikey"),
            ("apikey:siliconflow-cn:fixture", "apikey"),
            ("apikey:siliconflow-other", "apikey"),
        ]);
        let global = loader.siliconflow_handles().unwrap();
        let china = loader.siliconflow_cn_handles().unwrap();
        assert_eq!(global.len(), 1);
        assert_eq!(china.len(), 1);
        assert_eq!(
            global[0].vault_credential_id(),
            Some("apikey:siliconflow:fixture")
        );
        assert_eq!(
            china[0].vault_credential_id(),
            Some("apikey:siliconflow-cn:fixture")
        );
        assert!(!super::handle_id_names_family(
            "apikey:siliconflow-cn",
            "apikey:siliconflow"
        ));
    }

    #[test]
    fn siliconflow_cn_duplicate_keys_do_not_admit_a_console_cookie() {
        let loader = super::VaultHandleLoader::default();
        let deposit = ("cookie:cloud.siliconflow.cn:fixture", "cookie");
        loader.install_rows_for_test(&[
            ("apikey:siliconflow-cn", "apikey"),
            ("apikey:siliconflow-cn:fixture", "apikey"),
            deposit,
        ]);
        assert!(loader.siliconflow_cn_handles().unwrap().is_empty());
        loader.install_rows_for_test(&[deposit]);
        assert_eq!(
            loader.siliconflow_cn_handles().unwrap()[0].vault_credential_id(),
            Some(deposit.0)
        );
        assert!(loader.siliconflow_handles().unwrap().is_empty());
    }

    #[test]
    fn openai_platform_sessions_route_only_to_billing_and_allow_multiple_deposits() {
        use super::*;
        let loader = VaultHandleLoader::default();
        loader.install_rows_for_test(&[
            ("apikey:openai-session", "apikey"),
            ("apikey:openai-session:fixture", "apikey"),
            ("apikey:openai-session:second", "apikey"),
            ("apikey:deepseek", "apikey"),
            ("apikey:deepseek:fixture", "apikey"),
        ]);
        assert_eq!(
            loader.openai_platform_handles().unwrap(),
            [
                "apikey:openai-session",
                "apikey:openai-session:fixture",
                "apikey:openai-session:second",
            ]
            .map(|id| CredentialHandle::scoped(id, "apikey"))
        );
        assert!(loader.codex_handles().unwrap().is_empty());
        assert!(loader.deepseek_handles().unwrap().is_empty());
        assert_eq!(providers_for_id("chatgpt:openai"), [ProviderKind::Codex]);
        assert!(providers_for_id("apikey:openaix").is_empty());
        for id in [
            "apikey:openai",
            "apikey:openai:fixture",
            "apikey:openai-admin",
            "apikey:openai-admin:fixture",
            "apikey:openai-sessionx",
        ] {
            assert!(providers_for_id(id).is_empty(), "{id} must stay unrouted");
        }
    }

    use super::*;

    fn row(id: &str, credential_type: &str) -> ScopedRowState {
        ScopedRowState {
            person_id: None,
            credential_id: id.to_string(),
            credential_type: credential_type.to_string(),
            record_version: 1,
            state: "active".to_string(),
            account_id: None,
        }
    }

    fn install(loader: &VaultHandleLoader, rows: Vec<ScopedRowState>) -> SnapshotInstall {
        loader.install_snapshot(ScopedSnapshot { grants: 1, rows }, Instant::now())
    }

    #[test]
    fn a_retired_record_is_neither_polled_nor_counted_as_an_account() {
        let loader = VaultHandleLoader::default();
        let mut retired = row("oauth:anthropic:old", "oauth");
        retired.state = "retired".to_string();
        retired.account_id = Some("retired-account".to_string());
        let mut reauth = row("oauth:anthropic:stale", "oauth");
        reauth.state = "needs_reauth".to_string();
        install(
            &loader,
            vec![row("oauth:anthropic", "oauth"), retired, reauth],
        );
        let ids: Vec<_> = loader
            .anthropic_handles()
            .unwrap()
            .iter()
            .filter_map(CredentialHandle::vault_credential_id)
            .map(str::to_string)
            .collect();
        // A login that needs signing in again is still polled and reported.
        assert_eq!(ids, ["oauth:anthropic", "oauth:anthropic:stale"]);
        assert!(loader.account_ids_for_provider("claude").is_empty());
        assert!(!loader
            .installed_credential_ids()
            .contains(&"oauth:anthropic:old".to_string()));
    }

    #[test]
    fn distinct_scoped_ids_are_not_capability_deduplicated() {
        let loader = VaultHandleLoader::default();
        install(
            &loader,
            vec![
                row("oauth:anthropic", "oauth"),
                row("oauth:anthropic:second", "oauth"),
            ],
        );
        let handles = loader.anthropic_handles().unwrap();
        assert_eq!(handles.len(), 2);
        assert!(handles.iter().all(CredentialHandle::is_vault));
    }

    #[test]
    fn two_cookie_deposits_darken_only_that_family_and_surface_health_warning() {
        let loader = VaultHandleLoader::default();
        install(
            &loader,
            vec![
                row("cookie:ampcode.com", "cookie"),
                row("cookie:ampcode.com:second", "cookie"),
                row("oauth:xai", "oauth"),
            ],
        );
        assert!(loader.amp_handles().unwrap().is_empty());
        assert_eq!(loader.grok_handles().unwrap().len(), 1);
        assert!(loader
            .warning()
            .is_some_and(|warning| warning.contains("multiple identity-less credentials")));
    }

    /// A conflict counts only for a provider that would read the family, and it
    /// opens no lower lane.
    #[test]
    fn a_conflict_is_noted_only_where_the_provider_cannot_tell() {
        const OPENCODE: [&str; 2] = ["cookie:opencode.ai:a", "cookie:opencode.ai:b"];
        const GO_KEY: &str = "apikey:opencode-go";
        type Case<'a> = (&'a [&'a str], &'a str, Option<(usize, &'a [&'a str])>);
        let cases: &[Case] = &[
            (&OPENCODE, "opencode", Some((2, &[]))),
            (&OPENCODE, "opencodego", Some((2, &[]))),
            // The key replaces the sessions for one of the family's two readers.
            (
                &[OPENCODE[0], OPENCODE[1], GO_KEY],
                "opencode",
                Some((2, &[])),
            ),
            (&[OPENCODE[0], OPENCODE[1], GO_KEY], "opencodego", None),
            // Refused keys still come before a session of another account.
            (
                &[OPENCODE[0], GO_KEY, "apikey:opencode-go:b"],
                "opencodego",
                Some((2, &[])),
            ),
            (
                &[OPENCODE[0], GO_KEY, "apikey:opencode-go:b"],
                "opencode",
                None,
            ),
            (
                &[
                    "cookie:ollama.com",
                    "apikey:ollama-cloud",
                    "apikey:ollama-cloud:b",
                ],
                "ollama",
                Some((2, &[])),
            ),
            (
                &["oauth:cursor", "cookie:cursor.com:a", "cookie:cursor.com:b"],
                "cursor",
                None,
            ),
            // MiMo has one row for the keys of both regions.
            (
                &[
                    "apikey:xiaomi-token-plan-cn",
                    "apikey:xiaomi-token-plan-sgp",
                    "cookie:mimo.mi.com",
                    "cookie:xiaomimimo.com",
                ],
                "mimo",
                Some((2, &[])),
            ),
            (
                &[
                    "kimi-for-coding",
                    "apikey:kimi-for-coding:a",
                    "apikey:kimi-for-coding:b",
                ],
                "kimi-for-coding",
                Some((2, &["kimi-for-coding"])),
            ),
            // These say whose they are, or add only extras.
            (
                &[
                    "cookie:platform.claude.com:a",
                    "cookie:platform.claude.com:b",
                ],
                "claude-console",
                None,
            ),
            (
                &["apikey:openai-session:a", "apikey:openai-session:b"],
                "openai-platform",
                None,
            ),
            (
                &["cookie:claude.ai:a", "cookie:claude.ai:b"],
                "claude",
                None,
            ),
        ];
        for (ids, provider, expected) in cases {
            let loader = VaultHandleLoader::default();
            install(&loader, ids.iter().map(|id| row(id, "synthetic")).collect());
            let found = loader.refused_deposits(provider);
            let found = found.as_ref().map(|(refused, readable)| {
                let readable: Vec<_> = readable.iter().map(CredentialHandle::stable_id).collect();
                (refused.count, readable)
            });
            let expected = expected.map(|(count, readable)| (count, readable.to_vec()));
            assert_eq!(found, expected, "{provider}: {ids:?}");
        }
    }

    #[test]
    fn two_apikey_deposits_are_refused_but_two_oauth_ids_are_not() {
        let loader = VaultHandleLoader::default();
        install(
            &loader,
            vec![
                row("apikey:deepseek", "apikey"),
                row("apikey:deepseek:other", "apikey"),
                row("oauth:anthropic", "oauth"),
                row("oauth:anthropic:other", "oauth"),
            ],
        );
        assert!(loader.deepseek_handles().unwrap().is_empty());
        assert_eq!(loader.anthropic_handles().unwrap().len(), 2);
    }

    #[test]
    fn the_cline_pass_family_routes_only_to_clinepass_without_an_alias() {
        let families: Vec<_> = CREDENTIAL_FAMILIES
            .iter()
            .filter(|(_, provider)| *provider == "clinepass")
            .copied()
            .collect();
        assert_eq!(families, vec![("apikey:cline-pass", "clinepass")]);
        for id in ["apikey:cline-pass", "apikey:cline-pass:main"] {
            assert_eq!(providers_for_id(id), vec![ProviderKind::ClinePass]);
            let loader = VaultHandleLoader::default();
            install(&loader, vec![row(id, "apikey")]);
            assert_eq!(
                loader.clinepass_handles().unwrap(),
                vec![CredentialHandle::scoped(id, "apikey")]
            );
        }
        for id in [
            "apikey:clinepass",
            "apikey:clinepass:main",
            "apikey:cline-passx",
        ] {
            assert!(providers_for_id(id).is_empty(), "{id} must stay unclaimed");
        }
    }

    #[test]
    fn the_sakana_key_is_the_only_sakana_family_and_has_no_alias() {
        let families: Vec<_> = CREDENTIAL_FAMILIES
            .iter()
            .filter(|(_, provider)| *provider == "sakana")
            .copied()
            .collect();
        assert_eq!(families, vec![("apikey:sakana", "sakana")]);
        for id in ["apikey:sakana", "apikey:sakana:main"] {
            let loader = VaultHandleLoader::default();
            install(&loader, vec![row(id, "apikey")]);
            assert_eq!(
                loader.sakana_handles().unwrap(),
                vec![CredentialHandle::scoped(id, "apikey")]
            );
        }
        for id in [
            "apikey:sakana-ai",
            "apikey:sakanax",
            "cookie:console.sakana.ai",
        ] {
            assert!(providers_for_id(id).is_empty(), "{id} must stay unclaimed");
        }
    }

    #[test]
    fn the_opencode_go_vault_id_routes_only_to_opencodego_and_the_old_id_is_unclaimed() {
        for id in ["apikey:opencode-go", "apikey:opencode-go:main"] {
            let providers: Vec<_> = CREDENTIAL_FAMILIES
                .iter()
                .filter(|(family, _)| handle_id_names_family(id, family))
                .map(|(_, provider)| *provider)
                .collect();
            assert_eq!(providers, vec!["opencodego"], "{id}");
            assert!(
                handle_id_names_family(id, crate::opencodego::API_KEY_FAMILY),
                "the OpenCode Go API-key lane must consume {id}"
            );
            assert!(!handle_id_names_family(id, "apikey:opencode"));
        }
        for id in ["apikey:opencode", "apikey:opencode:main"] {
            assert!(
                !CREDENTIAL_FAMILIES
                    .iter()
                    .any(|(family, _)| handle_id_names_family(id, family)),
                "the retired {id} spelling must not route to any provider"
            );
            assert!(!handle_id_names_family(
                id,
                crate::opencodego::API_KEY_FAMILY
            ));
        }
    }

    #[test]
    fn elevenlabs_keys_route_only_to_elevenlabs_and_a_second_is_refused() {
        let families: Vec<_> = CREDENTIAL_FAMILIES
            .iter()
            .filter(|(_, provider)| *provider == "elevenlabs")
            .copied()
            .collect();
        assert_eq!(families, vec![("apikey:elevenlabs", "elevenlabs")]);
        for id in ["apikey:elevenlabs", "apikey:elevenlabs:main"] {
            assert_eq!(providers_for_id(id), vec![ProviderKind::ElevenLabs], "{id}");
            let loader = VaultHandleLoader::default();
            install(&loader, vec![row(id, "apikey")]);
            assert_eq!(
                loader.elevenlabs_handles().unwrap(),
                vec![CredentialHandle::scoped(id, "apikey")]
            );
            assert!(loader.warning().is_none());
        }
        for id in [
            "apikey:elevenlabsx",
            "apikey:elevenlabs-other",
            "apikey:xi",
            "cookie:elevenlabs.io",
        ] {
            assert!(providers_for_id(id).is_empty(), "{id} must stay unclaimed");
        }

        let loader = VaultHandleLoader::default();
        install(
            &loader,
            vec![
                row("apikey:elevenlabs", "apikey"),
                row("apikey:elevenlabs:second", "apikey"),
            ],
        );
        assert!(loader.elevenlabs_handles().unwrap().is_empty());
        assert!(loader.warning().is_some_and(|warning| {
            warning.contains("multiple identity-less credentials name `apikey:elevenlabs`")
        }));
    }

    /// `apikey:opencode-go` routes to opencodego alone. A second deposit disables
    /// the family because its keys carry no account identity to distinguish them.
    #[test]
    fn the_opencode_api_key_routes_to_opencodego_and_a_second_is_refused() {
        let loader = VaultHandleLoader::default();
        install(&loader, vec![row("apikey:opencode-go", "apikey")]);
        assert_eq!(
            loader.opencodego_handles().unwrap(),
            vec![CredentialHandle::scoped("apikey:opencode-go", "apikey")]
        );
        assert!(
            loader.opencode_handles().unwrap().is_empty(),
            "the Zen balance provider has no API-key lane"
        );

        let loader = VaultHandleLoader::default();
        install(
            &loader,
            vec![
                row("apikey:opencode-go", "apikey"),
                row("apikey:opencode-go:second", "apikey"),
            ],
        );
        assert!(loader.opencodego_handles().unwrap().is_empty());
        assert!(loader.warning().is_some_and(|warning| {
            warning.contains("multiple identity-less credentials name `apikey:opencode-go`")
        }));
    }

    /// Only the Token Plan families route to MiniMax, with or without a suffix.
    #[test]
    fn the_minimax_api_key_routes_to_minimax_and_nothing_else_does() {
        for id in [
            "apikey:minimax-coding-plan",
            "apikey:minimax-coding-plan:main",
            "apikey:minimax-code",
            "apikey:minimax-code:main",
            "apikey:minimax-code-cn",
            "apikey:minimax-code-cn:main",
        ] {
            let loader = VaultHandleLoader::default();
            install(&loader, vec![row(id, "apikey")]);
            assert_eq!(
                loader.minimax_handles().unwrap(),
                vec![CredentialHandle::scoped(id, "apikey")],
                "{id} must route to minimax"
            );
        }

        for id in [
            "apikey:minimax",
            "apikey:minimax:main",
            "apikey:minimax-cn",
            "apikey:minimax-coding-planx",
            "apikey:deepseek",
            "apikey:openai",
        ] {
            let loader = VaultHandleLoader::default();
            install(&loader, vec![row(id, "apikey")]);
            assert!(
                loader.minimax_handles().unwrap().is_empty(),
                "{id} must not route to minimax"
            );
        }
    }

    /// Unlike browser sessions, a second minimax deposit causes the family's
    /// handles to be refused rather than racing the first.
    #[test]
    fn a_second_minimax_api_key_is_refused() {
        let loader = VaultHandleLoader::default();
        install(
            &loader,
            vec![
                row("apikey:minimax-coding-plan:main", "apikey"),
                row("apikey:minimax-coding-plan:second", "apikey"),
            ],
        );
        assert!(loader.minimax_handles().unwrap().is_empty());
        assert!(loader.warning().is_some_and(|warning| {
            warning.contains("multiple identity-less credentials name `apikey:minimax-coding-plan`")
        }));
    }

    #[test]
    fn oauth_cursor_wins_over_cookie_cursor_without_becoming_a_cookie_family() {
        let loader = VaultHandleLoader::default();
        install(
            &loader,
            vec![
                row("oauth:cursor", "oauth"),
                row("cookie:cursor.com", "cookie"),
            ],
        );
        let handles = loader.cursor_handles().unwrap();
        assert_eq!(handles.len(), 1);
        assert_eq!(handles[0].vault_credential_id(), Some("oauth:cursor"));
        assert_eq!(cookie_family_for("cursor"), Some("cookie:cursor.com"));
        assert!(loader
            .warning()
            .is_some_and(|warning| warning.contains("ignored cursor cookie")));
    }

    #[test]
    fn provider_reads_are_repeatable_and_cannot_clear_the_snapshot() {
        let loader = VaultHandleLoader::default();
        install(&loader, vec![row("oauth:xai", "oauth")]);
        assert_eq!(
            loader.grok_handles().unwrap(),
            loader.grok_handles().unwrap()
        );
        assert_eq!(loader.installed_credential_ids(), vec!["oauth:xai"]);
    }

    #[test]
    fn the_ten_legacy_file_ids_all_route_after_scoped_cutover() {
        let expected = [
            ("antigravity:google", "antigravity"),
            ("chatgpt:openai", "codex"),
            ("chatgpt:openai:gmail", "codex"),
            ("kimi-for-coding", "kimi-for-coding"),
            ("oauth:anthropic", "claude"),
            ("oauth:anthropic:ufuk2", "claude"),
            ("oauth:anthropic:umutaday", "claude"),
            ("oauth:anthropic:wwaxgmail", "claude"),
            ("oauth:anthropic:yiyi", "claude"),
            ("oauth:xai", "grok"),
        ];
        for (id, provider) in expected {
            assert!(
                CREDENTIAL_FAMILIES.iter().any(|(prefix, name)| {
                    *name == provider && handle_id_names_family(id, prefix)
                }),
                "{id} did not route to {provider}"
            );
        }
    }

    #[test]
    fn claude_cookies_route_as_enrichment_never_as_usage_handles() {
        let loader = VaultHandleLoader::default();
        install(
            &loader,
            vec![
                row("oauth:anthropic:first", "oauth"),
                row("oauth:anthropic:second", "oauth"),
                row("cookie:claude.ai:first", "cookie"),
                row("cookie:claude.ai:second", "cookie"),
            ],
        );
        assert!(CREDENTIAL_FAMILIES.contains(&("cookie:claude.ai", "claude")));
        let handles = loader.anthropic_handles().unwrap();
        assert_eq!(
            handles.len(),
            2,
            "cookies must not collapse labelled OAuth rows"
        );
        assert!(handles.iter().all(|h| h
            .vault_credential_id()
            .unwrap()
            .starts_with("oauth:anthropic:")));
        assert!(
            loader.warning().is_none(),
            "multiple owner-checked enrichment deposits are not ambiguous lanes"
        );
        assert_eq!(
            loader.snapshot().unwrap().rows.len(),
            4,
            "candidate cookies must remain readable from the snapshot"
        );
    }

    #[test]
    fn a_claude_cookie_without_oauth_is_not_a_usage_handle() {
        let loader = VaultHandleLoader::default();
        install(&loader, vec![row("cookie:claude.ai:first", "cookie")]);
        assert!(loader.anthropic_handles().unwrap().is_empty());
        assert!(loader.warning().is_none());
    }

    /// An enrichment id routes to no lane and is not reported as unsupported.
    ///
    /// The control is a genuinely unknown id in the same snapshot: it must still
    /// be reported, so the exemption cannot have silenced the warning wholesale.
    #[test]
    fn an_enrichment_id_is_neither_a_lane_nor_unsupported() {
        let loader = VaultHandleLoader::default();
        install(
            &loader,
            vec![
                row("cookie:kimi.com:ufuk", "cookie"),
                row("apikey:unknown-vendor", "apikey"),
            ],
        );
        assert!(loader.kimi_for_coding_handles().unwrap().is_empty());
        let warning = loader.warning().unwrap_or_default();
        assert!(warning.contains("apikey:unknown-vendor"), "{warning}");
        assert!(!warning.contains("cookie:kimi.com"), "{warning}");
    }

    fn zero_grants(loader: &VaultHandleLoader) -> SnapshotInstall {
        loader.install_snapshot(
            ScopedSnapshot {
                grants: 0,
                rows: Vec::new(),
            },
            Instant::now(),
        )
    }

    fn awaiting() -> VaultHandleLoader {
        let loader = VaultHandleLoader::default();
        loader.await_first_answer();
        loader
    }

    #[test]
    fn a_loader_nobody_awaits_reads_as_no_vault() {
        let loader = VaultHandleLoader::default();
        assert_eq!(loader.handle_state(), VaultHandleState::NoVault);
        assert_eq!(loader.anthropic_handles().unwrap(), Vec::new());
        assert_eq!(
            loader.cookie_handles("cookie:opencode.ai").unwrap(),
            Vec::new()
        );
    }

    #[test]
    fn an_unanswered_vault_is_an_enumeration_error_not_an_empty_inventory() {
        let loader = awaiting();
        assert_eq!(loader.handle_state(), VaultHandleState::Awaiting);
        assert!(loader.anthropic_handles().is_err());
        assert!(loader.cookie_handles("cookie:opencode.ai").is_err());
    }

    #[test]
    fn an_authoritative_install_answers_an_awaiting_loader() {
        let loader = awaiting();
        install(&loader, vec![row("oauth:anthropic:first", "oauth")]);
        assert_eq!(loader.handle_state(), VaultHandleState::Answered);
        assert_eq!(loader.anthropic_handles().unwrap().len(), 1);
    }

    #[test]
    fn zero_grants_before_any_answer_mean_no_vault_only_after_the_grace() {
        let loader = awaiting();
        let start = Instant::now();
        let refused = |after: Duration| {
            let snapshot = ScopedSnapshot {
                grants: 0,
                rows: Vec::new(),
            };
            assert!(
                !loader
                    .install_snapshot(snapshot, start + after)
                    .authoritative
            );
        };
        for early in [Duration::ZERO, NOT_GRANTED_GRACE - Duration::from_secs(1)] {
            refused(early);
            assert_eq!(loader.handle_state(), VaultHandleState::Awaiting);
            assert!(loader.anthropic_handles().is_err(), "accounts are withheld");
        }
        // The other form of the same refusal counts from the first one, too.
        loader.note_refusal(start + NOT_GRANTED_GRACE - Duration::from_secs(1));
        assert_eq!(loader.handle_state(), VaultHandleState::Awaiting);
        loader.note_refusal(start + NOT_GRANTED_GRACE);
        assert_eq!(loader.handle_state(), VaultHandleState::NoVault);
        assert_eq!(loader.anthropic_handles().unwrap(), Vec::new());
    }

    /// The start of every new installation: refused, then recognised.
    #[test]
    fn a_grant_within_the_grace_is_the_first_answer() {
        let loader = awaiting();
        zero_grants(&loader);
        install(&loader, vec![row("oauth:anthropic:first", "oauth")]);
        assert_eq!(loader.handle_state(), VaultHandleState::Answered);
        assert_eq!(loader.anthropic_handles().unwrap().len(), 1);
    }

    #[test]
    fn an_unregistered_vault_before_any_answer_means_no_vault() {
        let loader = awaiting();
        loader.mark_unavailable("Unavailable", Instant::now());
        assert_eq!(loader.handle_state(), VaultHandleState::NoVault);
        assert_eq!(loader.anthropic_handles().unwrap(), Vec::new());
        assert_eq!(loader.enumeration_failure().as_deref(), Some("Unavailable"));
    }

    #[test]
    fn a_transient_failure_keeps_an_unanswered_loader_waiting() {
        let loader = awaiting();
        loader.retain_after_failure("Transient");
        assert_eq!(loader.handle_state(), VaultHandleState::Awaiting);
        assert!(loader.anthropic_handles().is_err());
    }

    #[test]
    fn a_warm_vault_going_away_keeps_its_mapped_handles() {
        let loader = awaiting();
        install(&loader, vec![row("oauth:anthropic:first", "oauth")]);
        loader.mark_unavailable("Unavailable", Instant::now());
        assert_eq!(loader.handle_state(), VaultHandleState::Answered);
        assert_eq!(
            loader.anthropic_handles().unwrap(),
            vec![CredentialHandle::scoped("oauth:anthropic:first", "oauth")]
        );
    }

    #[test]
    fn zero_grants_after_an_answer_keeps_its_mapped_handles() {
        let loader = awaiting();
        install(&loader, vec![row("oauth:anthropic:first", "oauth")]);
        assert!(!zero_grants(&loader).authoritative);
        assert_eq!(loader.handle_state(), VaultHandleState::Answered);
        assert_eq!(loader.anthropic_handles().unwrap().len(), 1);
        // The refusal is still reported, so the retained snapshot does not
        // pass for a fresh answer.
        assert_eq!(
            loader.enumeration_failure().as_deref(),
            Some("principal is not granted")
        );
    }

    #[test]
    fn awaiting_an_answered_loader_does_not_blank_it() {
        let loader = VaultHandleLoader::default();
        install(&loader, vec![row("oauth:anthropic:first", "oauth")]);
        loader.await_first_answer();
        assert_eq!(loader.handle_state(), VaultHandleState::Answered);
        assert_eq!(loader.anthropic_handles().unwrap().len(), 1);
    }

    /// The way out has to be read whole; `ck quota` cuts long messages.
    #[test]
    fn a_conflict_names_the_way_out_in_a_short_message() {
        for family in ["apikey:deepseek", "cookie:ollama.com"] {
            let error = RefusedDeposits { family, count: 12 }.error().to_string();
            assert!(error.contains("`ck auth logout --id <id>`"), "{error}");
            assert!(error.chars().count() <= 100, "{error}");
        }
    }
}
