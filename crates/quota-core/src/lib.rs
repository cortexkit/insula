//! quota-core — provider fetchers, normalization, and the background refresher.
//!
//! Fetches each provider's own reporting and normalizes it into two kinds of
//! statement: `RateWindow`s, a share of a period with a reset, and prepaid
//! pools, an amount with no period at all. A provider may publish either or
//! both.
//!
//! Wire-agnostic: this crate knows nothing about subc. It exposes a [`Registry`]
//! that fetches per-provider usage (reusing each provider's own session) and
//! assembles the silent-degrade usage array its readers consume. The subc module
//! (`quota-module`) wraps this behind the `usage.get` route op.

pub mod abliteration;
pub mod alibaba;
pub mod amp;
pub mod anthropic;
pub mod antigravity;
pub mod call_observations;
pub mod chatbox;
pub mod claude_console;
pub mod claude_resets;
mod claude_subscription;
pub mod clinepass;
pub mod codebuff;
pub mod codex;
pub mod codex_resets;
pub mod config;
pub mod cookie_jar;
mod cookie_lifetime;
mod cookie_vault;
pub mod copilot;
pub mod credential_source;
pub mod cursor;
pub mod deepseek;
pub mod doubao;
pub mod elevenlabs;
pub mod env;
pub mod factory;
pub mod grok;
pub mod health;
pub mod http;
pub mod jetbrains;
mod json_scan;
pub mod kilo;
pub mod kimi;
pub mod kimi_for_coding;
pub mod langdock;
pub mod litellm;
pub mod llmproxy;
mod local_file;
#[cfg(any(test, feature = "test-hooks"))]
pub mod loopback;
pub mod manus;
pub mod meshy;
pub mod mimo;
pub mod minimax;
pub mod mistral;
pub mod model;
mod moment;
pub mod money;
pub mod morse;
pub mod muse;
pub mod neuralwatt;
pub mod ollama;
pub mod openai_platform;
pub mod opencode;
pub mod opencode_auth;
pub mod opencodego;
pub mod opendesign;
pub mod openrouter;
pub mod provider;
pub mod qoder;
pub mod quota_drop;
pub mod qwen_cloud;
pub mod refresh;
pub mod sakana;
pub mod saved_resets;
pub mod siliconflow;
pub mod soniox;
pub mod stepfun;
pub mod store;
pub mod sub2api;
mod subprocess;
pub mod synthetic;
pub mod text;
pub mod traecn;
pub mod tripo;
pub mod trustedrouter;
pub mod typesafe;
pub mod unread_keys;
pub mod vault_handles;
pub mod venice;
pub mod vercel;
pub mod vercel_budget;
pub mod warp;
pub mod wire_sanity;
pub mod zai;
pub mod zenmux;

/// The one prefix used for every production stderr emission.
///
/// This drifted into two spellings -- 27 sites saying `[ck-quota]` and 2 saying
/// `[insula]`, the majority naming a binary that had not existed since the
/// rename -- because nothing reads a log tag to disagree with it.
///
/// NOT LOAD-BEARING FOR TOOLING, and the note it replaces said it was. When this
/// was unified on 2026-09-04, supervised modules shared one log file and
/// `ck module logs <id>` was expected to select on this string; the same day the
/// daemon owner ruled the opposite, because two lanes disagreeing about what a
/// module's output IS is the fault rather than the inconvenience. The supervisor
/// already pipes each child's stderr, so it will own a per-module file and a line
/// is attributed by the pipe it arrived on -- which cannot disagree with itself,
/// where a tag can and did.
///
/// So the tag is now a courtesy to a human grepping the legacy shared file, and
/// that is reason enough to keep it consistent: a tag naming a dead binary sends
/// someone looking for output that is there under another name. It is NOT reason
/// to build anything on it, and the id fence in `quota-module` exists to keep it
/// honest rather than because a tool depends on it.
///
/// Recorded because the previous sentence here was true when written and false
/// within the day, and a justification that quietly stops holding is how a rule
/// outlives its reason.
pub const LOG_TAG: &str = "[insula]";

use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{stream, StreamExt};
use tokio_util::sync::CancellationToken;

use credential_source::{CredentialSource, VaultGetError};
use health::HealthSnapshot;
use model::ProviderUsage;
use provider::{CredentialHandle, FetchAttempt, UsageProvider};
use refresh::{
    next_slot_after_attempt, next_slot_after_unverified_failure, AttemptSequence, Incarnation,
    ProviderSlot, SlotStatus, FETCH_BLACKOUT_HORIZON, STALL_HORIZON,
};
use store::{AuthoritativeHandles, SlotKey, SlotStore};
use vault_handles::VaultHandleLoader;

/// Use the timer's monotonic clock for slot scheduling and age comparisons.
/// Outside a paused test runtime, Tokio uses the ordinary std clock.
fn scheduler_now() -> Instant {
    tokio::time::Instant::now().into_std()
}

#[cfg(test)]
thread_local! {
    static BEFORE_FETCHED_AT_FORMAT: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
fn before_fetched_at_format() {
    BEFORE_FETCHED_AT_FORMAT.with(|hook| {
        if let Some(hook) = hook.borrow().as_ref() {
            hook();
        }
    });
}

enum FetchOutcome {
    Attempt(Box<FetchAttempt>),
    TimedOut,
    Panicked,
    Cancelled,
}

struct RegisteredProvider {
    name: String,
    cookie_based: bool,
    fetcher: Arc<dyn UsageProvider>,
}

struct DueCandidate {
    provider_index: usize,
    key: SlotKey,
    incarnation: Incarnation,
}

struct DueUnit {
    provider_index: usize,
    key: SlotKey,
    prev: ProviderSlot,
    attempt_sequence: AttemptSequence,
}

fn select_due_round_robin(
    providers: &[RegisteredProvider],
    snapshot: Vec<(SlotKey, ProviderSlot)>,
    now: Instant,
    last_admitted_provider: Option<usize>,
    codex_resets_armed: bool,
) -> (Vec<DueCandidate>, Option<usize>) {
    let provider_index: HashMap<&str, usize> = providers
        .iter()
        .enumerate()
        .map(|(index, provider)| (provider.name.as_str(), index))
        .collect();
    let mut queues: Vec<VecDeque<(SlotKey, ProviderSlot)>> =
        (0..providers.len()).map(|_| VecDeque::new()).collect();

    for (key, slot) in snapshot {
        if slot.poll_due_at(&key.provider, now, codex_resets_armed) > now {
            continue;
        }
        if let Some(&index) = provider_index.get(key.provider.as_str()) {
            queues[index].push_back((key, slot));
        }
    }
    // Most-overdue first, then stable handle order as a deterministic tie-break.
    //
    // Sorting by handle alone makes admission order identical every turn, so the
    // same handle is taken each time its provider is visited. While a provider has
    // more due handles than it gets admissions per turn, a later handle can then be
    // passed over indefinitely: it never becomes "next", because the earlier handle
    // keeps returning to the front as it falls due again. Ordering by due time
    // instead makes waiting itself advance a handle's position, so a passed-over
    // handle overtakes one that was just refreshed. A never-attempted handle carries
    // the oldest due time of all, so it is admitted first rather than last.
    for queue in &mut queues {
        queue
            .make_contiguous()
            .sort_by(|(left, left_slot), (right, right_slot)| {
                left_slot
                    .next_due_at
                    .cmp(&right_slot.next_due_at)
                    .then_with(|| left.handle.sort_cmp(&right.handle))
            });
    }

    let provider_count = providers.len();
    let first_provider = last_admitted_provider
        .map(|index| (index + 1) % provider_count.max(1))
        .unwrap_or(0);
    let mut admitted = Vec::with_capacity(refresh::CONCURRENCY_CAP);
    let mut last_admitted = last_admitted_provider;
    while admitted.len() < refresh::CONCURRENCY_CAP && provider_count > 0 {
        let mut progressed = false;
        for offset in 0..provider_count {
            let provider_index = (first_provider + offset) % provider_count;
            let Some((key, slot)) = queues[provider_index].pop_front() else {
                continue;
            };
            admitted.push(DueCandidate {
                provider_index,
                key,
                incarnation: slot.incarnation,
            });
            last_admitted = Some(provider_index);
            progressed = true;
            if admitted.len() == refresh::CONCURRENCY_CAP {
                break;
            }
        }
        if !progressed {
            break;
        }
    }
    (admitted, last_admitted)
}

/// How much a slot has to say, for choosing between two that name one account.
///
/// FRESH AND STALE-SERVING RANK EQUAL, and that is the whole point of this
/// function rather than an incidental detail. Both carry a real reading; they
/// differ only in whether the LAST POLL succeeded, which is a fact about our
/// fetching rather than about the value a consumer receives.
///
/// Ranking them apart was insula#17. A lane that blipped to stale-serving lost
/// to a lane that had polled more recently, even where the blipping lane held
/// the NEWER reading -- stale-serving preserves `last_success_wall`, so the value
/// was still there and was simply outranked. The row then rotated between the two
/// lanes and its `fetchedAt` stepped backwards 25 minutes on a reporter's host.
///
/// This module keeps two separate axes and they come apart on cache-backed lanes:
/// status is FETCH recency, `last_success_wall` is VALUE age. Antigravity's plugin
/// lane is "fresh" the moment it reads the cache file, whatever age the cache's
/// contents are -- up to an hour. For an ordinary lane the two move together,
/// which is why ordering by the wrong one looked correct for months.
///
/// So this separates SERVING from NOT-SERVING, and value age decides the rest.
/// Degraded still outranks Pending because a degraded slot has an entry to
/// publish -- an error a consumer can act on -- where a pending one has nothing.
fn service_rank(status: SlotStatus) -> u8 {
    match status {
        SlotStatus::Fresh | SlotStatus::StaleTransient => 0,
        SlotStatus::Degraded => 1,
        SlotStatus::Pending => 2,
    }
}

/// Format a timestamp so the same instant always produces the same string.
///
/// `to_rfc3339` picks its precision from the value: an instant with a whole
/// number of seconds prints no fractional part, one whose nanoseconds end in
/// three zeros prints six digits, and everything else prints nine. All three
/// are valid RFC 3339 and all three are the same formatter, so the variation
/// looks like a code path difference when it is arithmetic.
///
/// That is invisible while a timestamp is only a freshness hint and load-bearing
/// the moment anything keys on it: if one instant has several spellings then
/// string equality stops meaning instant equality, and a dedupe or cache key on
/// the raw string admits duplicates a parsed comparison would have caught.
/// Pinning the precision makes the string canonical.
pub fn rfc3339_canonical(timestamp: chrono::DateTime<chrono::Utc>) -> String {
    timestamp.to_rfc3339_opts(chrono::SecondsFormat::Nanos, false)
}

/// Apply the banked-reset relaxation to an entry about to be published, if this
/// slot has earned it.
///
/// The eligibility test lives here rather than at the call sites deliberately.
/// This transform publishes a zero where the provider reported real usage, so a
/// caller that applies it without the gate tells consumers an exhausted account
/// is idle. With the check outside, that mistake is a missing `if` at a new call
/// site and compiles cleanly; with it inside, the transform cannot be reached
/// without the slot being consulted.
///
/// Both conditions matter. `relax_eligible` records that the fetch which
/// produced this entry had banked credits and had not spent one; `is_fresh`
/// bounds how long that finding is trusted, because a stale slot's eligibility
/// describes an observation that may no longer hold.
/// Disclose that an entry is a preserved reading served through a failure.
///
/// Stamped in the same walk as `fetched_at`, which is the ONE place every
/// emitted entry passes through. A per-entry field set at the three emission
/// sites instead would be set at two of them within a year: a consumer reading a
/// bare entry cannot tell which path produced it, so a missing disclosure reads
/// as a fresh entry rather than as an unvisited branch.
///
/// `since` is the start of the current failure run, not the last attempt. During
/// a long outage the latter is always seconds ago, which would report the entry
/// as freshly checked at the moment it is least trustworthy -- the conflation
/// this field exists to prevent.
fn staleness_disclosure(slot: &ProviderSlot) -> Option<cortexkit_provider_usage::Stale> {
    if slot.status != SlotStatus::StaleTransient {
        return None;
    }
    // Same reasoning as `fetchedAt`: the wall reading taken when the failure run
    // began, rather than a monotonic age that a suspend does not count.
    slot.failing_since_wall
        .map(|since| cortexkit_provider_usage::Stale {
            since: rfc3339_canonical(since),
            class: slot.error_class.map(|class| class.to_string()),
        })
}

/// The vault record a published entry was read with, so a consumer can key an
/// entry that has no account (a bare API key) by `(provider, credential_ref)`.
/// It is the record id the vault itself uses, never an account identity, and is
/// absent for every non-vault lane (local files, environment variables, the
/// editor probe, the plugin sidebar).
fn credential_ref(key: &SlotKey) -> Option<String> {
    key.handle
        .is_vault()
        .then(|| key.handle.stable_id().to_string())
}

/// The account that the vault's listing names for `row`, spelled as the readings
/// of `provider` name it.
fn listed_account_id(provider: &str, row: &credential_source::ScopedRowState) -> Option<String> {
    let account = row.account_id.as_deref()?.trim();
    if account.is_empty() {
        None
    } else if provider == antigravity::PROVIDER_NAME {
        antigravity::account_key(account)
    } else {
        Some(account.to_string())
    }
}

/// The entry of a provider whose stored deposits can't be told apart. It names
/// no account and no record, because it stands for all of them.
fn refused_deposits_entry(
    provider: &str,
    refused: &vault_handles::RefusedDeposits,
) -> ProviderUsage {
    let error = refused.error();
    let mut entry = ProviderUsage::degraded_with_class(provider, &error, error.error_class());
    entry.api_provider =
        api_provider_for_slot(&SlotKey::new(provider, CredentialHandle::implicit()));
    entry
}

/// Replace a reading that is past its source's time limit with the reason. The
/// account keeps its entry: it still exists, only its figures are unknown.
fn withhold_expired_reading(
    key: &SlotKey,
    slot: &mut ProviderSlot,
    read_at: chrono::DateTime<chrono::Utc>,
) {
    let expired = slot.value_expires_at.is_some_and(|limit| read_at > limit);
    let shows_usage = slot
        .entry
        .as_ref()
        .is_some_and(|entry| entry.usage.is_some());
    if !(expired && shows_usage) {
        return;
    }
    let error = provider::FetchError::LocalSourceUnavailable(
        "the last local reading is too old to describe the current quota".to_string(),
    );
    slot.entry = Some(ProviderUsage::degraded_with_class(
        &key.provider,
        &error,
        error.error_class(),
    ));
    slot.status = SlotStatus::Degraded;
}

fn relax_usage_for_read(entry: &mut ProviderUsage, slot: &ProviderSlot, read_now: Instant) {
    if !(slot.relax_eligible && slot.is_fresh(read_now)) {
        return;
    }
    let Some(usage) = entry.usage.as_mut() else {
        return;
    };
    // The effective percent consumers pace on becomes 0 (a banked reset
    // guarantees the window resets before the wall), while the
    // provider-reported truth moves to `raw_used_percent` so human-facing
    // UIs can show real usage alongside the effective number. Windows
    // already at 0 stay un-annotated: there is no divergence to surface.
    //
    // Enumerated through the shared helper so a slot added to the wire type
    // cannot be missed here: publishing a raw percent as the effective one
    // would have a consumer pace against a wall this account's credits are
    // about to remove.
    for window in model::windows_mut(usage) {
        if window.used_percent != 0.0 {
            window.raw_used_percent = Some(window.used_percent);
            window.used_percent = 0.0;
        }
    }
}

/// A constant, arbitrary ordering key for a credential handle.
///
/// Exists only to make the dedup's LAST resort deterministic, where two slots
/// carry readings that agree and the choice between them is therefore free. The
/// requirement is stability across ticks, not meaning: a free choice re-made
/// every cycle flips the published `source` label under an unchanged reading,
/// which a consumer counting lanes reads as a lane appearing and vanishing.
///
/// `CredentialHandle` is deliberately not `Ord` -- these values have no natural
/// order and inventing one on the type would invite sorting by it somewhere it
/// would look meaningful. Vault slots use the stable credential id, so a refreshed
/// payload or record version does not change the winner.
fn stable_handle_key(key: &SlotKey) -> (u8, &str) {
    match &key.handle {
        CredentialHandle::ImplicitLocal => (0, ""),
        CredentialHandle::Named(name) => (1, name.as_str()),
        CredentialHandle::Vault { credential_id, .. } => (2, credential_id.as_str()),
    }
}

/// Which of two slots of one account speaks for it: the lesser one. A manual
/// saved reset uses the same order as the published row, because the grants that
/// a person sees belong to the sign-in behind that row.
fn serving_order(
    (left_key, left): (&SlotKey, &ProviderSlot),
    (right_key, right): (&SlotKey, &ProviderSlot),
) -> std::cmp::Ordering {
    service_rank(left.status)
        .cmp(&service_rank(right.status))
        .then_with(|| right.last_success_wall.cmp(&left.last_success_wall))
        .then_with(|| stable_handle_key(left_key).cmp(&stable_handle_key(right_key)))
}

/// A sign-in and what is held for it.
type Lane<'a> = (&'a SlotKey, &'a ProviderSlot);

/// Give a published entry without billing dates those of another of `lanes`, the
/// sign-ins of the same confirmed account. They are verified for one sign-in, and
/// the row follows the newest reading, so they would come and go with the polls.
///
/// Both come from one sign-in: an end that is stated rules out a renewal, so one
/// date from each could contradict the other.
fn fill_subscription_dates(entry: &mut ProviderUsage, lanes: &[Lane<'_>]) {
    let dates = |info: &model::AccountInfo| {
        let dates = (
            info.subscription_renews_at.clone(),
            info.subscription_ends_at.clone(),
        );
        (dates != (None, None)).then_some(dates)
    };
    if entry.account_info.as_ref().and_then(dates).is_some() {
        return;
    }
    let lent = lanes
        .iter()
        .filter_map(|lane| {
            let info = lane.1.entry.as_ref()?.account_info.as_ref()?;
            Some((lane, dates(info)?))
        })
        .min_by(|(left, _), (right, _)| serving_order(**left, **right));
    if let Some((_, (renews, ends))) = lent {
        let info = entry.account_info.get_or_insert_default();
        info.subscription_renews_at = renews;
        info.subscription_ends_at = ends;
    }
}

/// Map a CodexBar provider name to its canonical models.dev slug, when one
/// exists. Returns `None` for providers with no exact models.dev counterpart —
/// including `kimi`, whose www.kimi.com consumer subscription is distinct from
/// models.dev's `moonshotai`/`moonshotai-cn` developer APIs — where consumers
/// fall back to the CodexBar `provider` name. Kept total over providers that
/// HAVE a counterpart and absent otherwise, never guessed (astrocyte's pricing
/// joins key on this). Populated onto the wire as `apiProvider` so every
/// consumer keys on one canonical name instead of maintaining its own
/// CodexBar→canonical map.
///
/// ADDING A SLUG HERE IS A CONSUMER-VISIBLE CHANGE: consumers join quota to
/// routes and prices on it. `antigravity` publishes `google` because Fusiform
/// lists the Antigravity models as `google/antigravity-*` rows and keys its
/// quota-pool model lists by that provider. It used to publish nothing, because
/// a routing path once trusted any catalog-joined reading without checking its
/// age, and an Antigravity reading can come from the editor plugin's cache with
/// the cache's own (older) timestamp. Routing confirmed on 2026-11-26 that the
/// path is gone and that it ages every reading by `fetchedAt`. So keep that
/// stamp honest: a cached reading must carry the cache's time, never the read's.
fn api_provider_name(provider: &str) -> Option<&'static str> {
    API_PROVIDER_SLUGS
        .iter()
        .find(|(name, _)| *name == provider)
        .map(|(_, slug)| *slug)
}

fn api_provider_for_slot(key: &SlotKey) -> Option<String> {
    if key.provider == mimo::PROVIDER_NAME {
        mimo::api_provider_for_handle(&key.handle)
    } else {
        api_provider_name(&key.provider)
    }
    .map(String::from)
}

/// `(this module's provider name, canonical slug)` for every provider that has
/// a counterpart; see [`api_provider_name`]. Data rather than a `match`, so a
/// test can check every row against the registry without parsing source.
const API_PROVIDER_SLUGS: &[(&str, &str)] = &[
    ("siliconflow", "siliconflow"),
    ("siliconflow-cn", "siliconflow-cn"),
    ("codex", "openai"),
    ("claude", "anthropic"),
    ("antigravity", "google"),
    ("grok", "xai"),
    ("copilot", "github-copilot"),
    ("deepseek", "deepseek"),
    // models.dev RETIRED `kimi-for-coding` and split the plan into
    // `kimi-code-plan-global` (api.kimi.ai) and `kimi-code-plan-cn`
    // (api.kimi.com). This lane READS kimi.com -- the only host whose usage
    // endpoint answers this key (kimi.ai's returns 403) -- yet publishes the
    // GLOBAL slug, and that is deliberate, not a host mismatch:
    //
    //   - the operator's account is the kimi.ai plan, and OpenCode routes it
    //     as `kimi-code-plan-global` against api.kimi.ai;
    //   - measured 2026-09-22: 20 requests sent ONLY to api.kimi.ai moved the
    //     5h counter read here from 0% to 1%, with nothing else drawing on
    //     the account. One pool, reached through two hosts.
    //
    // So consumers joining on this slug bind the window to the route that
    // actually spends it. Should the plans ever separate, the evidence above
    // is what to re-run: a burst through one host, a read through the other.
    ("kimi-for-coding", "kimi-code-plan-global"),
    ("kilo", "kilo"),
    ("minimax", "minimax"),
    // The Muse Code plan's inference key is served at api.meta.ai/v1, which
    // is exactly models.dev's `meta` provider, so routing that spends this
    // quota reaches it under that slug.
    ("muse", "meta"),
    ("stepfun", "stepfun"),
    ("zai", "zai"),
    ("synthetic", "synthetic"),
    ("opencode", "opencode"),
    ("opencodego", "opencode-go"),
    ("openrouter", "openrouter"),
    ("trustedrouter", "trustedrouter"),
    ("venice", "venice"),
    ("mistral", "mistral"),
    ("ollama", "ollama-cloud"),
    ("sakana", "sakana"),
    ("neuralwatt", "neuralwatt"),
    ("zenmux", "zenmux"),
    ("alibaba", "alibaba-coding-plan"),
    ("qwen-cloud", "alibaba-token-plan"),
    ("mimo", "xiaomi"),
    // The AI Gateway is models.dev's `vercel` provider (env
    // AI_GATEWAY_API_KEY). `vercel-budget` has no entry: slugs are unique
    // per provider, and the gateway's credit balance holds this one.
    ("vercel", "vercel"),
    // models.dev's `abliteration-ai` provider serves api.abliteration.ai/v1,
    // the same origin and key this lane reads credits with.
    ("abliteration", "abliteration-ai"),
];

/// One usage read: the entries, and which providers' account sets are complete.
///
/// A provider named in `complete_providers` has had its full account set
/// published in `entries`, so a consumer holding stored accounts for it may
/// replace that set -- including removing accounts the entries do not name.
///
/// A provider NOT named is **unknown, never empty**. Its entries are as usable
/// as any other; the module is only declining to say that they are all of them.
/// Treating absence as an empty account set is the destructive misreading this
/// exists to prevent.
///
/// The survivor set is every LABELLED entry of that provider, including degraded
/// ones. A degraded entry names an account that exists and is currently
/// unusable, so usability governs which windows to store, never which accounts
/// to keep -- deleting an account because it is unhealthy is the same data loss
/// in a different costume.
///
/// Only a consumer performing a destructive action should consult this. A
/// display-only consumer must not: gating what it shows on completeness would
/// hide live data for exactly the providers whose identity is momentarily
/// unsettled.
#[derive(Debug, Clone, Default)]
pub struct UsageSnapshot {
    pub entries: Vec<ProviderUsage>,
    /// Provider registry names, in registry order, matching `entries`.
    ///
    /// Registry names rather than the optional canonical `apiProvider` slug: a
    /// provider without a counterpart has no slug at all, so keying on it would
    /// silently exclude that provider from ever being complete -- the same
    /// absence-as-answer failure this field exists to close.
    pub complete_providers: Vec<String>,
    /// When insula uses each provider's saved resets by itself. `None` for a
    /// registry without settings.
    pub saved_reset_use: Option<[(&'static str, saved_resets::SavedResetUse); 2]>,
    /// Which of a registry's snapshots this is, counted while the slot store
    /// was locked: of two, the higher one saw the later state. Whoever receives
    /// snapshots from several tasks can get them out of order and drops the
    /// lower one. Not on the wire.
    pub number: u64,
}

impl UsageSnapshot {
    /// Render this snapshot as the `usage.get` reply body.
    ///
    /// Lives here rather than at the wire boundary so that anything producing a
    /// reference envelope -- a consumer's pinned fixture, a diagnostic dump --
    /// goes through the same construction the module serves. A fixture built
    /// beside the real path rather than from it is free to drift, and a consumer
    /// pinned to a shape this module never emits passes forever while testing
    /// nothing.
    pub fn to_envelope(&self) -> serde_json::Value {
        let mut envelope = serde_json::json!({
            "result": self.entries,
            "completeProviders": self.complete_providers,
        });
        if let Some(uses) = self.saved_reset_use {
            envelope["savedResetUse"] = uses
                .into_iter()
                .map(|(provider, choice)| (provider.to_owned(), choice.as_str().into()))
                .collect::<serde_json::Map<_, _>>()
                .into();
        }
        envelope
    }
}

/// Provider registry with a cache-only read path and one background refresher.
pub struct Registry {
    providers: Vec<RegisteredProvider>,
    store: Mutex<SlotStore>,
    call_metrics: Mutex<call_observations::CallObservationMetrics>,
    last_admitted_provider: Mutex<Option<usize>>,
    /// When the last turn started, on both clocks: they disagree after a sleep.
    last_turn: Mutex<Option<moment::Moment>>,
    /// Credential ids suppressed by the last turn's vault snapshot. Their due
    /// times cannot wake the loop, but bounded discovery still checks for login.
    latched_vault_ids: Mutex<HashSet<String>>,
    /// Which slot last won the read-time dedup, for identities several slots
    /// compete for. Diagnostic only: nothing branches on it.
    ///
    /// WHY HERE AND NOT IN A PROVIDER. When several credentials resolve the same
    /// account, each is an independent slot fetched on its own schedule, and the
    /// row a consumer sees is whichever slot wins HERE. A provider cannot see that
    /// -- by the time one answers, the competition has not happened yet.
    ///
    /// This cost two multi-turn investigations in one evening. Both ended by
    /// elimination across lanes rather than by reading anything, and one ended
    /// with the mechanism still unverified, because a row alternating between two
    /// slots and a row whose single slot changes lane are INDISTINGUISHABLE from
    /// the wire: same provider, same account, same `source`, a value time that
    /// steps backwards.
    dedup_winner: Mutex<std::collections::HashMap<String, String>>,
    /// Every slot that has won each contested account so far. The winner line
    /// is logged only when a slot wins for the first time: two slots that take
    /// turns as the newest reading (a local and a vault lane for one Codex
    /// account) otherwise logged a line on every alternation, 780 lines in one
    /// night on this host, burying everything else.
    dedup_winners_seen: Mutex<std::collections::HashMap<String, HashSet<String>>>,
    /// How long each deposited session cookie kept working before its site
    /// rejected it. See `cookie_lifetime` for why the fetches are the measurement.
    pub(crate) cookie_lifetimes: Mutex<cookie_lifetime::CookieLifetimes>,
    /// How many "backoff cleared" lines this process has printed. Kept beside
    /// the line so a test driving real turns can see what it reports; the line
    /// itself goes to stderr, where no test can read it. Test builds only:
    /// nothing in production reads it.
    #[cfg(test)]
    pub(crate) backoffs_cleared: std::sync::atomic::AtomicU64,
    credential_source: Option<Arc<dyn CredentialSource>>,
    vault_handle_loader: Option<Arc<vault_handles::VaultHandleLoader>>,
    /// The live config the providers read, kept here so health can report the
    /// value in force and when it was loaded. `None` for a registry built from
    /// an explicit provider list, which has no config of its own.
    live_config: Option<config::LiveQuotaConfig>,
    /// Decides and sends insula's own uses of saved resets.
    saved_resets: saved_resets::desk::Desk,
    /// The last [`UsageSnapshot::number`] given out.
    snapshots_taken: std::sync::atomic::AtomicU64,
}

impl Registry {
    /// Record `winner` as the slot serving a contested account. Returns whether
    /// to announce it: `Some(changed)` when this slot wins the account for the
    /// first time, `None` otherwise.
    ///
    /// Only a first win is news. Two slots taking turns as the newest reading is
    /// the contest working as designed, and announcing every turn put 780 lines
    /// in one night's log on this host.
    fn record_dedup_winner(&self, account_id: &str, winner: &str) -> Option<bool> {
        let mut latest = self.dedup_winner.lock().ok()?;
        let previous = latest.insert(account_id.to_string(), winner.to_string());
        let first_win = self
            .dedup_winners_seen
            .lock()
            .ok()?
            .entry(account_id.to_string())
            .or_default()
            .insert(winner.to_string());
        first_win.then(|| previous.is_some_and(|held| held != winner))
    }

    /// Build a registry and cache provider metadata before the scheduler starts.
    /// Hot paths never call provider-owned naming or classification methods.
    pub fn new(providers: Vec<Box<dyn UsageProvider>>) -> Self {
        let providers = providers
            .into_iter()
            .enumerate()
            .map(|(index, provider)| {
                let name =
                    std::panic::catch_unwind(AssertUnwindSafe(|| provider.name().to_owned()))
                        .unwrap_or_else(|_| format!("invalid-provider-{index}"));
                let cookie_based =
                    std::panic::catch_unwind(AssertUnwindSafe(|| provider.is_cookie_based()))
                        .unwrap_or(false);
                RegisteredProvider {
                    name,
                    cookie_based,
                    fetcher: Arc::from(provider),
                }
            })
            .collect();
        Self {
            providers,
            store: Mutex::new(SlotStore::new(scheduler_now())),
            call_metrics: Mutex::new(Default::default()),
            last_admitted_provider: Mutex::new(None),
            last_turn: Mutex::new(None),
            latched_vault_ids: Mutex::new(HashSet::new()),
            dedup_winner: Mutex::new(std::collections::HashMap::new()),
            dedup_winners_seen: Mutex::new(std::collections::HashMap::new()),
            cookie_lifetimes: Mutex::new(cookie_lifetime::CookieLifetimes::default()),
            #[cfg(test)]
            backoffs_cleared: std::sync::atomic::AtomicU64::new(0),
            credential_source: None,
            vault_handle_loader: None,
            live_config: None,
            saved_resets: saved_resets::desk::Desk::new(scheduler_now()),
            snapshots_taken: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Feed one completed fetch into the cookie lifetime record, and announce a
    /// deposited cookie's first rejection with how long it had worked.
    ///
    /// Only vault cookie credentials are recorded: a browser-read cookie is the
    /// user's live session, which the user's own browsing keeps refreshing, so
    /// its rejection says nothing about how long a static copy survives.
    fn note_cookie_lifetime(&self, handle: &CredentialHandle, next: &refresh::ProviderSlot) {
        let Some(credential_id) = handle
            .vault_credential_id()
            .filter(|id| id.starts_with("cookie:"))
        else {
            return;
        };
        let served = next
            .entry
            .as_ref()
            .is_some_and(|entry| entry.error.is_none());
        let rejected = next.error_class == Some("credential_rejected");
        if !served && !rejected {
            return;
        }
        let record_version = self
            .vault_handle_loader
            .as_ref()
            .and_then(|loader| loader.snapshot())
            .and_then(|snapshot| {
                snapshot
                    .rows
                    .iter()
                    .find(|row| row.credential_id == credential_id)
                    .map(|row| row.record_version)
            });
        let Ok(mut lifetimes) = self.cookie_lifetimes.lock() else {
            return;
        };
        if let cookie_lifetime::LifetimeEvent::FirstRejection {
            record_version,
            age,
        } = lifetimes.observe(
            credential_id,
            record_version,
            served,
            rejected,
            scheduler_now(),
        ) {
            eprintln!(
                "{LOG_TAG} deposited cookie {credential_id} (version {}) first rejected after \
                 working {} since first served",
                record_version.map_or_else(|| "unknown".to_string(), |v| v.to_string()),
                cookie_lifetime::render_age(age),
            );
        }
    }
    /// The default registry: every provider we support.
    ///
    /// `config` is the live handle when the caller reloads it (the module
    /// does), or a plain config when nothing will change it. Providers keep the
    /// handle, not a copy, so a reload reaches their next decision.
    pub fn with_defaults(
        config: impl Into<config::LiveQuotaConfig>,
        credential_source: Option<Arc<dyn CredentialSource>>,
    ) -> Self {
        let config: config::LiveQuotaConfig = config.into();
        let vault_handle_loader = Arc::new(vault_handles::VaultHandleLoader::default());
        let mut registry = Self::new(vec![
            Box::new(codex::CodexProvider::new_with_handle_loader(
                config.clone(),
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(anthropic::AnthropicProvider::new_with_handle_loader(
                config.clone(),
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(
                claude_console::ClaudeConsoleProvider::new_with_handle_loader(
                    credential_source.clone(),
                    Arc::clone(&vault_handle_loader),
                ),
            ),
            Box::new(antigravity::AntigravityProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(codebuff::CodebuffProvider::new()),
            Box::new(copilot::CopilotProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(cursor::CursorProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(deepseek::DeepSeekProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(doubao::DoubaoProvider::new()),
            Box::new(elevenlabs::ElevenLabsProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(factory::FactoryProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(grok::GrokProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(jetbrains::JetBrainsProvider::new()),
            Box::new(kimi::KimiProvider::new()),
            Box::new(
                kimi_for_coding::KimiForCodingProvider::new_with_handle_loader(
                    credential_source.clone(),
                    Arc::clone(&vault_handle_loader),
                ),
            ),
            Box::new(clinepass::ClinePassProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(langdock::LangdockProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(opendesign::OpenDesignProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(typesafe::TypeSafeProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(llmproxy::LlmProxyProvider::new()),
            Box::new(manus::ManusProvider::new()),
            Box::new(mimo::MimoProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(minimax::MinimaxProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(muse::MuseProvider::new_with_handle_loader(
                config.clone(),
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(neuralwatt::NeuralWattProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(ollama::OllamaProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(opencode::OpenCodeProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(opencodego::OpenCodeGoProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(
                openai_platform::OpenAIPlatformProvider::new_with_handle_loader(
                    credential_source.clone(),
                    Arc::clone(&vault_handle_loader),
                ),
            ),
            Box::new(openrouter::OpenRouterProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(qoder::QoderProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(qwen_cloud::QwenCloudProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(sakana::SakanaProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(stepfun::StepFunProvider::new()),
            Box::new(sub2api::Sub2ApiProvider::new()),
            Box::new(warp::WarpProvider::new()),
            Box::new(synthetic::SyntheticProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(zai::ZaiProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(zenmux::ZenMuxProvider::new()),
            Box::new(kilo::KiloProvider::new()),
            Box::new(alibaba::AlibabaProvider::new()),
            Box::new(amp::AmpProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(vercel::VercelProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(vercel_budget::VercelBudgetProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(soniox::SonioxProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(siliconflow::SiliconFlowProvider::new_with_handle_loader(
                siliconflow::Region::International,
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(siliconflow::SiliconFlowProvider::new_with_handle_loader(
                siliconflow::Region::China,
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(abliteration::AbliterationProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(litellm::LiteLLMProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
                config.clone(),
            )),
            Box::new(traecn::TraeCnProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(chatbox::ChatboxProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(tripo::TripoProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(meshy::MeshyProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(
                trustedrouter::TrustedRouterProvider::new_with_handle_loader(
                    credential_source.clone(),
                    Arc::clone(&vault_handle_loader),
                ),
            ),
            Box::new(morse::MorseProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(venice::VeniceProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
            Box::new(mistral::MistralProvider::new_with_handle_loader(
                credential_source.clone(),
                Arc::clone(&vault_handle_loader),
            )),
        ]);
        // A real source means the empty mapping is "not answered yet" until the
        // first enumeration returns, not "this host holds no vault credentials".
        // Without a source the loader stays in its default no-vault state.
        if credential_source.is_some() {
            vault_handle_loader.await_first_answer();
        }
        registry.credential_source = credential_source;
        registry.vault_handle_loader = Some(vault_handle_loader);
        registry.live_config = Some(config);
        registry
    }

    /// Whether Codex uses saved resets by itself, by the shared rule or by the
    /// older settings. Its polls then keep their normal pace, because reply
    /// readings can't decide a use.
    pub(crate) fn codex_resets_armed(&self) -> bool {
        self.live_config.as_ref().is_some_and(|config| {
            config.codex().is_enabled()
                || config
                    .saved_reset_policy(codex::PROVIDER_NAME)
                    .rule()
                    .choice
                    .before_expiry()
        })
    }

    /// The live config this registry's providers read, if it was built with one.
    pub fn live_config(&self) -> Option<&config::LiveQuotaConfig> {
        self.live_config.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn attach_credential_source(&mut self, source: Arc<dyn CredentialSource>) {
        self.credential_source = Some(source);
    }

    #[cfg(test)]
    pub(crate) fn attach_vault_handle_loader(
        &mut self,
        loader: Arc<vault_handles::VaultHandleLoader>,
    ) {
        self.vault_handle_loader = Some(loader);
    }

    /// Give this registry a vault listing without a vault behind it, so a test
    /// in another crate can stage what the vault says about its sign-ins (for
    /// example the people of a ChatGPT workspace). Providers keep enumerating
    /// their own handles; only the registry reads this listing.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn install_vault_listing_for_test(&mut self, snapshot: credential_source::ScopedSnapshot) {
        let loader = Arc::new(vault_handles::VaultHandleLoader::default());
        loader.install_snapshot(snapshot, std::time::Instant::now());
        self.vault_handle_loader = Some(loader);
    }

    /// The slot store, for diagnostics that must stage a specific slot state.
    ///
    /// A few states this module must answer for are reachable only through a
    /// sequence of upstream conditions -- an account whose identity stopped
    /// being confirmable, a credential replaced between two turns. Waiting for
    /// them costs a refresh interval each, so a tool that renders reference
    /// output for consumers stages them directly.
    ///
    /// Staging a slot bypasses the transitions that normally produce it, so a
    /// state set here is only as faithful as the setter. Everything downstream
    /// of the slot -- the emission gate, the completeness claim, the envelope --
    /// is the shipping path.
    pub fn slot_store(&self) -> &Mutex<SlotStore> {
        &self.store
    }

    /// Provider names registered, for discovery and observability.
    pub fn provider_names(&self) -> Vec<&str> {
        self.providers
            .iter()
            .map(|provider| provider.name.as_str())
            .collect()
    }

    /// Names of the providers that authenticate with a web session cookie.
    ///
    /// Derived from the same predicate the stale-login health metric counts, so
    /// a caller asking "who is in the cookie cohort" cannot get a different
    /// answer from the one the metric is sized against.
    #[cfg(test)]
    fn cookie_based_provider_names(&self) -> Vec<&str> {
        self.providers
            .iter()
            .filter(|provider| provider.fetcher.is_cookie_based())
            .map(|provider| provider.name.as_str())
            .collect()
    }

    /// Providers that enumerate a NON-VAULT lane beside their vault handles, as
    /// observed right now on this host.
    ///
    /// A checker asserting "a configured vault handle must produce a `vault`-sourced
    /// row" is wrong about exactly these: a second lane can legitimately win the
    /// read-time dedup, so the row carries the other lane's source and the check
    /// cries wolf on a working provider.
    ///
    /// DERIVED, BECAUSE THE STORED VERSION WENT STALE THE DAY IT WAS WRITTEN AGAINST.
    /// `vault-lanes` held this as a hardcoded table of provider names and prose
    /// reasons. One entry (grok) described behaviour that a custody change removed
    /// hours later, so the checker kept exempting a provider it could by then check
    /// -- reported by an operator reading the checker's own output against the
    /// commit that invalidated it. The exemption failed safe (it under-reported
    /// coverage) and was therefore invisible: `checked 4 of 6` looks like a fact
    /// about the host rather than a fact about a table nobody re-read.
    ///
    /// Asking the providers removes the premise entirely rather than correcting it.
    /// Same reasoning as [`Self::cookie_based_provider_names`]: a caller and a
    /// mechanism that disagree are worse than either alone.
    ///
    /// Enumeration reads local credential files and the installed scoped vault
    /// snapshot, so the answer is specific to this host and this moment. A
    /// provider whose handles cannot be enumerated is OMITTED rather than assumed
    /// dual-lane: a checker that skips on an unreadable config is the failure this
    /// exists to catch, wearing the costume of an exemption.
    #[cfg(test)]
    fn providers_with_a_lane_beside_vault(&self) -> Vec<&str> {
        self.providers
            .iter()
            .filter(|provider| {
                let Ok(handles) = provider.fetcher.handles() else {
                    return false;
                };
                let (vault, other): (Vec<_>, Vec<_>) =
                    handles.iter().partition(|handle| handle.is_vault());
                !vault.is_empty() && !other.is_empty()
            })
            .map(|provider| provider.name.as_str())
            .collect()
    }

    /// Accounts the vault holds for `provider`, normalised, for the providers
    /// whose failing non-vault lanes must not speak for a vault account. Empty
    /// for every other provider, and when no vault is wired.
    fn vault_held_accounts(loader: Option<&VaultHandleLoader>, provider: &str) -> HashSet<String> {
        if provider != codex::PROVIDER_NAME {
            return HashSet::new();
        }
        let Some(loader) = loader else {
            return HashSet::new();
        };
        loader
            .account_ids_for_provider(provider)
            .into_iter()
            .filter_map(|account| codex::canonical_account_id(Some(account)))
            .collect()
    }

    /// What the vault says about the people of the Codex workspace `account`.
    /// Not known for every account when no vault is wired.
    fn codex_workspace_people(&self, account: &str) -> vault_handles::CodexWorkspacePeople {
        match self.vault_handle_loader.as_ref() {
            Some(loader) => loader.codex_workspace_people(account),
            None => vault_handles::CodexWorkspacePeople::NotKnown,
        }
    }

    /// Whether `provider` is Codex and the vault knows every person of the
    /// workspace `account`, so the workspace is published one row per person.
    fn codex_people_known(&self, provider: &str, account: &str) -> bool {
        provider == codex::PROVIDER_NAME
            && self.codex_workspace_people(account) != vault_handles::CodexWorkspacePeople::NotKnown
    }

    /// The person the slot `key` publishes `account` for: its seat's person
    /// for a Codex vault sign-in in a workspace whose people are known, `None`
    /// for every other slot (other providers, the local lane, a merged
    /// workspace).
    fn codex_seat_person(&self, key: &SlotKey, account: &str) -> Option<String> {
        Self::codex_seat_person_in(self.vault_handle_loader.as_deref(), key, account)
    }

    fn codex_seat_person_in(
        loader: Option<&VaultHandleLoader>,
        key: &SlotKey,
        account: &str,
    ) -> Option<String> {
        if key.provider != codex::PROVIDER_NAME {
            return None;
        }
        let credential_id = key.handle.vault_credential_id()?;
        loader?.codex_seat_person(credential_id, account)
    }

    /// The name under which `provider`'s account goes out.
    ///
    /// Antigravity's accounts are told apart by the address in lower case. Other
    /// modules find an account by comparing its name with the vault's listing byte
    /// for byte, so an address that the vault lists goes out in the vault's
    /// spelling, whichever lane read it. It's looked up when the name goes out and
    /// not when a lane is read: the lanes are read at different times, and a name
    /// from before a change of the listing would show the account twice.
    fn published_account(&self, provider: &str, account: &str) -> String {
        Self::published_account_in(self.vault_handle_loader.as_deref(), provider, account)
    }

    fn published_account_in(
        loader: Option<&VaultHandleLoader>,
        provider: &str,
        account: &str,
    ) -> String {
        if provider == antigravity::PROVIDER_NAME {
            let listed = loader.and_then(|loader| {
                loader.listed_account(provider, |listed| {
                    antigravity::account_key(listed).as_deref() == Some(account)
                })
            });
            if let Some(listed) = listed {
                return listed;
            }
        }
        account.to_string()
    }

    /// Serve usage exclusively from active slot snapshots, discarding the
    /// completeness claim.
    ///
    /// If any active handle lacks a resolved account label, one unlabeled
    /// representative is selected by freshness and health, preferring local on a
    /// tie. Once every handle resolves, entries are labeled and duplicate accounts
    /// are collapsed. A label transition without successful usage remains
    /// unavailable.
    pub async fn get_usage(&self, provider_filter: Option<&str>) -> Vec<ProviderUsage> {
        self.usage_snapshot(provider_filter).await.entries
    }

    /// Spend one saved reset for `provider`'s `account` on a caller's request.
    ///
    /// Codex and Claude spend saved resets. `kind` names which kind of Claude
    /// reset to spend (one of [`claude_resets::KINDS`]); Codex has one kind and
    /// ignores it.
    ///
    /// `person_id` names the seat of a Codex workspace published one row per
    /// person. It is required when the workspace has two or more known people
    /// ([`codex_resets::SavedResetError::PersonRequired`]), and a person the
    /// account's rows don't carry is an unknown account: a named person is
    /// never widened to the whole workspace. Ignored for Claude.
    ///
    /// The apps drop a request whose account is unknown, so that is said only
    /// once the owner of every sign-in of the provider is known. Before that the
    /// answer is `ProviderUnavailable`, and they send the same request again.
    pub async fn use_saved_reset(
        &self,
        provider: &str,
        account: &str,
        person_id: Option<&str>,
        request_id: &str,
        kind: Option<&str>,
    ) -> Result<
        (codex_resets::ConsumeOutcome, chrono::DateTime<chrono::Utc>),
        codex_resets::SavedResetError,
    > {
        use codex_resets::SavedResetError;
        if provider != codex::PROVIDER_NAME && provider != anthropic::PROVIDER_NAME {
            return Err(SavedResetError::UnsupportedProvider);
        }
        let fetcher = self
            .providers
            .iter()
            .find(|p| p.name == provider)
            .ok_or(SavedResetError::UnknownAccount)?;
        // The journal answers a repeat before anybody looks for a sign-in. Right
        // after a start none has a reading yet, and a repeat that is told that the
        // account is unknown would be given up.
        let mut person = person_id
            .filter(|_| provider == codex::PROVIDER_NAME)
            .map(str::to_string);
        if let Some(journal) = fetcher.fetcher.reset_journal() {
            use codex_resets::KnownRequest;
            match journal.known_request(provider, account, person.as_deref(), request_id) {
                Ok(Some(KnownRequest::Answered(outcome, at))) => return Ok((outcome, at)),
                Ok(Some(KnownRequest::Unfinished { person_id })) => person = person.or(person_id),
                Ok(None) => {}
                Err(error) => return Err(SavedResetError::ProviderUnavailable(error.to_string())),
            }
        }
        // Decided before any credential is read, so a refusal spends nothing.
        let seat_person = if provider == codex::PROVIDER_NAME {
            match self.codex_workspace_people(account) {
                vault_handles::CodexWorkspacePeople::NotKnown if person.is_some() => {
                    // The caller named nobody, so the person is the journal's: the
                    // workspace was split when this request was first sent. Its
                    // account is still here, and it may have been carried out.
                    let account_is_here =
                        person_id.is_none() && self.holds_account(provider, account);
                    return Err(if account_is_here {
                        SavedResetError::ProviderUnavailable(
                            "the request was for one person of the workspace".into(),
                        )
                    } else {
                        self.missing_account(provider)
                    });
                }
                vault_handles::CodexWorkspacePeople::NotKnown => None,
                vault_handles::CodexWorkspacePeople::Known(people) => match person {
                    Some(person) if people.contains(&person) => Some(person),
                    Some(_) => return Err(self.missing_account(provider)),
                    None if people.len() > 1 => return Err(SavedResetError::PersonRequired),
                    // One known person: the account is one row, as before seats.
                    None => people.into_iter().next(),
                },
            }
        } else {
            None
        };
        let selected = {
            let store = self.store.lock().unwrap_or_else(|p| p.into_inner());
            let slots = store.snapshot();
            let same_account = slots.iter().filter_map(|(key, slot)| {
                if key.provider != provider || slot.label_in_flux {
                    return None;
                }
                let entry = slot.entry.as_ref()?;
                let id = slot.observation.as_ref()?.account_id.as_ref()?;
                (entry.account.as_deref() == Some(account)
                    && self.codex_seat_person(key, id) == seat_person)
                    .then_some((key, slot, id))
            });
            // A repeat may get another sign-in than the first request did. The
            // journal goes by the account, so it continues the same request.
            same_account
                .min_by(|left, right| serving_order((left.0, left.1), (right.0, right.1)))
                .map(|(key, _, id)| (key.clone(), id.clone()))
        };
        let Some((key, id)) = selected else {
            return Err(if self.holds_account(provider, account) {
                SavedResetError::ProviderUnavailable("the account can't be read now".into())
            } else {
                self.missing_account(provider)
            });
        };
        let result = fetcher
            .fetcher
            .use_saved_reset(&key.handle, &id, seat_person.as_deref(), request_id, kind)
            .await;
        // The sign-in that was asked is gone or somebody else's since its last poll.
        let replaced = matches!(result.result, Err(SavedResetError::UnknownAccount));
        if !(result.consume_attempted || replaced) {
            return result.result;
        }
        let held_by_another = {
            let mut store = self.store.lock().unwrap_or_else(|p| p.into_inner());
            store.mark_account_due(provider, &id, scheduler_now());
            store.snapshot().iter().any(|(other, slot)| {
                other != &key
                    && other.provider == provider
                    && slot.account_id() == Some(id.as_str())
                    && self.codex_seat_person(other, &id) == seat_person
            })
        };
        self.saved_resets.want_turn();
        match replaced {
            false => result.result,
            // After that poll, a repeat finds the other sign-in.
            true if held_by_another => Err(SavedResetError::ProviderUnavailable(
                "the sign-in was replaced".into(),
            )),
            true => Err(self.missing_account(provider)),
        }
    }

    /// Whether `provider` has more than one account, counted like its entries:
    /// two sign-ins of one account are one, and one that couldn't say whose it is
    /// may be another.
    pub fn has_several_accounts(&self, provider: &str) -> bool {
        let store = self.store.lock().unwrap_or_else(|p| p.into_inner());
        let accounts: HashSet<_> = store
            .snapshot()
            .into_iter()
            .filter(|(key, slot)| {
                key.provider == provider && slot.error_class != Some("credential_absent")
            })
            .map(|(key, slot)| match slot.account_id() {
                Some(account) => (account.to_string(), self.codex_seat_person(&key, account)),
                None => (key.handle.stable_id().to_string(), None),
            })
            .collect();
        accounts.len() > 1
    }

    /// Whether the vault lists `account` for `provider`, or a sign-in was read
    /// as its, whatever became of it since.
    fn holds_account(&self, provider: &str, account: &str) -> bool {
        let listed = self.vault_handle_loader.as_ref().is_some_and(|loader| {
            loader
                .account_ids_for_provider(provider)
                .iter()
                .any(|id| id.trim() == account)
        });
        let store = self.store.lock().unwrap_or_else(|p| p.into_inner());
        listed
            || store
                .snapshot()
                .iter()
                .any(|(key, slot)| key.provider == provider && slot.account_id() == Some(account))
    }

    /// The refusal for an account that no sign-in was found for. While the owner
    /// of one of the provider's sign-ins isn't known, it may be this account, and
    /// the caller has to keep its request.
    fn missing_account(&self, provider: &str) -> codex_resets::SavedResetError {
        use vault_handles::VaultHandleState;
        let loader = self.vault_handle_loader.as_deref();
        // `NoVault` with a failure is a vault that has only refused so far, or that
        // isn't running, unless this is a computer without one.
        let vault_answered = loader.is_none_or(|loader| match loader.handle_state() {
            VaultHandleState::Answered => true,
            VaultHandleState::NoVault => {
                loader.no_vault_here() || loader.enumeration_failure().is_none()
            }
            VaultHandleState::Awaiting => false,
        });
        let named_by_vault: HashSet<String> = loader
            .and_then(vault_handles::VaultHandleLoader::snapshot)
            .map(|snapshot| snapshot.rows)
            .unwrap_or_default()
            .into_iter()
            .filter(|row| {
                row.account_id
                    .as_deref()
                    .is_some_and(|id| !id.trim().is_empty())
            })
            .map(|row| row.credential_id)
            .collect();
        let store = self.store.lock().unwrap_or_else(|p| p.into_inner());
        let all_known = vault_answered
            && store.enumeration_succeeded(provider)
            && store
                .snapshot()
                .iter()
                .filter(|(key, _)| key.provider == provider)
                .all(|(key, slot)| {
                    // Nobody is signed in there, so there is no account to know.
                    slot.error_class == Some("credential_absent")
                        || (slot.account_id().is_some() && !slot.label_in_flux)
                        || key
                            .handle
                            .vault_credential_id()
                            .is_some_and(|id| named_by_vault.contains(id))
                });
        if all_known {
            codex_resets::SavedResetError::UnknownAccount
        } else {
            codex_resets::SavedResetError::ProviderUnavailable(
                "not every sign-in has been read yet".into(),
            )
        }
    }

    /// Serve usage together with the providers whose account set is complete.
    ///
    /// The completeness claim is built by the SAME walk that emits the entries,
    /// rather than computed separately from the same slots. A second predicate
    /// over the same data is free to drift from the one that actually governs
    /// emission, and a claim that disagrees with the entries beside it is worse
    /// than no claim at all: it authorises a consumer to delete accounts the
    /// array does not support.
    pub async fn usage_snapshot(&self, provider_filter: Option<&str>) -> UsageSnapshot {
        let (mut snapshot, enumerated_ok, refused_deposits, vault, number) = {
            let store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let vault = self
                .vault_handle_loader
                .as_ref()
                .map(|loader| loader.capture_listing());
            let vault_unconfirmed = vault.as_ref().is_some_and(|listing| {
                !listing.no_vault_here()
                    && (listing.handle_state() != vault_handles::VaultHandleState::Answered
                        || listing.listing_generation() != store.vault_listing_generation)
            });
            let enumerated_ok: Vec<bool> = self
                .providers
                .iter()
                .map(|provider| {
                    store.enumeration_succeeded(&provider.name)
                        && !(vault_unconfirmed && vault_handles::reads_from_vault(&provider.name))
                })
                .collect();
            // Under the lock, so the numbers follow the states they were taken of.
            let number = self
                .snapshots_taken
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            (
                store.snapshot(),
                enumerated_ok,
                store.refused_deposits().clone(),
                vault,
                number,
            )
        };
        let vault = vault.as_ref();
        // The published figure is OpenAI's own unless `codex.auto_use_resets` is
        // on and `codex.saved_resets` is absent. Checked here too, because a poll
        // from before a change of the settings may still carry the relaxation.
        let codex_unrelaxed = self
            .live_config
            .as_ref()
            .is_some_and(|config| !config.codex().is_enabled());
        let read_at = chrono::Utc::now();
        for (key, slot) in &mut snapshot {
            withhold_expired_reading(key, slot, read_at);
            slot.relax_eligible &= !(codex_unrelaxed && key.provider == codex::PROVIDER_NAME);
            // Read before the mutable borrow: the disclosure describes the SLOT,
            // and the entry it lands on is a clone of an earlier successful read.
            // The WALL reading taken at the success, not a monotonic age added to
            // a startup anchor. The anchor form fell behind real time by exactly
            // any suspended duration, permanently, because `Instant` on macOS is
            // `CLOCK_UPTIME_RAW` -- a clock std documents as not incrementing
            // while the system is asleep. A lid-close made a healthy module
            // publish ancient timestamps until it was restarted.
            let fetched_at = slot.last_success_wall.map(rfc3339_canonical);
            let stale = staleness_disclosure(slot);
            if let Some(entry) = slot.entry.as_mut() {
                #[cfg(test)]
                before_fetched_at_format();
                entry.fetched_at = fetched_at;
                entry.stale = stale;
            }
        }
        let provider_index: HashMap<&str, usize> = self
            .providers
            .iter()
            .enumerate()
            .map(|(index, provider)| (provider.name.as_str(), index))
            .collect();
        snapshot.sort_by(|(left, _), (right, _)| {
            let left_index = provider_index
                .get(left.provider.as_str())
                .copied()
                .unwrap_or(usize::MAX);
            let right_index = provider_index
                .get(right.provider.as_str())
                .copied()
                .unwrap_or(usize::MAX);
            left_index
                .cmp(&right_index)
                .then_with(|| left.handle.sort_cmp(&right.handle))
        });

        let read_now = scheduler_now();
        let mut out = Vec::new();
        let mut complete_providers = Vec::new();
        for (index, provider) in self.providers.iter().enumerate() {
            let name = provider.name.as_str();
            if provider_filter.is_some_and(|filter| filter != name) {
                continue;
            }
            // A provider can only claim completeness on the strength of a
            // handle enumeration that SUCCEEDED. A failed one keeps the previous
            // slots, which may name accounts that no longer exist and cannot
            // name any that were added, so it is silent about the account set
            // rather than confirming it.
            let enumeration_succeeded = enumerated_ok[index];
            let refused = refused_deposits
                .get(name)
                .map(|refused| refused_deposits_entry(name, refused));
            let slots: Vec<_> = snapshot
                .iter()
                .filter(|(key, _)| key.provider == name)
                .collect();
            if slots.is_empty() {
                out.extend(refused);
                // A successful enumeration that returned no handles is a
                // statement that this provider has no accounts, and it is the
                // only way a consumer is ever authorised to clear one. Keying
                // completeness on having at least one slot instead would make
                // that unrepresentable -- the exact case the signal exists for.
                if enumeration_succeeded {
                    complete_providers.push(name.to_string());
                }
                continue;
            }

            // A FAILING non-vault lane never speaks for an account the vault
            // holds. Codex keeps its local `auth.json` lane beside the vault
            // lanes on purpose: when the vault is down, a healthy local login is
            // the only thing still serving that account, so a SERVING local
            // entry is kept and deduplicated against the vault row as usual.
            // But a stale local login for the same account publishes
            // `credential_rejected`, and while the vault slot's label is in flux
            // (a vault restart, a cold boot) the vault slot is withheld and that
            // verdict becomes the account's only entry: a healthy account read
            // as rejected (insula#23). Dropping the degraded local entry leaves
            // the account unpublished for that window instead, the ordinary
            // not-yet-fetched shape of a vault account.
            //
            // The vault's accounts come from its retained snapshot, which
            // survives a failed listing, so they are known during exactly that
            // window. Only codex is filtered: it is the provider this was
            // observed on, and whose account ids are normalised identically on
            // both sides of the comparison.
            let vault_accounts = Self::vault_held_accounts(vault, name);
            let mut suppressed_accounts: Vec<&str> = Vec::new();
            let mut skipped_a_slot = false;
            let slots: Vec<_> = slots
                .into_iter()
                .filter(|(key, slot)| {
                    let degraded = slot
                        .entry
                        .as_ref()
                        .is_some_and(|entry| entry.usage.is_none());
                    let held_by_vault = slot
                        .account_id()
                        .and_then(|account| codex::canonical_account_id(Some(account.to_string())))
                        .is_some_and(|account| vault_accounts.contains(&account));
                    if degraded && held_by_vault && !key.handle.is_vault() {
                        suppressed_accounts.extend(slot.account_id());
                        return false;
                    }
                    // A workspace whose people the vault knows is published one
                    // row per person, and the local lane carries no person: kept,
                    // it would add a personless row beside the seats, a second
                    // reading of an allowance a seat already publishes. So it
                    // never speaks for such a workspace, serving or not.
                    if !key.handle.is_vault()
                        && slot.account_id().is_some_and(|account| {
                            name == codex::PROVIDER_NAME
                                && vault.is_some_and(|listing| {
                                    listing.codex_workspace_people(account)
                                        != vault_handles::CodexWorkspacePeople::NotKnown
                                })
                        })
                    {
                        suppressed_accounts.extend(slot.account_id());
                        return false;
                    }
                    // A listing can change the seat before the next fetch. Do
                    // not serve that credential's earlier reading in the gap.
                    if name == codex::PROVIDER_NAME
                        && slot.entry.as_ref().is_some_and(|entry| {
                            entry.usage.is_some()
                                && slot.account_id().is_some_and(|account| {
                                    entry.person_id
                                        != Self::codex_seat_person_in(vault, key, account)
                                })
                        })
                    {
                        skipped_a_slot = true;
                        return false;
                    }
                    true
                })
                .collect();
            if slots.is_empty() {
                // Every slot was a suppressed failure: the provider publishes
                // nothing and, having left accounts out, claims no completeness.
                continue;
            }

            // An unresolved handle only has to suppress its siblings when it
            // could BE one of them. A handle serving usage without an identity
            // may be the same account as a labeled sibling -- a local lane
            // beside a vault lane commonly is -- and publishing both would count
            // one account's capacity twice, which is worse than publishing it
            // once without a label.
            //
            // A handle carrying only an error has no capacity to double-count,
            // by construction: a degraded entry has no usage. So it cannot
            // create that ambiguity, and collapsing the provider for it costs
            // every healthy sibling its identity to guard against nothing. That
            // is the state a handle reaches when the credential behind it is
            // removed and the handle is left configured -- permanent, silent,
            // and previously enough to blind an entire provider.
            let ambiguous_capacity = slots.iter().any(|(_, slot)| {
                slot.account_id().is_none()
                    && slot
                        .entry
                        .as_ref()
                        .is_some_and(|entry| entry.usage.is_some())
            });
            if ambiguous_capacity {
                let primary = slots.iter().filter(|(_, slot)| !slot.label_in_flux).min_by(
                    |(left_key, left_slot), (right_key, right_slot)| {
                        let rank = |slot: &ProviderSlot| {
                            let healthy = slot.entry.as_ref().is_some_and(|entry| {
                                entry.error.is_none() && entry.usage.is_some()
                            });
                            match (healthy, slot.is_fresh(read_now), slot.entry.is_some()) {
                                (true, true, _) => 0u8,
                                (true, false, _) => 1,
                                (false, _, true) => 2,
                                (false, _, false) => 3,
                            }
                        };
                        rank(left_slot)
                            .cmp(&rank(right_slot))
                            .then_with(|| {
                                right_key.handle.is_local().cmp(&left_key.handle.is_local())
                            })
                            .then_with(|| {
                                left_key
                                    .handle
                                    .stable_id()
                                    .cmp(right_key.handle.stable_id())
                            })
                    },
                );
                if let Some((primary_key, primary)) = primary {
                    if let Some(mut entry) = primary.entry.clone() {
                        entry.account = None;
                        entry.person_id = None;
                        entry.api_provider = api_provider_for_slot(primary_key);
                        entry.credential_ref = credential_ref(primary_key);
                        relax_usage_for_read(&mut entry, primary, read_now);
                        out.push(entry);
                    }
                }
                continue;
            }

            // Keyed by account and person: two seats of one ChatGPT workspace
            // are two allowances and are never folded together, while two
            // sign-ins of the same seat (a copy and its original) are.
            let mut candidates: HashMap<(String, Option<String>), (&SlotKey, &ProviderSlot)> =
                HashMap::new();
            let mut contenders: HashMap<(String, Option<String>), Vec<Lane<'_>>> = HashMap::new();
            // A slot that is skipped is an
            // account this response does not mention, and a consumer cannot tell
            // that from the account having been removed -- so any skip forfeits
            // the completeness claim.
            let mut unidentified: Vec<(&SlotKey, &ProviderSlot)> = Vec::new();
            for (key, slot) in slots {
                let Some(entry) = slot.entry.as_ref() else {
                    skipped_a_slot = true;
                    continue;
                };
                if slot.label_in_flux {
                    // Identity is unverified, so this slot never contributes a
                    // LABELED entry and never counts toward completeness.
                    skipped_a_slot = true;
                    // A usage-bearing entry is withheld entirely: serving one
                    // account's readings under another's credential is the whole
                    // reason the flux fence exists.
                    //
                    // A VERDICT is not withheld. A degraded entry carries no
                    // account, no account_info and no usage, so there is nothing
                    // for it to mis-attribute -- and dropping it publishes the
                    // ABSENT shape for a credential this module reached and
                    // concluded was unusable. The contract rules those apart, and
                    // absence is the calmest reading a consumer can take: measured
                    // at 285 seconds of a dead credential looking not-yet-fetched
                    // (insula#8). It joins the unlabeled representatives below,
                    // which is where an entry with a real error and no identity
                    // already belongs.
                    if entry.usage.is_none() {
                        unidentified.push((key, slot));
                    }
                    continue;
                }
                let Some(account_id) = slot.account_id() else {
                    // Identity-less and carrying no usage, or this branch would
                    // not have been taken. Held back for a single unlabeled
                    // representative below rather than emitted per handle: two
                    // unlabeled entries for one provider are indistinguishable
                    // from two accounts to a consumer.
                    unidentified.push((key, slot));
                    skipped_a_slot = true;
                    continue;
                };
                // Prefer the better service status, then the more recent
                // observation. Two handles can resolve the SAME account (a local
                // lane beside a vault lane, or two vault handles), and when both
                // are serving stale data the newer snapshot is the one worth
                // showing: comparing status alone leaves them tied, so the winner
                // would be decided by handle order and could be arbitrarily older.
                //
                // Recency, not the reported figure. A snapshot is preferred
                // because it describes the account more recently, and the older
                // one may describe a state the account has already left. Usage
                // usually grows within a window -- so the older snapshot usually
                // understates pressure -- but a window that resets between the
                // two fetches makes the newer figure lower, and it is still the
                // one to serve. Choosing by the figure instead would pin the
                // account at its pre-reset percent until the older handle
                // succeeded again.
                // ORDERED BY WHEN THE READING WAS TAKEN, NOT WHEN WE FETCHED IT.
                // Those were the same thing for every lane until a provider began
                // serving a value from a source it does not poll, and the comment
                // above -- "describes the account more recently" -- is the rule;
                // fetch completion was merely a proxy for it that used to hold.
                //
                // It broke loudly. Two slots resolving one account (a vault handle
                // and a plugin account of the same identity) each captured a
                // different snapshot of antigravity's editor cache, then alternated
                // as winner by whichever had fetched most recently -- publishing
                // four readings in rotation, a 19-point swing with no consumption
                // behind it, and a `fetchedAt` that stepped BACKWARDS by 56
                // minutes. Reported from outside as insula#17 across 100 snapshots.
                //
                // `last_success_wall` is the field we PUBLISH as `fetchedAt`, so
                // ordering on it makes the winner and its timestamp agree by
                // construction: the served entry is the newest reading, and a
                // stable account set cannot go backwards. Ordering on anything
                // else re-opens exactly this gap the moment another lane's value
                // time stops tracking its fetch time.
                //
                // WHEN THE READINGS ARE IDENTICAL THE CHOICE MUST BE STABLE, NOT
                // RECENT. Two slots holding the same cache snapshot carry the same
                // value and the same timestamp, so neither is a better answer --
                // but deciding by who polled last makes the winner flip every
                // cycle, and the winner's `source` label rides along. That is the
                // other half of insula#17: one reading published alternately as
                // `oauth` and `vault`, so a consumer counting vault-backed lanes
                // watched the count flap with nothing changing. It is how the
                // filer found the bug in the first place.
                //
                // So the final decider is the handle, which is arbitrary and
                // CONSTANT. Picking the same slot every tick is the whole property;
                // which slot it picks does not matter, because the readings agree.
                //
                // MONOTONIC FETCH TIME IS NOT A TIER HERE AT ALL, and having it as
                // one was the first fix's own bug. Reasoning that it could still
                // separate "two different readings sharing a wall stamp", I left it
                // above the stable key -- where it fired on exactly the case the
                // stable key exists for and flipped the winner anyway. Wall stamps
                // carry nanoseconds: two readings sharing one ARE one reading, and
                // there is nothing left for fetch time to separate. Caught only
                // because the test observed the flip through a fixture that gives
                // the two handles different source labels.
                let person = if entry.usage.is_some() {
                    entry.person_id.clone()
                } else {
                    Self::codex_seat_person_in(vault, key, account_id)
                };
                let seat = (account_id.to_string(), person);
                contenders
                    .entry(seat.clone())
                    .or_default()
                    .push((key, slot));
                if candidates
                    .get(&seat)
                    .is_none_or(|current| serving_order((key, slot), *current).is_lt())
                {
                    candidates.insert(seat, (key, slot));
                }
            }
            // ATTRIBUTE THE WINNER, for identities more than one slot competed for.
            //
            // Only where there was a contest: a single-slot account has no winner
            // worth naming, and logging one would put a line per account on every
            // poll, which is the cadence at which output stops being read.
            //
            // On change, for the same reason. The contest is re-run on every read
            // and its outcome is usually the same slot; what explains a downstream
            // anomaly is the moment it CHANGES -- a `fetchedAt` that steps
            // backwards, or a drop flagged non-continuous, is this line's event
            // seen from the other side.
            for (seat, (key, slot)) in &candidates {
                if contenders.get(seat).map_or(0, Vec::len) < 2 {
                    continue;
                }
                let account_id = codex_resets::seat_key(&seat.0, seat.1.as_deref());
                let winner = format!("{} [{}]", key.handle.stable_id(), key.provider);
                let Some(changed) = self.record_dedup_winner(&account_id, &winner) else {
                    continue;
                };
                // THE FIRST OBSERVATION IS ANNOUNCED TOO, unlike the per-lane
                // logger in antigravity.rs, and the difference is what the silence
                // would otherwise mean. There a first answer exists for EVERY
                // account, so announcing it is a line per account per restart --
                // noise shaped like an event. Here it exists only for an account
                // SEVERAL SLOTS COMPETE FOR, and that a contest exists at all is
                // the finding: without this, "no line" means EITHER nothing
                // contested this account OR the same slot kept winning, and a
                // diagnostic that merges those two readings is the defect this
                // whole line was added to fix.
                eprintln!(
                    "{tag} {provider} dedup winner for {account_id} {verb} \
                     {winner}, reading {reading} \
                     (several credentials resolve this account; the row follows \
                     whichever holds the newest reading)",
                    tag = LOG_TAG,
                    provider = name,
                    verb = if changed { "changed to" } else { "is" },
                    reading = slot
                        .last_success_wall
                        .map(rfc3339_canonical)
                        .unwrap_or_else(|| "none".to_string()),
                );
            }
            let candidates_published: HashSet<String> = candidates
                .keys()
                .map(|(account, _)| account.clone())
                .collect();
            let mut selected: Vec<_> = candidates.into_iter().collect();
            selected.sort_by(|(_, (left, _)), (_, (right, _))| left.handle.sort_cmp(&right.handle));
            for (seat, (key, slot)) in selected {
                if let Some(mut entry) = slot.entry.clone() {
                    if let Some(lanes) = contenders.get(&seat) {
                        fill_subscription_dates(&mut entry, lanes);
                    }
                    let (account_id, person_id) = seat;
                    entry.account = Some(Self::published_account_in(vault, name, &account_id));
                    entry.person_id = person_id;
                    entry.api_provider = api_provider_for_slot(key);
                    entry.credential_ref = credential_ref(key);
                    relax_usage_for_read(&mut entry, slot, read_now);
                    out.push(entry);
                }
            }
            // One entry for every handle that resolved nothing, so the failure
            // stays visible without asserting how many handles are behind it.
            // Emitting it keeps a dead handle reportable to an operator; the
            // alternative is a provider that renders perfectly while quietly
            // holding a credential that can never resolve again.
            //
            // Deposits that can't be told apart come first: a provider has at most
            // one unlabelled entry, and only a person can end this state.
            if let Some(entry) = refused {
                out.push(entry);
            } else if let Some((key, slot)) = unidentified
                .into_iter()
                .min_by(|(left, _), (right, _)| left.handle.sort_cmp(&right.handle))
            {
                if let Some(mut entry) = slot.entry.clone() {
                    entry.account = None;
                    entry.api_provider = api_provider_for_slot(key);
                    entry.credential_ref = credential_ref(key);
                    out.push(entry);
                }
            }
            // A suppressed failure is an omitted account unless another slot
            // (normally the vault's own) published that account anyway.
            if suppressed_accounts
                .iter()
                .any(|account| !candidates_published.contains(*account))
            {
                skipped_a_slot = true;
            }
            // Every slot contributed its account, so the emitted accounts ARE
            // the resolved inventory -- compared as a set, since two handles
            // resolving one account are collapsed on purpose and a count would
            // read that deliberate dedup as a missing account forever.
            if enumeration_succeeded && !skipped_a_slot {
                complete_providers.push(name.to_string());
            }
        }
        // Applied once, to the assembled array, rather than at each of the
        // twenty-odd sites that compute a percent: a single missed guard there
        // would publish a null that costs every consumer the whole response.
        model::drop_uncomputable_windows(&mut out);
        model::cap_overage(&mut out);
        // Same reasoning for length: an upstream-derived string long enough to
        // push the reply past the frame limit costs every provider's usage, not
        // just its own field.
        model::bound_wire_strings(&mut out);
        UsageSnapshot {
            entries: out,
            complete_providers,
            saved_reset_use: self.live_config.as_ref().map(|config| {
                saved_resets::PROVIDERS.map(|provider| (provider, config.saved_reset_use(provider)))
            }),
            number,
        }
    }

    /// A page of recently observed quota drops.
    ///
    /// Cache-only, like every other read here: it returns what the refresher has
    /// already recorded and never waits for a sweep.
    ///
    /// `since` is a sequence from a previous page. A consumer that has never
    /// polled passes `None` and gets everything retained. A consumer whose cursor
    /// predates `oldest_retained` has lost records, and can tell.
    pub async fn drop_page(&self, since: Option<u64>) -> store::DropPage {
        let store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        store.drop_page(since)
    }

    /// Ask the vault whether a replaced record can end a non-transient backoff.
    async fn poll_replaced_credentials(&self, now: Instant) {
        let Some(source) = self.credential_source.as_ref() else {
            return;
        };
        let eligible: Vec<(SlotKey, ProviderSlot)> = {
            let store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            store
                .snapshot()
                .into_iter()
                .filter(|(key, slot)| {
                    refresh::should_poll_credential_status(slot, &key.handle, now)
                })
                .collect()
        };
        for (key, slot) in eligible {
            let status = match &key.handle {
                CredentialHandle::Vault { credential_id, .. } => {
                    source.status_scoped(credential_id).await
                }
                CredentialHandle::ImplicitLocal | CredentialHandle::Named(_) => continue,
            };
            let next = match status {
                Ok(status) => refresh::apply_credential_status(&slot, &status, now),
                Err(_) => refresh::slot_after_status_error(&slot, now),
            };
            let mut store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            store.publish_if_current(&key, slot.incarnation, slot.attempt_sequence, next);
        }
    }

    /// Run one bounded scheduler turn using the production fetch deadline.
    pub async fn refresh_tick(&self, cancel: &CancellationToken) {
        self.refresh_tick_with_deadline(cancel, refresh::FETCH_DEADLINE)
            .await;
    }

    async fn refresh_tick_with_deadline(
        &self,
        cancel: &CancellationToken,
        fetch_deadline: Duration,
    ) {
        let turn = moment::Moment::now();
        let turn_start = turn.steady;
        let slept = self
            .last_turn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replace(turn)
            .is_some_and(|before| turn.unseen_since(before) >= refresh::SLEPT);
        let existing_vault: HashMap<String, Vec<CredentialHandle>> = {
            let store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut retained = HashMap::new();
            for (key, _) in store.snapshot() {
                if key.handle.is_vault() {
                    retained
                        .entry(key.provider)
                        .or_insert_with(Vec::new)
                        .push(key.handle);
                }
            }
            retained
        };

        let mut authoritative_vault_install = false;
        let mut reactivated_ids = HashSet::new();
        if let (Some(source), Some(loader)) = (
            self.credential_source.as_ref(),
            self.vault_handle_loader.as_ref(),
        ) {
            let listing = if slept {
                source.refresh_scoped_after_sleep().await
            } else {
                source.refresh_scoped().await
            };
            match listing {
                Some(Ok(snapshot)) => {
                    let installed = loader.install_snapshot(snapshot, turn_start);
                    authoritative_vault_install = installed.authoritative;
                    reactivated_ids = installed.reactivated_ids;
                }
                // No credential module on this daemon: there is no vault
                // inventory here, so a loader still waiting for its first answer
                // may let the local lanes serve.
                Some(Err(error @ VaultGetError::Unavailable)) => {
                    loader.mark_unavailable(format!("{error:?}"), turn_start)
                }
                // A vault that has granted this module nothing. Every start of a
                // new installation begins so, until the daemon recognises it.
                Some(Err(VaultGetError::NotFound)) => loader.note_refusal(turn_start),
                Some(Err(VaultGetError::Locked)) => {
                    loader.retain_after_failure(vault_handles::VAULT_LOCKED)
                }
                // No answer, or a vault that isn't ready (`module_warming`).
                Some(Err(error @ (VaultGetError::Transient | VaultGetError::Unreachable))) => {
                    loader.retain_without_answer(format!("{error:?}"))
                }
                // Anything else says nothing about what the vault holds. Keep
                // what is installed, and keep waiting if nothing is.
                Some(Err(error)) => loader.retain_after_failure(format!("{error:?}")),
                None => {
                    authoritative_vault_install =
                        loader.snapshot().is_some() && loader.enumeration_failure().is_none();
                }
            }
        }

        let listing = self
            .vault_handle_loader
            .as_ref()
            .map(|loader| loader.capture_listing());
        // Each provider either enumerated its full set (`Ok`) or failed, possibly
        // still naming handles it knows exist (`Err` with `known`).
        let mut partial: Vec<(&str, Vec<CredentialHandle>)> = Vec::new();
        let mut refused_deposits = HashMap::new();
        let enumerated: Vec<Option<Vec<CredentialHandle>>> = self
            .providers
            .iter()
            .map(|provider| {
                // The provider sees no usable key here and would turn to a local
                // one, which can belong to somebody else.
                let refused = self
                    .vault_handle_loader
                    .as_ref()
                    .and_then(|loader| loader.refused_deposits(&provider.name))
                    .filter(|(refused, _)| !provider.fetcher.own_key_replaces(refused.family));
                if let Some((refused, readable)) = refused {
                    refused_deposits.insert(provider.name.clone(), refused);
                    return Some(readable);
                }
                match std::panic::catch_unwind(AssertUnwindSafe(|| provider.fetcher.handles())) {
                    Ok(Ok(mut handles)) => {
                        if !authoritative_vault_install {
                            if let Some(retained) = existing_vault.get(&provider.name) {
                                handles.extend(retained.iter().cloned());
                            }
                        }
                        handles.sort_by(CredentialHandle::sort_cmp);
                        handles.dedup();
                        Some(handles)
                    }
                    Ok(Err(error)) => {
                        if !error.known().is_empty() {
                            partial.push((provider.name.as_str(), error.known().to_vec()));
                        }
                        None
                    }
                    Err(_) => None,
                }
            })
            .collect();

        let authoritative =
            AuthoritativeHandles::new(self.providers.iter().zip(enumerated.iter()).filter_map(
                |(provider, handles)| {
                    handles
                        .as_deref()
                        .map(|handles| (provider.name.as_str(), handles))
                },
            ));
        let vault_listing = listing.as_ref().and_then(VaultHandleLoader::snapshot);
        let listed_rows: HashMap<_, _> = vault_listing
            .iter()
            .flat_map(|listing| &listing.rows)
            .map(|row| (row.credential_id.as_str(), row))
            .collect();
        {
            let mut store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            store.reconcile_batch(&authoritative, turn_start);
            store.vault_listing_generation = listing
                .as_ref()
                .map_or(0, VaultHandleLoader::listing_generation);
            if let Some(listing) = listing.as_ref() {
                let listed_at = moment::Moment::now();
                for (provider, handles) in [
                    ("codex", listing.codex_handles()),
                    ("claude", listing.anthropic_handles()),
                ] {
                    for handle in handles.into_iter().flatten() {
                        let Some(id) = handle.vault_credential_id() else {
                            continue;
                        };
                        let Some(row) = listed_rows.get(id) else {
                            continue;
                        };
                        if let Some(account) = listed_account_id(provider, row) {
                            store
                                .reply_identities
                                .entry(id.to_owned())
                                .or_default()
                                .note(
                                    account,
                                    row.person_id.clone().filter(|_| provider == "codex"),
                                    Some(row.record_version),
                                    listed_at,
                                );
                        }
                    }
                }
            }
            for (provider, handles) in &partial {
                store.insert_known(provider, handles, turn_start);
            }
            store.note_refused_deposits(refused_deposits);
            if slept {
                let due = turn_start + refresh::AFTER_SLEEP;
                store.mark_healthy_due(turn_start, due, self.codex_resets_armed());
            }
            for provider in &self.providers {
                for account in provider.fetcher.take_redeemed_accounts() {
                    store.mark_account_due(&provider.name, &account, turn_start);
                }
                for used in provider.fetcher.take_automatic_uses() {
                    self.saved_resets.announce(used);
                }
            }
            if authoritative_vault_install {
                for (key, mut slot) in store.snapshot() {
                    let CredentialHandle::Vault { credential_id, .. } = &key.handle else {
                        continue;
                    };
                    let Some(row) = listed_rows.get(credential_id.as_str()) else {
                        continue;
                    };
                    let observed_version = slot
                        .observation
                        .as_ref()
                        .and_then(|observation| observation.record_version);
                    let replacement_basis = observed_version.map(|version| {
                        version.max(slot.last_accelerated_listed_version.unwrap_or_default())
                    });
                    let Some(acceleration) = refresh::replaced_record_acceleration(
                        replacement_basis,
                        row.record_version,
                        &row.state,
                        reactivated_ids.contains(credential_id),
                        slot.last_failure_class.is_some(),
                        slot.next_due_at,
                        turn_start,
                    ) else {
                        continue;
                    };
                    // Logged only when a backoff was actually discarded -- the
                    // slot's last fetch failed and it was not yet due -- so a
                    // routine refresh of a healthy credential prints nothing. It
                    // is this module's only record that a credential
                    // failure was followed by an accelerated recovery: the degraded
                    // window is usually shorter than a consumer's polling interval,
                    // so nothing on the wire shows it either.
                    if let Some(discarded) = acceleration.discarded_backoff {
                        #[cfg(test)]
                        self.backoffs_cleared
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        eprintln!(
                            "{LOG_TAG} {} vault record {}, backoff cleared: {credential_id} \
                             record_version {observed_version:?} -> Some({}), discarded {:.1}s of backoff",
                            key.provider,
                            if acceleration.reactivated {
                                "reactivated"
                            } else {
                                "replaced"
                            },
                            row.record_version,
                            discarded.as_secs_f64(),
                        );
                    }
                    slot.last_accelerated_listed_version = acceleration
                        .replacement_version
                        .or(slot.last_accelerated_listed_version);
                    slot.next_due_at = turn_start;
                    store.publish_if_current(&key, slot.incarnation, slot.attempt_sequence, slot);
                }
            }
            store.mark_tick(turn_start);
        }
        self.poll_replaced_credentials(turn_start).await;
        let mut snapshot = {
            let store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            store.snapshot()
        };
        let latched_ids: HashSet<String> = vault_listing
            .iter()
            .flat_map(|listing| &listing.rows)
            .filter(|row| row.state == "needs_reauth")
            .map(|row| row.credential_id.clone())
            .collect();
        self.show_ended_sign_ins(&snapshot, &listed_rows, turn_start);
        // A credential that cannot be fetched must not take a slot from the batch.
        snapshot.retain(|(key, _)| {
            !key.handle
                .vault_credential_id()
                .is_some_and(|id| latched_ids.contains(id))
        });
        let candidates = {
            let mut cursor = self
                .last_admitted_provider
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let (candidates, last_admitted) = select_due_round_robin(
                &self.providers,
                snapshot,
                turn_start,
                *cursor,
                self.codex_resets_armed(),
            );
            *cursor = last_admitted;
            candidates
        };
        *self
            .latched_vault_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = latched_ids;
        let due: Vec<_> = {
            let mut store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            candidates
                .into_iter()
                .filter_map(|candidate| {
                    let (prev, attempt_sequence) =
                        store.admit(&candidate.key, candidate.incarnation)?;
                    // Count the admitted fetch before its outcome is known.
                    store.record_fetch_attempt(&candidate.key.provider);
                    Some(DueUnit {
                        provider_index: candidate.provider_index,
                        key: candidate.key,
                        prev,
                        attempt_sequence,
                    })
                })
                .collect()
        };
        if due.is_empty() {
            return;
        }
        self.run_fetches(due, refresh::CONCURRENCY_CAP, cancel, fetch_deadline)
            .await;
    }

    /// The vault record behind `key` as the last good listing has it.
    fn listed_row(&self, key: &SlotKey) -> Option<credential_source::ScopedRowState> {
        let id = key.handle.vault_credential_id()?;
        self.vault_handle_loader.as_ref()?.listed_row(id)
    }

    /// Whether a poll that didn't say whose sign-in it met can go by the name
    /// that `prev` was read with. `served` is the version that the vault handed
    /// out for it, if it did. One that is newer than both the reading and the
    /// listing can be somebody else's. Without a listed record there's nothing to
    /// compare with, as for a local sign-in.
    fn same_sign_in_as_read(
        &self,
        key: &SlotKey,
        prev: &ProviderSlot,
        served: Option<u64>,
    ) -> bool {
        self.listed_row(key).is_none_or(|row| {
            let read = prev.observation.as_ref();
            let known = read
                .and_then(|read| read.record_version)
                .max(Some(row.record_version));
            served <= known && self.listing_shows_the_same_sign_in(key, prev)
        })
    }

    /// Whether the vault's last good listing says that the record behind `key` is
    /// still the sign-in that `prev` was read with, so that its reading may stay
    /// although this fetch couldn't confirm the account.
    ///
    /// A newer version alone doesn't say that somebody else signed in: every
    /// renewed token brings one. So the listed account and person decide then. An
    /// older version is normal, because the vault doesn't list again for a renewed
    /// token. A reading that names no account claims nobody's identity, so it
    /// stays unless both versions are known and the listed one is newer.
    fn listing_shows_the_same_sign_in(&self, key: &SlotKey, prev: &ProviderSlot) -> bool {
        let Some(row) = self.listed_row(key) else {
            return prev.account_id().is_none();
        };
        let read = prev.observation.as_ref();
        match read.and_then(|read| read.record_version) {
            Some(version) if version >= row.record_version => return true,
            None if prev.account_id().is_none() => return true,
            _ => {}
        }
        let Some(account) = listed_account_id(&key.provider, &row) else {
            return false;
        };
        let person = self.codex_seat_person(key, &account);
        // Several people can share a ChatGPT workspace. While the vault doesn't name
        // them all, a renewed token can't be told from another person's sign-in.
        if key.provider == codex::PROVIDER_NAME && person.is_none() {
            return false;
        }
        prev.account_id() == Some(account.as_str())
            && read.and_then(|read| read.person_id.clone()) == person
    }

    /// Publish the failure of each sign-in that the vault lists as ended.
    ///
    /// These are never fetched, so no fetch would report them: one that had ended
    /// before this process started would have no entry at all, and one that ended
    /// later would keep showing its last good reading or an earlier failure. The
    /// slot takes the same state as if the vault had refused the fetch, and the
    /// account and person are the ones that the listing names. So an ended sign-in
    /// of an account that another sign-in still reads folds into that account's
    /// entry.
    fn show_ended_sign_ins(
        &self,
        slots: &[(SlotKey, ProviderSlot)],
        listing: &HashMap<&str, &credential_source::ScopedRowState>,
        now: Instant,
    ) {
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (key, slot) in slots {
            let Some(row) = key
                .handle
                .vault_credential_id()
                .and_then(|id| listing.get(id))
                .filter(|row| row.state == "needs_reauth")
            else {
                continue;
            };
            // Spelled as the readings name the account, or the ended sign-in would
            // show as an account of its own.
            let account = listed_account_id(&key.provider, row);
            let listed = provider::AccountObservation {
                account_id: account.clone(),
                person_id: account
                    .as_deref()
                    .and_then(|account| self.codex_seat_person(key, account)),
                record_version: Some(row.record_version),
            };
            let mut refused = FetchAttempt::unverified_vault_failure(
                credential_source::VaultGetError::AuthRequired,
            );
            refused.name_ended_web_sign_in(&key.handle);
            // Publishing the same verdict every turn would count as another
            // failure each time. Any other failure isn't this verdict.
            let verdict = refused
                .usage
                .as_ref()
                .err()
                .map(provider::FetchError::error_class);
            if slot.error_class == verdict
                && slot.observation.as_ref() == Some(&listed)
                && !(slot.label_in_flux && account.is_some())
            {
                continue;
            }
            refused.observed = Some(listed);
            if account.is_some() {
                refused.credential_resolution = provider::CredentialResolution::Verified;
            }
            let mut next = next_slot_after_attempt(slot, &key.provider, refused, now, now);
            // The listing itself says whose sign-in ended, so nothing is left to
            // confirm, and the entry holds no reading that could be another's.
            next.label_in_flux &= account.is_none();
            // Nothing was fetched, so a backoff that is already running goes on.
            if slot.last_failure_class == Some(refresh::FetchClass::NonTransient) {
                next.next_due_at = slot.next_due_at;
            }
            if key.provider == copilot::PROVIDER_NAME {
                next.rate_limited_until = slot.rate_limited_until;
            }
            self.publish_reading(&mut store, key, slot, next, now);
        }
    }

    /// Fetch the admitted units, at most `at_once` together, and publish each
    /// reading as it arrives.
    async fn run_fetches(
        &self,
        due: Vec<DueUnit>,
        at_once: usize,
        cancel: &CancellationToken,
        fetch_deadline: Duration,
    ) {
        let mut fetches = stream::iter(due.into_iter().map(|unit| {
            let provider = Arc::clone(&self.providers[unit.provider_index].fetcher);
            let listed_version = self.listed_row(&unit.key).map(|row| row.record_version);
            async move {
                let started = moment::Moment::now();
                let handle = unit.key.handle.clone();
                // Broader blocking-I/O isolation is deferred until providers use the future credential store.
                let mut task = tokio::spawn(credential_source::noting_vault_read(
                    unit.key.handle.clone(),
                    async move { provider.fetch_handle(&handle).await },
                ));
                let mut vault = credential_source::VaultRead::default();
                let outcome = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        task.abort();
                        let _ = task.await;
                        FetchOutcome::Cancelled
                    },
                    result = tokio::time::timeout(fetch_deadline, &mut task) => match result {
                        Ok(Ok((attempt, read))) => {
                            vault = read;
                            FetchOutcome::Attempt(Box::new(attempt))
                        }
                        Ok(Err(_join_error)) => FetchOutcome::Panicked,
                        Err(_elapsed) => {
                            task.abort();
                            let _ = task.await;
                            FetchOutcome::TimedOut
                        }
                    },
                };
                let vault = (vault, listed_version);
                (unit, started, scheduler_now(), outcome, vault)
            }
        }))
        .buffer_unordered(at_once);

        while let Some((unit, started, completed_at, mut outcome, (vault, listed_version))) =
            fetches.next().await
        {
            let attempt_start = started.steady;
            // A call reading can arrive while the poll is in flight. Compare the
            // completion with the currently held value, not its admission snapshot.
            let mut store = self.store.lock().unwrap_or_else(|p| p.into_inner());
            let Some(prev) = store
                .get(&unit.key)
                .filter(|slot| {
                    slot.incarnation == unit.prev.incarnation
                        && slot.attempt_sequence == unit.attempt_sequence
                })
                .cloned()
            else {
                continue;
            };
            if let (FetchOutcome::Attempt(attempt), Some(version)) =
                (&mut outcome, vault.served_version)
            {
                refresh::note_record_version(attempt, &prev, version);
            }
            let mut kept_without_vault = false;
            if let FetchOutcome::Attempt(attempt) = &mut outcome {
                attempt.name_ended_web_sign_in(&unit.key.handle);
                kept_without_vault = vault.withheld
                    && attempt.usage.is_err()
                    && prev.account_id().is_some()
                    && self.listing_shows_the_same_sign_in(&unit.key, &prev);
                if kept_without_vault {
                    attempt.credential_resolution = provider::CredentialResolution::Verified;
                }
            }
            let unnamed = saved_resets::desk::Unnamed {
                version: vault.served_version.or(listed_version),
                same_sign_in: self.same_sign_in_as_read(&unit.key, &prev, vault.served_version),
            };
            self.saved_resets
                .note_poll(&unit.key, &prev, &outcome, started, unnamed);
            let read = matches!(&outcome, FetchOutcome::Attempt(attempt) if attempt.usage.is_ok());
            // For Copilot: the vault answered, so it may have asked GitHub.
            let vault_answered = matches!(&outcome, FetchOutcome::Attempt(attempt) if attempt.source.as_deref() == Some("vault"));
            let mut next = match outcome {
                FetchOutcome::Attempt(attempt) => next_slot_after_attempt(
                    &prev,
                    &unit.key.provider,
                    *attempt,
                    attempt_start,
                    completed_at,
                ),
                FetchOutcome::TimedOut => {
                    let error = provider::FetchError::Upstream(format!(
                        "fetch exceeded {}ms deadline",
                        fetch_deadline.as_millis()
                    ));
                    if self.listing_shows_the_same_sign_in(&unit.key, &prev) {
                        next_slot_after_attempt(
                            &prev,
                            &unit.key.provider,
                            FetchAttempt::failure(None, None, error),
                            attempt_start,
                            completed_at,
                        )
                    } else {
                        next_slot_after_unverified_failure(
                            &prev,
                            &unit.key.provider,
                            error,
                            attempt_start,
                            completed_at,
                        )
                    }
                }
                // A panic in our own fetch code, reported as ours: calling it a
                // decode failure would tell consumers the upstream sent a
                // malformed payload and send anyone investigating to the
                // provider's API rather than to this module.
                FetchOutcome::Panicked => next_slot_after_unverified_failure(
                    &prev,
                    &unit.key.provider,
                    provider::FetchError::Internal("provider fetch panicked".to_string()),
                    attempt_start,
                    completed_at,
                ),
                FetchOutcome::Cancelled => continue,
            };
            if kept_without_vault {
                // The provider wasn't asked, so its pace after repeated failures
                // doesn't apply: a vault that is back is noticed within a minute.
                next.next_due_at = completed_at + refresh::BASE_INTERVAL;
            }
            if vault.unread && !read {
                refresh::retry_unread_vault(&prev, &mut next, completed_at);
            }
            if !read {
                refresh::look_again_for_local_sign_in(
                    &unit.key.provider,
                    &unit.key.handle,
                    &mut next,
                    completed_at,
                );
            }
            refresh::await_reading_after_reset(&prev, &mut next, read, attempt_start, completed_at);
            if unit.key.provider == copilot::PROVIDER_NAME
                && unit.key.handle.is_vault()
                && vault_answered
            {
                // A refusal by GitHub counts against the vault's fifteen minutes,
                // too. A vault throttle instead tells us exactly when they run out,
                // so after no answer at all it can be asked again soon.
                let due = next
                    .rate_limited_until
                    .unwrap_or(completed_at + refresh::COPILOT_VAULT_INTERVAL);
                next.next_due_at = due;
                next.rate_limited_until = Some(due);
            }
            self.note_cookie_lifetime(&unit.key.handle, &next);
            self.publish_reading(&mut store, &unit.key, &prev, next, completed_at);
        }
    }

    /// Polled and forwarded values share comparison, drop accounting and publication.
    fn publish_reading(
        &self,
        store: &mut SlotStore,
        key: &SlotKey,
        prev: &ProviderSlot,
        mut next: ProviderSlot,
        completed_at: Instant,
    ) {
        next.reported_failure = self.report_slot_failure(key, prev, &next, completed_at);
        // Whether this reading made the slot ENTER stale-serving; a slot already
        // stale is a continuation, not a new episode. The class and identity come
        // from the attempt that caused the transition, not from what the slot
        // keeps serving: that would name the success still on the wire rather
        // than the failure that stalled it.
        if refresh::enters_stale_transient(prev, &next) {
            let account = next
                .account_id()
                .map(|account| self.published_account(&key.provider, account));
            store.record_stale_episode(
                &key.provider,
                next.error_class,
                next.last_failure_message.as_deref(),
                account.as_deref(),
            );
        }
        // Whether this reading saw the account's used percent go DOWN. The
        // identity check inside `detect` is the load-bearing argument, not the
        // percentages: comparing one account's reading with another's fabricates
        // a transition nobody made. A failed attempt produces no new reading and
        // is counted as not comparable, which an operator needs told apart from
        // a quiet host.
        let observation = match next
            .entry
            .as_ref()
            .filter(|e| e.error.is_none())
            .and_then(|e| e.usage.as_ref())
        {
            Some(usage) => quota_drop::detect(
                prev,
                usage,
                // The time the new reading describes. For a cache-backed lane or
                // a forwarded call reading, that isn't when it reached insula.
                next.last_success_wall,
                refresh::observations_differ(prev.observation.as_ref(), next.observation.as_ref())
                    || refresh::allowances_differ(
                        prev.allowance.as_deref(),
                        next.allowance.as_deref(),
                    ),
                completed_at,
                if key.provider == copilot::PROVIDER_NAME && key.handle.is_vault() {
                    refresh::COPILOT_VAULT_INTERVAL
                } else {
                    refresh::poll_interval(&key.provider)
                },
            ),
            None => quota_drop::DropObservation::NotComparable(
                quota_drop::NotComparable::PriorReadingWasAnError,
            ),
        };
        match observation {
            quota_drop::DropObservation::Drop(drop) => {
                let person = next
                    .account_id()
                    .and_then(|account| self.codex_seat_person(key, account));
                let account = next
                    .account_id()
                    .map(|account| self.published_account(&key.provider, account));
                store.record_seat_quota_drop(
                    &key.provider,
                    account.as_deref(),
                    person.as_deref(),
                    drop.observed_continuously,
                )
            }
            quota_drop::DropObservation::NoDrop => store.record_comparable_no_drop(),
            quota_drop::DropObservation::NotComparable(reason) => {
                store.record_not_comparable(reason)
            }
        }
        let reply_identity = if matches!(key.provider.as_str(), "claude" | "codex") {
            key.handle
                .vault_credential_id()
                .zip(next.observation.clone())
        } else {
            None
        };
        if store.publish_if_current(key, prev.incarnation, prev.attempt_sequence, next) {
            if let Some((id, observed)) = reply_identity {
                if let Some(account) = observed.account_id {
                    store
                        .reply_identities
                        .entry(id.to_owned())
                        .or_default()
                        .note(
                            account,
                            observed.person_id,
                            observed.record_version,
                            moment::Moment::now(),
                        );
                }
            }
        }
    }

    fn report_slot_failure(
        &self,
        key: &SlotKey,
        prev: &ProviderSlot,
        next: &ProviderSlot,
        now: Instant,
    ) -> Option<refresh::ReportedFailure> {
        let provider = &key.provider;
        let next_attempt = || {
            next.poll_due_at(provider, now, self.codex_resets_armed())
                .saturating_duration_since(now)
                .as_secs()
        };
        // A failure run belongs to the credential that failed. When the slot now
        // observes a different account, the earlier run is not continued by a
        // new failure and not ended by a success: that success says nothing
        // about the replaced credential.
        let prior = prev.reported_failure.as_ref().filter(|_| {
            !refresh::observations_differ(prev.observation.as_ref(), next.observation.as_ref())
        });
        if let (Some(since), Some(kind), Some(class), Some(message)) = (
            next.failing_since,
            next.last_failure_class,
            next.error_class,
            next.last_failure_message.as_deref(),
        ) {
            // Missing configuration is normal on a cold lane, but a cold
            // transient failure can be the first sign of an outage.
            if prior.is_none()
                && prev.last_success_at.is_none()
                && kind != refresh::FetchClass::Transient
            {
                return None;
            }
            if prior.is_some_and(|prior| prior.class == class && prior.message == message) {
                return prior.cloned();
            }
            let account = key.diagnostic_account(next).unwrap_or("<unattributed>");
            let event = if prior.is_some() {
                "changed"
            } else {
                "started"
            };
            eprintln!(
                "{LOG_TAG} {provider} account={account:?} slot failure {event}: class={class} \
                 retry_count={} next_attempt_in_secs={} message={message}",
                next.retry_count,
                next_attempt(),
            );
            Some(refresh::ReportedFailure {
                since: prior.map_or(since, |prior| prior.since),
                class,
                message: message.to_owned(),
            })
        } else if next.status == SlotStatus::Fresh && next.failing_since.is_none() {
            if let Some(prior) = prior {
                let account = key.diagnostic_account(prev).unwrap_or("<unattributed>");
                eprintln!(
                    "{LOG_TAG} {provider} account={account:?} slot recovered: class={} retry_count={} \
                     next_attempt_in_secs={} failing_for_secs={} message={}",
                    prior.class,
                    prev.retry_count,
                    next_attempt(),
                    now.saturating_duration_since(prior.since).as_secs(),
                    prior.message,
                );
            }
            None
        } else {
            // A discarded reading doesn't mean the slot recovered.
            prev.reported_failure.clone()
        }
    }

    /// Drive bounded scheduler turns until cancellation.
    pub async fn refresh_loop(&self, cancel: CancellationToken) {
        self.refresh_loop_observed(cancel, |_| std::future::ready(()))
            .await;
    }

    /// Observe the serving snapshot after a complete scheduler turn. Observers
    /// must only enqueue local work: provider progress must not depend on a bus.
    pub async fn refresh_loop_observed<F, Fut>(&self, cancel: CancellationToken, observe: F)
    where
        F: Fn(UsageSnapshot) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let turns = async {
            loop {
                self.refresh_tick(&cancel).await;
                observe(self.usage_snapshot(None).await).await;
                if cancel.is_cancelled() {
                    return;
                }
                self.saved_resets.turn_ended();
                let sleep_for = self.sleep_until_next_due(scheduler_now());
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = async {
                        match &self.credential_source {
                            Some(source) => source.scoped_changed().await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {}
                    _ = self.saved_resets.turn_wanted() => {}
                    _ = tokio::time::sleep(sleep_for) => {}
                }
            }
        };
        // Beside the turns, not in them: a use waits for its provider, and the
        // other providers' polls must go on meanwhile.
        tokio::select! {
            _ = turns => {}
            _ = self.use_saved_resets_by_rule() => {}
        }
    }

    /// Sleep until the earliest admissible handle is due, bounded so discovery
    /// keeps running even when every known handle is backed off or needs login.
    fn sleep_until_next_due(&self, now: Instant) -> Duration {
        let snapshot = {
            let store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            store.snapshot()
        };
        let latched_ids = self
            .latched_vault_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        snapshot
            .iter()
            .filter(|(key, _)| {
                !key.handle
                    .vault_credential_id()
                    .is_some_and(|id| latched_ids.contains(id))
            })
            .map(|(key, slot)| slot.poll_due_at(&key.provider, now, self.codex_resets_armed()))
            .min()
            .map(|due| {
                due.saturating_duration_since(now)
                    .min(refresh::MAX_TICK_SLEEP)
            })
            .unwrap_or(refresh::MAX_TICK_SLEEP)
    }

    /// Aggregate handle state at provider level.
    ///
    /// A provider is degraded only when every active handle is degraded; one
    /// usable account keeps the provider in a serving bucket.
    pub fn health(&self) -> HealthSnapshot {
        let providers_total = self.providers.len();
        let cookie_cohort_total = self
            .providers
            .iter()
            .filter(|provider| provider.cookie_based)
            .count();

        let (
            snapshot,
            last_tick_at,
            created_at,
            stale_episodes,
            stale_episodes_by_provider,
            fetch_attempts_by_provider,
            last_stale_episode,
            quota_drops_by_provider,
            quota_drops_observed_continuously,
            quota_comparisons_no_drop,
            quota_not_comparable,
            refused_deposits,
        ) = match self.store.lock() {
            Ok(store) => (
                store.snapshot(),
                store.last_tick_at(),
                store.created_at(),
                store.stale_episodes(),
                store.stale_episodes_by_provider(),
                store.fetch_attempts_by_provider(),
                store.last_stale_episode(),
                store.quota_drops_by_provider(),
                store.quota_drops_observed_continuously(),
                store.quota_comparisons_no_drop(),
                store.quota_not_comparable(),
                store.refused_deposits().clone(),
            ),
            Err(_) => return HealthSnapshot::poisoned(providers_total, cookie_cohort_total),
        };
        let now = scheduler_now();
        let (stale_slots, stale_slots_truncated) =
            health::stale_slots(&snapshot, now, self.codex_resets_armed());
        let mut fresh = 0;
        let mut stale = 0;
        let mut pending = 0;
        let mut degraded = Vec::new();
        let mut unconfigured = Vec::new();
        let mut without_handles = Vec::new();
        let mut cookie_logins_stale = Vec::new();
        let mut handles_without_account = Vec::new();

        for provider in &self.providers {
            let name = provider.name.as_str();
            let keyed: Vec<_> = snapshot
                .iter()
                .filter(|(key, _)| key.provider == name)
                .collect();
            let slots: Vec<&ProviderSlot> = keyed.iter().map(|(_, slot)| slot).collect();
            if slots.is_empty() && refused_deposits.contains_key(name) {
                degraded.push(name.to_string());
                continue;
            }
            if slots.is_empty() {
                // Registered but holding no slots, so it contributes to no count
                // below. Report it by name rather than skipping it: otherwise the
                // buckets silently under-sum against providers_total, and a
                // provider whose credential enumeration keeps failing reads as an
                // absence instead of a problem.
                //
                // Before the refresher's first tick every provider legitimately
                // has no slots, so reporting then would name all of them for the
                // first few seconds after start.
                if last_tick_at.is_some() {
                    without_handles.push(name.to_string());
                }
                continue;
            }
            let has_fresh = slots
                .iter()
                .any(|slot| slot.status == SlotStatus::Fresh && slot.is_fresh(now));
            let has_stale = slots.iter().any(|slot| {
                slot.status == SlotStatus::StaleTransient
                    || (slot.status == SlotStatus::Fresh && !slot.is_fresh(now))
            });
            let all_degraded = slots.iter().all(|slot| slot.status == SlotStatus::Degraded);

            // A credential that reaches no account while its siblings serve. The
            // provider is genuinely healthy, so it lands in `fresh` or `stale`
            // and every count on this snapshot reads normal -- which is the
            // whole problem: this is the state a handle enters when the
            // credential behind it is deleted and the handle is left
            // configured, and it never clears on its own.
            //
            // Requires a serving sibling. A provider whose accounts are ALL
            // unresolved is already reported by `unconfigured` or `degraded`;
            // repeating it here would bury the case that nothing else names.
            //
            // Reported separately from the buckets rather than as one of them,
            // so the conservation identity is untouched: a provider counted here
            // is still counted in exactly one bucket.
            // Does any handle here resolve an identity? Load-bearing for the
            // serving arm below, and computed over the same set the arm walks.
            let has_identified_handle = keyed.iter().any(|(_, slot)| {
                slot.observation
                    .as_ref()
                    .and_then(|observation| observation.account_id.as_deref())
                    .is_some()
            });

            // One is enough, also beside a vault sign-in that resolves: either way
            // it takes the names off its siblings, or fails without one. A sign-in
            // that hasn't been read yet can't be judged.
            let has_unidentified_sign_in = keyed.iter().any(|(key, slot)| {
                key.handle.vault_credential_type() == Some("oauth")
                    && slot.last_attempt_at.is_some()
                    && slot.account_id().is_none()
            });
            if (has_fresh || has_stale) && has_identified_handle && has_unidentified_sign_in {
                handles_without_account.push(name.to_string());
            }

            if has_fresh {
                fresh += 1;
            } else if has_stale {
                stale += 1;
            } else if !all_degraded {
                // Serving nothing, and at least one handle has not finished its
                // first fetch. Reachable whenever there are more fetch units than
                // the concurrency cap admits per turn, so with this many providers
                // it is the ordinary state for the first few turns after a start.
                //
                // Counted rather than skipped: every provider must land in exactly
                // one bucket, or the buckets under-sum against providers_total and
                // a consumer asserting that identity sees an imbalance that means
                // nothing is wrong.
                pending += 1;
            } else if slots.iter().all(|slot| {
                slot.error_class
                    .is_some_and(provider::class_is_expected_absence)
            }) {
                // Every account of this provider failed for a reason that means
                // nothing is configured here. Separated from `degraded` so that
                // count stays an operator trigger: most adapters have no
                // credential on any given host, and folding them in makes a real
                // failure move the number by one against a baseline in the
                // twenties.
                //
                // Requires ALL slots to agree. One account with a broken
                // credential beside one that was never configured is a provider
                // somebody should look at.
                unconfigured.push(name.to_string());
            } else {
                degraded.push(name.to_string());
                // Only a stored login that stopped working counts. A cookie that
                // is simply absent means nobody signed in, which is permanent and
                // correct on a host that does not use the service, and an upstream
                // outage is not something re-authenticating would fix.
                //
                // Asked as "which classes count" rather than "which are excluded",
                // so a class added to the taxonomy later does not join this number
                // by default -- see `class_means_credential_stopped_working`.
                if provider.cookie_based
                    && slots.iter().any(|slot| {
                        slot.error_class
                            .is_some_and(provider::class_means_credential_stopped_working)
                    })
                {
                    cookie_logins_stale.push(name.to_string());
                }
            }
        }

        let last_tick_age = last_tick_at.map(|tick| now.saturating_duration_since(tick));
        let refresher_stalled = match last_tick_age {
            Some(age) => age > STALL_HORIZON,
            None => now.saturating_duration_since(created_at) > STALL_HORIZON,
        };

        // How long ago the most recent SUCCESSFUL fetch was, across every slot.
        //
        // Asked only of slots that have succeeded at least once. A host holding
        // credentials for nothing has no successes ever, and reading that as a
        // blackout would make the signal permanently true on the most ordinary
        // machine there is -- the same failure as any number that is never zero
        // when nothing is wrong. With no prior success there is no claim to make.
        let last_fetch_success_age = snapshot
            .iter()
            .filter_map(|(_, slot)| slot.last_success_at)
            .max()
            .map(|latest| now.saturating_duration_since(latest));
        let fetch_blackout = last_fetch_success_age.is_some_and(|age| age > FETCH_BLACKOUT_HORIZON);
        HealthSnapshot {
            providers_total,
            fresh,
            stale,
            stale_episodes,
            stale_episodes_by_provider,
            fetch_attempts_by_provider,
            last_stale_episode,
            stale_slots,
            stale_slots_truncated,
            quota_drops_by_provider,
            quota_drops_observed_continuously,
            quota_comparisons_no_drop,
            quota_not_comparable,
            pending,
            degraded,
            unconfigured,
            without_handles,
            cookie_cohort_total,
            cookie_logins_stale,
            handles_without_account,
            vault_enumeration_failure: self
                .vault_handle_loader
                .as_ref()
                .and_then(|loader| loader.enumeration_failure()),
            retained_vault_snapshot_age: self.vault_handle_loader.as_ref().and_then(|loader| {
                loader
                    .enumeration_failure()
                    .and_then(|_| loader.retained_snapshot_age(now))
            }),
            vault_mapping_warning: self
                .vault_handle_loader
                .as_ref()
                .and_then(|loader| loader.warning()),
            vault_handle_state: self
                .vault_handle_loader
                .as_ref()
                .map(|loader| loader.handle_state()),
            vault_silent: self
                .vault_handle_loader
                .as_ref()
                .is_some_and(|loader| loader.silent_since_start(now)),
            scoped_credential_ids: self
                .vault_handle_loader
                .as_ref()
                .map(|loader| loader.installed_credential_ids())
                .unwrap_or_default(),
            last_tick_age,
            refresher_stalled,
            last_fetch_success_age,
            fetch_blackout,
            cache_poisoned: false,
        }
    }
}
#[cfg(test)]
mod computer_certificate_tests;
#[cfg(test)]
mod computer_proxy_tests;
#[cfg(test)]
mod tests;
