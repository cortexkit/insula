//! Reply readings update only quota windows already established by a poll.
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{anthropic, refresh, scheduler_now, Registry};

const REPLACEMENT_QUIET: Duration = Duration::from_secs(15 * 60);

#[derive(Default)]
pub(crate) struct ReplyIdentity {
    account: String,
    person: Option<String>,
    version: Option<u64>,
    changed: Option<crate::moment::Moment>,
}

impl ReplyIdentity {
    pub(crate) fn note(
        &mut self,
        account: String,
        person: Option<String>,
        version: Option<u64>,
        at: crate::moment::Moment,
    ) {
        if self
            .version
            .is_some_and(|known| version.is_none_or(|version| version < known))
        {
            return;
        }
        let switched_account = self.account != account;
        let switched_person = person
            .as_ref()
            .zip(self.person.as_ref())
            .is_some_and(|(new, old)| new != old);
        if !self.account.is_empty() && (switched_account || switched_person) {
            self.changed = Some(at);
        }
        self.account = account;
        if switched_account || person.is_some() {
            self.person = person;
        }
        self.version = version;
    }

    fn ambiguous_at(&self, incoming: DateTime<Utc>, now: Instant) -> bool {
        self.changed.is_some_and(|changed| {
            now.saturating_duration_since(changed.steady) < REPLACEMENT_QUIET
                || incoming.timestamp_millis() <= changed.wall.timestamp_millis()
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallObservation {
    pub provider: String,
    pub credential_id: String,
    pub account: Option<String>,
    pub observed_at_ms: i64,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub frame: Option<serde_json::Map<String, serde_json::Value>>,
    pub vouched: Option<VouchedObservation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VouchedObservation {
    pub principal: String,
    pub credential_id: String,
}

/// Selected only from the transport's daemon-attested caller, never row data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationWriter {
    Broca,
    Claustrum,
}

impl ObservationWriter {
    fn name(self) -> &'static str {
        match self {
            Self::Broca => "reserved:broca",
            Self::Claustrum => "reserved:claustrum",
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct ObserveResult {
    pub accepted: u64,
    pub ignored: Vec<IgnoredObservation>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IgnoredObservation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    pub reason: &'static str,
}

#[derive(Debug, Default, Clone)]
pub struct CallObservationMetrics {
    pub applied: u64,
    pub ignored: BTreeMap<String, u64>,
    pub by_writer: BTreeMap<String, u64>,
    pub vouched_principals: BTreeMap<String, u64>,
}

impl Registry {
    pub fn record_forbidden_observation(&self) {
        let mut metrics = self.call_metrics.lock().unwrap_or_else(|p| p.into_inner());
        *metrics.ignored.entry("forbidden".to_owned()).or_default() += 1;
    }

    pub fn call_observation_metrics(&self) -> CallObservationMetrics {
        self.call_metrics
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The transport must authenticate the writer before calling this method.
    /// Decode rows independently so a malformed row cannot refuse its siblings.
    pub fn observe_calls(
        &self,
        writer: ObservationWriter,
        observations: Vec<serde_json::Value>,
    ) -> ObserveResult {
        let mut result = ObserveResult::default();
        for value in observations {
            let credential_id = value
                .get("credentialId")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            let applied = (|| {
                if serde_json::to_vec(&value)
                    .map_err(|_| "invalid_observation")?
                    .len()
                    > 16 * 1024
                {
                    return Err("invalid_observation");
                }
                if credential_id.is_none() {
                    return Err("invalid_observation");
                }
                if writer != ObservationWriter::Claustrum && value.get("vouched").is_some() {
                    return Err("vouch_mismatch");
                }
                if writer == ObservationWriter::Claustrum
                    && (value
                        .pointer("/vouched/credentialId")
                        .and_then(|v| v.as_str())
                        .is_none()
                        || value.pointer("/vouched/credentialId") != value.get("credentialId"))
                {
                    return Err("vouch_mismatch");
                }
                let observation = serde_json::from_value::<CallObservation>(value)
                    .map_err(|_| "invalid_observation")?;
                if let Some(vouch) = observation.vouched.as_ref() {
                    let mut metrics = self.call_metrics.lock().unwrap_or_else(|p| p.into_inner());
                    let count = metrics
                        .vouched_principals
                        .entry(vouch.principal.clone())
                        .or_default();
                    if *count == 0 {
                        eprintln!(
                            "[insula] vouched call observation principal={:?}",
                            vouch.principal
                        );
                    }
                    *count += 1;
                }
                self.apply_call_observation(observation)
            })();
            let mut metrics = self.call_metrics.lock().unwrap_or_else(|p| p.into_inner());
            *metrics
                .by_writer
                .entry(writer.name().to_owned())
                .or_default() += 1;
            match applied {
                Ok(()) => {
                    result.accepted += 1;
                    metrics.applied += 1;
                }
                Err(reason) => {
                    *metrics.ignored.entry(reason.to_owned()).or_default() += 1;
                    result.ignored.push(IgnoredObservation {
                        credential_id,
                        reason,
                    });
                }
            }
        }
        result
    }

    fn apply_call_observation(&self, observation: CallObservation) -> Result<(), &'static str> {
        if !matches!(observation.provider.as_str(), "claude" | "codex") {
            return Err("unsupported_provider");
        }
        let incoming = DateTime::<Utc>::from_timestamp_millis(observation.observed_at_ms)
            .ok_or("invalid_observation")?;
        if refresh::is_ahead_of_the_clock(incoming) {
            return Err("future_reading");
        }
        let now = scheduler_now();
        let mut store = self.store.lock().unwrap_or_else(|p| p.into_inner());
        let slots = store.slots_for_credential(&observation.provider, &observation.credential_id);
        if slots.is_empty() {
            return Err("unknown_credential");
        }
        if observation.account.as_deref().is_some_and(|account| {
            slots
                .iter()
                .any(|(_, slot)| slot.account_id().is_some_and(|held| held != account))
        }) {
            return Err("account_mismatch");
        }
        let account_is_ambiguous = observation.account.is_none()
            || (observation.provider == "codex"
                && observation.account.as_deref().is_some_and(|account| {
                    self.vault_handle_loader
                        .as_ref()
                        .is_some_and(|loader| loader.codex_has_multiple_people(account))
                }));
        if account_is_ambiguous
            && store
                .reply_identities
                .get(&observation.credential_id)
                .is_some_and(|identity| identity.ambiguous_at(incoming, now))
        {
            return Err("account_mismatch");
        }
        let eligible: Vec<_> = slots
            .into_iter()
            .filter(|(_, slot)| {
                !slot.label_in_flux
                    && slot.account_id().is_some()
                    && slot.last_poll_completed_at.is_some()
                    && slot
                        .entry
                        .as_ref()
                        .is_some_and(|e| e.error.is_none() && e.usage.is_some())
            })
            .collect();
        if eligible.is_empty() {
            return Err("no_poll_reading_yet");
        }
        let held = eligible
            .iter()
            .filter_map(|(_, slot)| slot.last_success_wall)
            .max();
        if !refresh::value_time_supersedes(Some(incoming), held, true) {
            return Err("older_than_held");
        }
        let windows = if observation.provider == "codex" {
            crate::codex::call_windows(&observation.headers, observation.frame.as_ref())
        } else {
            anthropic::call_windows(&observation.headers)
        };
        if windows.primary.is_none() && windows.secondary.is_none() {
            return Err("no_usable_window");
        }
        // Stage every slot first so a rejected window leaves the entire row alone.
        let mut updates = Vec::new();
        for (key, prev) in eligible {
            let mut next = prev.clone();
            let usage = next.entry.as_mut().unwrap().usage.as_mut().unwrap();
            // Preserve model scope, breakdowns, and all poll-only windows and metadata. A
            // partial call response cannot describe the complete account
            // inventory, so it only updates windows the poll already holds and
            // never adds one. Anthropic removed the 5-hour limit from verified
            // Ultra accounts (October 2026): their usage endpoint answers
            // `five_hour: null`, and a 5-hour header on a model call must not
            // bring back a window that limit no longer has.
            let mut matched = false;
            let (mut new_period, mut full) = (false, false);
            for (index, held) in [&mut usage.primary, &mut usage.secondary]
                .into_iter()
                .enumerate()
            {
                if let Some(held) = held.as_mut() {
                    if let Some(update) =
                        matching_window(&windows, held, index, &observation.provider)
                    {
                        let poll_used_percent = &mut next.poll_window_used_percent[index];
                        let polled = *poll_used_percent;
                        take_reply(held, update, incoming, poll_used_percent)?;
                        if polled.is_some() && poll_used_percent.is_none() {
                            new_period = true;
                        } else if polled.is_some_and(|polled| polled < 100.0) {
                            full |= update.used_percent >= 100.0;
                        }
                        next.window_replied_at[index] = Some(incoming);
                        matched = true;
                    }
                }
            }
            if !matched {
                continue;
            }
            if new_period {
                next.full_reply = refresh::FullReply::Unseen;
            }
            if full
                && observation.provider == "claude"
                && next.full_reply == refresh::FullReply::Unseen
            {
                next.full_reply = refresh::FullReply::WaitsForPoll;
            }
            // A full reply revokes the poll's promise of spare capacity. Only
            // a poll may decide a saved reset will lift the wall; a report can
            // withdraw relaxation but must never grant it.
            if observation.provider == "codex"
                && crate::model::windows(usage).any(|window| window.used_percent >= 99.0)
            {
                next.relax_eligible = false;
            }
            next.last_success_wall = Some(incoming);
            next.last_success_at = Some(now);
            next.last_call_observation_at = Some(now);
            next.status = refresh::SlotStatus::Fresh;
            next.failing_since = None;
            next.failing_since_wall = None;
            // Keep poll failures and their retry deadline: a model success must
            // not erase the endpoint's rate-limit backoff or vault repair state.
            updates.push((key, prev, next));
        }
        if updates.is_empty() {
            return Err("no_usable_window");
        }
        for (key, prev, next) in updates {
            self.publish_reading(&mut store, &key, &prev, next, now);
        }
        Ok(())
    }
}

/// Update `held` with what a reply says about it. `poll_used_percent` is the
/// poll's figure for this window; a new period retires it.
fn take_reply(
    held: &mut crate::model::RateWindow,
    update: &crate::model::RateWindow,
    incoming: DateTime<Utc>,
    poll_used_percent: &mut Option<f64>,
) -> Result<(), &'static str> {
    let new_period = guard_window(held, update, incoming, *poll_used_percent)?;
    if new_period {
        *poll_used_percent = None;
    }
    if new_period || !only_rounded(held.used_percent, update.used_percent) {
        held.used_percent = update.used_percent;
    }
    // A reply that states no reset keeps the held reset time.
    if update.resets_at.is_some() {
        held.resets_at = update.resets_at.clone();
    }
    Ok(())
}

/// The two windows' figures from a poll, and when a reply last named each.
type WindowNotes = ([Option<f64>; 2], [Option<DateTime<Utc>>; 2]);

/// Bring a poll that a reply overtook up to date. `held` has the windows as the
/// replies left them, and `replied_at` says when one last named each of them.
///
/// A reply can name one window only. The other one in `held` is from an earlier
/// poll, so only what was named after `polled_at` counts, and it's checked like
/// a reply that comes after this poll.
pub(crate) fn lay_newer_replies_over(
    polled: &mut crate::model::Usage,
    polled_at: Option<DateTime<Utc>>,
    held: &crate::model::Usage,
    replied_at: [Option<DateTime<Utc>>; 2],
    provider: &str,
) -> WindowNotes {
    let mut poll_used_percent = [None; 2];
    let mut named_at = [None; 2];
    let replies = [held.primary.as_ref(), held.secondary.as_ref()];
    for (index, window) in [&mut polled.primary, &mut polled.secondary]
        .into_iter()
        .enumerate()
    {
        let Some(window) = window.as_mut() else {
            continue;
        };
        poll_used_percent[index] = Some(window.used_percent);
        let newer =
            replies
                .into_iter()
                .zip(replied_at)
                .enumerate()
                .find_map(|(slot, (reply, at))| {
                    let (reply, at) = (reply?, at?);
                    let newer = Some(at) > polled_at
                        && same_window((slot, reply), (index, &*window), provider);
                    newer.then_some((reply, at))
                });
        let Some((reply, at)) = newer else {
            continue;
        };
        let mut update = reply.clone();
        // The held reset can be the earlier poll's. Seconds apart it's the same
        // reset, and then the guard would take the difference for a period.
        if let (Some(polled), Some(replied)) = (reset_time(window), reset_time(reply)) {
            if (replied - polled).num_seconds().abs() < 60 {
                update.resets_at = None;
            }
        }
        if take_reply(window, &update, at, &mut poll_used_percent[index]).is_ok() {
            named_at[index] = Some(at);
        }
    }
    (poll_used_percent, named_at)
}

/// Match Codex periods by duration: primary and secondary can swap between
/// the poll and a reply. Claude's two named periods retain their fixed slots.
fn same_window(
    left: (usize, &crate::model::RateWindow),
    right: (usize, &crate::model::RateWindow),
    provider: &str,
) -> bool {
    if provider == "codex" {
        left.1.window_minutes.is_some() && left.1.window_minutes == right.1.window_minutes
    } else {
        left.0 == right.0
    }
}

fn matching_window<'a>(
    windows: &'a crate::model::Usage,
    held: &crate::model::RateWindow,
    index: usize,
    provider: &str,
) -> Option<&'a crate::model::RateWindow> {
    [windows.primary.as_ref(), windows.secondary.as_ref()]
        .into_iter()
        .enumerate()
        .find_map(|(slot, update)| {
            let update = update?;
            same_window((slot, update), (index, held), provider).then_some(update)
        })
}

/// Whether a reply's whole percent only repeats the poll's exact one.
///
/// Claude's usage endpoint states tenths and its reply headers whole percents,
/// so within one point the held figure is the better one, and taking the other
/// would make the figure jump back and forth. A full 100 is always taken: the
/// account may be refused from there on.
fn only_rounded(held: f64, update: f64) -> bool {
    held.fract() != 0.0 && update.fract() == 0.0 && update < 100.0 && (update - held).abs() < 1.0
}

fn reset_time(window: &crate::model::RateWindow) -> Option<DateTime<Utc>> {
    let stated = DateTime::parse_from_rfc3339(window.resets_at.as_deref()?).ok()?;
    Some(stated.with_timezone(&Utc))
}

/// Check the reading, returning whether it establishes a different reset period.
fn guard_window(
    held: &crate::model::RateWindow,
    update: &crate::model::RateWindow,
    incoming: DateTime<Utc>,
    poll_used_percent: Option<f64>,
) -> Result<bool, &'static str> {
    match (reset_time(held), reset_time(update)) {
        (Some(old), Some(new)) if new < old => return Err("window_regressed"),
        (Some(old), Some(new)) if new.timestamp() - old.timestamp() >= 60 && incoming >= old => {
            return Ok(true);
        }
        (Some(old), Some(new))
            if new > old && update.used_percent < held.used_percent && incoming < old =>
        {
            return Err("early_new_period");
        }
        // The poll without a reset cannot anchor the reply's stated period.
        (None, Some(_)) => return Ok(true),
        _ => {}
    }
    // A missing or nearly unchanged reset does not prove a new period. Only
    // the poll sets a rounding allowance; chaining reply allowances would let
    // a counter run down without rolling over.
    let floor = poll_used_percent.map_or(held.used_percent, |polled| polled - 1.0);
    if update.used_percent < floor {
        return Err("window_regressed");
    }
    Ok(false)
}

#[cfg(test)]
#[path = "call_observations_v2_tests.rs"]
mod v2_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProviderUsage, Usage};
    use crate::provider::{
        AccountObservation, CredentialHandle, FetchAttempt, FetchError, UsageProvider,
    };
    use crate::store::SlotKey;
    use serde_json::{json, Value};
    use std::time::{Duration, Instant};
    use tokio_util::sync::CancellationToken;

    const STAMP: i64 = 1790394000123;
    fn headers() -> BTreeMap<String, String> {
        [
            ("status", "rejected"),
            ("representative-claim", "seven_day"),
            ("reset", "1790740800"),
            ("5h-status", "allowed"),
            ("5h-utilization", "0.21"),
            ("5h-reset", "1790394000"),
            ("7d-status", "rejected"),
            ("7d-utilization", "1.0"),
            ("7d-reset", "1790740800"),
            ("7d-surpassed-threshold", "1.0"),
            ("overage-status", "rejected"),
            ("overage-disabled-reason", "org_level_disabled"),
        ]
        .into_iter()
        .map(|(key, value)| {
            (
                format!("anthropic-ratelimit-unified-{key}"),
                value.to_owned(),
            )
        })
        .collect()
    }
    fn observation(at: i64) -> Value {
        json!({"provider":"claude", "credentialId":"oauth:claude:synthetic", "account":"a", "observedAtMs":at, "headers":headers()})
    }
    fn poll_entry() -> ProviderUsage {
        serde_json::from_value(json!({"provider":"claude", "account":"a", "source":"oauth",
            "accountInfo":{"email":"a@example.com"},
            "savedResets":{"availableCount":2},
            "usage":{"primary":{"usedPercent":90,"windowMinutes":300,"windowKind":"five_hour","modelScope":"all"},
                "secondary":{"usedPercent":100,"windowMinutes":10080,"windowKind":"weekly"},
                "tertiary":{"usedPercent":17},
                "extraRateWindows":[{"id":"fable", "label":"Fable", "window":{"usedPercent":8}}]},
            "spend":[{"id":"extra_usage","label":"Extra usage","funding":"unknown","basis":"derived","spendable":true,
                "total":{"minor":10000,"exponent":2,"unit":"USD"},"remaining":{"minor":8723,"exponent":2,"unit":"USD"}}]
        })).unwrap()
    }
    struct Poll;
    #[async_trait::async_trait]
    impl UsageProvider for Poll {
        fn name(&self) -> &str {
            "claude"
        }
        fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
            Ok(vec![CredentialHandle::scoped(
                "oauth:claude:synthetic",
                "oauth",
            )])
        }
        async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
            FetchAttempt::from_provider_usage(Ok(poll_entry()))
                .with_value_observed_at(DateTime::from_timestamp_millis(STAMP - 1000).unwrap())
        }
    }
    async fn registry() -> Registry {
        let registry = Registry::new(vec![Box::new(Poll)]);
        registry.refresh_tick(&CancellationToken::new()).await;
        registry
    }

    #[tokio::test(start_paused = true)]
    async fn anonymous_replies_are_fenced_after_the_replacement_accounts_poll() {
        let registry = registry().await;
        let key = SlotKey::new(
            "claude",
            CredentialHandle::scoped("oauth:claude:synthetic", "oauth"),
        );
        let changed_at = {
            let mut store = registry.store.lock().unwrap();
            let prev = store.get(&key).unwrap().clone();
            let mut replacement = poll_entry();
            replacement.account = Some("b".into());
            let now = scheduler_now();
            let next = crate::next_slot_after_attempt(
                &prev,
                "claude",
                FetchAttempt::from_provider_usage(Ok(replacement))
                    .with_value_observed_at(DateTime::from_timestamp_millis(STAMP - 500).unwrap()),
                now,
                now,
            );
            registry.publish_reading(&mut store, &key, &prev, next, now);
            // A second poll confirms the label if the first left it in flux.
            let prev = store.get(&key).unwrap().clone();
            let mut next = prev.clone();
            next.label_in_flux = false;
            store.publish_if_current(&key, prev.incarnation, prev.attempt_sequence, next);
            store.reply_identities["oauth:claude:synthetic"]
                .changed
                .unwrap()
                .wall
                .timestamp_millis()
        };
        let submit = |at| {
            let mut anonymous = observation(at);
            anonymous.as_object_mut().unwrap().remove("account");
            registry.observe_calls(ObservationWriter::Broca, vec![anonymous])
        };
        let early = submit(changed_at + 1);
        assert_eq!(early.ignored[0].reason, "account_mismatch");
        assert_eq!(
            registry.get_usage(None).await[0]
                .usage
                .as_ref()
                .unwrap()
                .primary
                .as_ref()
                .unwrap()
                .used_percent,
            90.0
        );

        tokio::time::advance(REPLACEMENT_QUIET).await;
        let delayed = submit(changed_at - 1);
        assert_eq!(delayed.ignored[0].reason, "account_mismatch");
        assert_eq!(submit(changed_at + 1).accepted, 1);
    }

    #[test]
    fn captured_call_headers_parse_and_missing_values_do_not_invent_windows() {
        let parsed = anthropic::call_windows(&headers());
        let mut poll = anthropic::normalize_usage(br#"{"five_hour":{"utilization":21,"resets_at":"2026-09-26T03:40:00Z"},"seven_day":{"utilization":100,"resets_at":"2026-09-30T04:00:00Z"}}"#).unwrap();
        // Reply readings carry meter values, not the poll's inventory metadata.
        poll.primary.as_mut().unwrap().model_scope = None;
        poll.secondary.as_mut().unwrap().model_scope = None;
        assert_eq!(
            serde_json::to_value(parsed).unwrap(),
            serde_json::to_value(poll).unwrap()
        );
        let mut bad = headers();
        bad.remove("anthropic-ratelimit-unified-5h-utilization");
        bad.insert(
            "anthropic-ratelimit-unified-7d-utilization".into(),
            "garbage".into(),
        );
        let parsed = anthropic::call_windows(&bad);
        assert!(parsed.primary.is_none() && parsed.secondary.is_none());
        // 0.14 * 100 is 14.000000000000002 in floating point, live on 2026-10-21.
        // The header said 0.14, so the window must say exactly 14.
        for (value, expected) in [("1.5", 100.0), ("0.14", 14.0), ("0.29", 29.0)] {
            bad.insert(
                "anthropic-ratelimit-unified-5h-utilization".into(),
                value.into(),
            );
            assert_eq!(
                anthropic::call_windows(&bad).primary.unwrap().used_percent,
                expected
            );
        }
        // A value below zero is no reading, and must not show an unused window.
        for value in ["NaN", "-0.3"] {
            bad.insert(
                "anthropic-ratelimit-unified-5h-utilization".into(),
                value.into(),
            );
            assert!(anthropic::call_windows(&bad).primary.is_none(), "{value}");
        }
    }

    #[tokio::test]
    async fn call_observation_preserves_poll_inventory_and_publishes_drop_and_value_time() {
        let registry = registry().await;
        let before = registry.get_usage(None).await;
        let key = SlotKey::new(
            "claude",
            CredentialHandle::scoped("oauth:claude:synthetic", "oauth"),
        );
        {
            let mut store = registry.store.lock().unwrap();
            let prev = store.get(&key).unwrap().clone();
            let failed = refresh::next_slot_after_attempt(
                &prev,
                "claude",
                FetchAttempt::failure(
                    Some(AccountObservation::new(Some("a".into()), None)),
                    Some("oauth".into()),
                    FetchError::Upstream("429".into()),
                ),
                scheduler_now(),
                scheduler_now(),
            );
            store.publish_if_current(&key, prev.incarnation, prev.attempt_sequence, failed);
        }
        assert!(registry.get_usage(None).await[0].stale.is_some());
        let result = registry.observe_calls(ObservationWriter::Broca, vec![observation(STAMP)]);
        assert_eq!(result.accepted, 1);
        let after = registry.get_usage(None).await;
        assert!(after[0].stale.is_none());
        assert_eq!(
            after[0].fetched_at,
            Some(crate::rfc3339_canonical(
                DateTime::from_timestamp_millis(STAMP).unwrap()
            ))
        );
        let before = serde_json::to_value(&before[0]).unwrap();
        let after = serde_json::to_value(&after[0]).unwrap();
        for field in ["spend", "savedResets", "accountInfo", "source"] {
            assert_eq!(before[field], after[field], "preserve {field}");
        }
        for field in ["tertiary", "extraRateWindows"] {
            assert_eq!(
                before["usage"][field], after["usage"][field],
                "preserve {field}"
            );
        }
        assert_eq!(after["usage"]["primary"]["usedPercent"], 21.0);
        assert_eq!(
            [
                &after["usage"]["primary"]["modelScope"],
                &after["usage"]["secondary"]["modelScope"]
            ],
            [&json!("all"), &serde_json::Value::Null],
        );
        assert_eq!(registry.drop_page(None).await.drops.len(), 1);
        assert_eq!(registry.call_observation_metrics().applied, 1);
    }

    #[test]
    fn a_whole_percent_replaces_an_exact_one_only_when_it_says_more() {
        for (held, update, repeats) in [
            (21.5, 22.0, true),
            (21.5, 21.0, true),
            (21.5, 23.0, false),
            // Nothing is known more exactly here.
            (21.0, 22.0, false),
            (21.5, 21.9, false),
            // The account may be refused from now on.
            (99.4, 100.0, false),
        ] {
            assert_eq!(only_rounded(held, update), repeats, "{held} then {update}");
        }
    }

    /// The poll says 99.1 and a reply 100, which is that figure rounded up. The
    /// next poll then comes at the ordinary pace, and only that one.
    #[tokio::test(start_paused = true)]
    async fn a_full_reply_is_checked_by_one_poll_at_the_ordinary_pace() {
        struct AlmostFull(
            std::sync::Arc<std::sync::Mutex<Vec<i64>>>,
            tokio::time::Instant,
        );
        #[async_trait::async_trait]
        impl UsageProvider for AlmostFull {
            fn name(&self) -> &str {
                "claude"
            }
            fn handles(&self) -> Result<Vec<CredentialHandle>, crate::provider::HandlesError> {
                Ok(vec![CredentialHandle::scoped(
                    "oauth:claude:synthetic",
                    "oauth",
                )])
            }
            async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
                let minute = self.1.elapsed().as_secs() as i64 / 60;
                self.0.lock().unwrap().push(minute);
                let mut entry = poll_entry();
                let usage = entry.usage.as_mut().unwrap();
                let five_hours = usage.primary.as_mut().unwrap();
                five_hours.used_percent = 20.4;
                five_hours.resets_at = Some("2026-09-26T03:40:00Z".into());
                let week = usage.secondary.as_mut().unwrap();
                week.used_percent = 99.1;
                week.resets_at = Some("2026-09-30T04:00:00Z".into());
                let at = DateTime::from_timestamp_millis(STAMP + minute * 60_000 - 500).unwrap();
                FetchAttempt::from_provider_usage(Ok(entry)).with_value_observed_at(at)
            }
        }
        let polls = std::sync::Arc::default();
        let registry = Registry::new(vec![Box::new(AlmostFull(
            std::sync::Arc::clone(&polls),
            tokio::time::Instant::now(),
        ))]);
        for minute in 0..19 {
            registry.refresh_tick(&CancellationToken::new()).await;
            let reply = observation(STAMP + minute * 60_000);
            let result = registry.observe_calls(ObservationWriter::Broca, vec![reply]);
            assert_eq!(result.accepted, 1, "minute {minute}: {:?}", result.ignored);
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        // The one for the full reply comes after three minutes, the next one 15
        // minutes later, although each reply says 100 again.
        assert_eq!(*polls.lock().unwrap(), [0, 3, 18]);
    }

    /// Between two polls that say 20.4, a reply's 0.21 must not show as 21.
    #[tokio::test]
    async fn a_reply_keeps_the_polls_exact_percent_and_confirms_its_time() {
        let registry = registry().await;
        let key = SlotKey::new(
            "claude",
            CredentialHandle::scoped("oauth:claude:synthetic", "oauth"),
        );
        {
            let mut store = registry.store.lock().unwrap();
            let prev = store.get(&key).unwrap().clone();
            let mut exact = prev.clone();
            let usage = exact.entry.as_mut().unwrap().usage.as_mut().unwrap();
            let window = usage.primary.as_mut().unwrap();
            window.used_percent = 20.4;
            window.resets_at = Some("2026-09-26T03:40:00Z".into());
            exact.poll_window_used_percent[0] = Some(20.4);
            store.publish_if_current(&key, prev.incarnation, prev.attempt_sequence, exact);
        }
        let result = registry.observe_calls(ObservationWriter::Broca, vec![observation(STAMP)]);
        assert_eq!(result.accepted, 1);
        let after = registry.get_usage(None).await;
        let usage = after[0].usage.as_ref().unwrap();
        assert_eq!(usage.primary.as_ref().unwrap().used_percent, 20.4);
        let named = DateTime::from_timestamp_millis(STAMP);
        assert_eq!(
            registry
                .store
                .lock()
                .unwrap()
                .get(&key)
                .unwrap()
                .window_replied_at,
            [named; 2],
            "the reply named this window, although its figure stayed"
        );
        assert_eq!(
            after[0].fetched_at,
            Some(crate::rfc3339_canonical(
                DateTime::from_timestamp_millis(STAMP).unwrap()
            ))
        );
    }

    /// An account whose poll reports no 5-hour window (Anthropic removed that
    /// limit for verified Ultra accounts) keeps none when a model call's headers
    /// carry 5-hour figures; the call still updates the weekly window.
    #[tokio::test]
    async fn a_call_reading_never_adds_a_window_the_poll_did_not_report() {
        let registry = registry().await;
        let key = SlotKey::new(
            "claude",
            CredentialHandle::scoped("oauth:claude:synthetic", "oauth"),
        );
        {
            let mut store = registry.store.lock().unwrap();
            let prev = store.get(&key).unwrap().clone();
            let mut no_five_hour = prev.clone();
            no_five_hour
                .entry
                .as_mut()
                .unwrap()
                .usage
                .as_mut()
                .unwrap()
                .primary = None;
            store.publish_if_current(&key, prev.incarnation, prev.attempt_sequence, no_five_hour);
        }
        assert!(registry.get_usage(None).await[0]
            .usage
            .as_ref()
            .unwrap()
            .primary
            .is_none());
        let result = registry.observe_calls(ObservationWriter::Broca, vec![observation(STAMP)]);
        assert_eq!(result.accepted, 1);
        let after = registry.get_usage(None).await;
        let usage = after[0].usage.as_ref().unwrap();
        assert!(
            usage.primary.is_none(),
            "a call reading added a 5-hour window the poll did not report"
        );
        assert_eq!(usage.secondary.as_ref().unwrap().used_percent, 100.0);
        assert_eq!(
            after[0].fetched_at,
            Some(crate::rfc3339_canonical(
                DateTime::from_timestamp_millis(STAMP).unwrap()
            ))
        );
    }

    /// The reply Anthropic sent on 2026-10-22 alongside the real one: weekly and
    /// 5-hour at 0, the weekly reset unchanged, the 5-hour reset later.
    fn zeroed_replica(at: i64, weekly_reset: &str) -> Value {
        let mut headers = headers();
        for (key, value) in [
            ("7d-utilization", "0.0"),
            ("7d-reset", weekly_reset),
            ("5h-utilization", "0.0"),
            ("5h-reset", "1790396400"),
        ] {
            headers.insert(format!("anthropic-ratelimit-unified-{key}"), value.into());
        }
        json!({"provider":"claude", "credentialId":"oauth:claude:synthetic", "account":"a", "observedAtMs":at, "headers":headers})
    }

    #[tokio::test]
    async fn a_weekly_drop_with_an_unchanged_reset_is_refused_and_a_new_period_is_not() {
        let registry = registry().await;
        assert_eq!(
            registry
                .observe_calls(ObservationWriter::Broca, vec![observation(STAMP)])
                .accepted,
            1
        );
        let held = serde_json::to_value(registry.get_usage(None).await).unwrap();
        let result = registry.observe_calls(
            ObservationWriter::Broca,
            vec![zeroed_replica(STAMP + 1000, "1790740800")],
        );
        assert_eq!(result.accepted, 0);
        assert_eq!(result.ignored[0].reason, "window_regressed");
        assert_eq!(
            serde_json::to_value(registry.get_usage(None).await).unwrap(),
            held,
            "a refused reading must change nothing"
        );
        // A new weekly period may start at 0 only after the held reset has passed.
        let result = registry.observe_calls(
            ObservationWriter::Broca,
            vec![zeroed_replica(1790740800000, "1791345600")],
        );
        assert_eq!(result.accepted, 1);
        let after = registry.get_usage(None).await;
        let weekly = after[0].usage.as_ref().unwrap().secondary.as_ref().unwrap();
        assert_eq!(weekly.used_percent, 0.0);
    }

    #[tokio::test]
    async fn older_call_observations_are_ignored_without_changing_the_held_reading() {
        let registry = registry().await;
        assert_eq!(
            registry
                .observe_calls(ObservationWriter::Broca, vec![observation(STAMP)])
                .accepted,
            1
        );
        let before = serde_json::to_value(registry.get_usage(None).await).unwrap();
        for at in [STAMP - 1, STAMP] {
            let result = registry.observe_calls(ObservationWriter::Broca, vec![observation(at)]);
            assert_eq!(
                result.accepted, 0,
                "an older or equal observation must not be accepted"
            );
            assert_eq!(result.ignored[0].reason, "older_than_held");
            assert_eq!(
                serde_json::to_value(registry.get_usage(None).await).unwrap(),
                before
            );
        }
    }

    #[tokio::test]
    async fn ignored_calls_name_unknown_cold_unsupported_and_unusable_rows_independently() {
        let registry = registry().await;
        let mut cold = observation(STAMP);
        cold["account"] = json!("cold");
        cold["credentialId"] = json!("oauth:claude:cold");
        {
            let mut store = registry.store.lock().unwrap();
            let handle = CredentialHandle::scoped("oauth:claude:cold", "oauth");
            store.insert_known("claude", std::slice::from_ref(&handle), scheduler_now());
            let key = SlotKey::new("claude", handle);
            let mut slot = store.get(&key).unwrap().clone();
            slot.observation = Some(AccountObservation::new(Some("cold".into()), None));
            store.publish_if_current(&key, slot.incarnation, slot.attempt_sequence, slot);
        }
        let mut unknown = observation(STAMP);
        unknown["credentialId"] = json!("oauth:claude:unknown");
        let mut unsupported = observation(STAMP);
        unsupported["provider"] = json!("unsupported");
        let mut unusable = observation(STAMP);
        unusable["headers"] = json!({});
        let result = registry.observe_calls(
            ObservationWriter::Broca,
            vec![
                cold,
                unknown,
                unsupported,
                unusable,
                json!({"account":"bad"}),
                observation(STAMP),
            ],
        );
        assert_eq!(result.accepted, 1);
        assert_eq!(
            result.ignored.iter().map(|i| i.reason).collect::<Vec<_>>(),
            [
                "no_poll_reading_yet",
                "unknown_credential",
                "unsupported_provider",
                "no_usable_window",
                "invalid_observation"
            ]
        );
        assert_eq!(
            registry
                .call_observation_metrics()
                .ignored
                .values()
                .sum::<u64>(),
            5
        );
    }

    #[tokio::test(start_paused = true)]
    async fn claude_call_cadence_defers_only_recent_observations_and_keeps_backoff() {
        let registry = registry().await;
        let key = SlotKey::new(
            "claude",
            CredentialHandle::scoped("oauth:claude:synthetic", "oauth"),
        );
        let mut slot = registry.store.lock().unwrap().get(&key).unwrap().clone();
        let last = slot.last_poll_completed_at.unwrap();
        assert_eq!(slot.next_due_at, last + Duration::from_secs(180));
        assert!(
            slot.poll_due_at("claude", last + Duration::from_secs(179), false)
                > last + Duration::from_secs(179)
        );
        assert_eq!(
            slot.poll_due_at("claude", last + Duration::from_secs(180), false),
            last + Duration::from_secs(180)
        );
        tokio::time::advance(Duration::from_secs(179)).await;
        assert_eq!(
            registry
                .observe_calls(ObservationWriter::Broca, vec![observation(STAMP)])
                .accepted,
            1
        );
        slot = registry.store.lock().unwrap().get(&key).unwrap().clone();
        let (due, _) = crate::requests::select_due_round_robin(
            &registry.providers,
            vec![(key.clone(), slot.clone())],
            last + Duration::from_secs(180),
            None,
            false,
            crate::refresh::CONCURRENCY_CAP,
        );
        assert!(
            due.is_empty(),
            "recent calls must defer real scheduler admission"
        );
        assert_eq!(
            slot.poll_due_at("claude", last + Duration::from_secs(180), false),
            last + Duration::from_secs(179 + 180),
            "a reply reading holds the poll for one Claude interval after it"
        );
        // Readings that keep arriving hold the poll, but never past the
        // fifteen-minute backstop after the last poll.
        let mut busy = slot.clone();
        busy.last_call_observation_at = Some(last + Duration::from_secs(850));
        assert_eq!(
            busy.poll_due_at("claude", last + Duration::from_secs(860), false),
            last + Duration::from_secs(900)
        );
        assert_eq!(
            slot.poll_due_at("claude", last + Duration::from_secs(1079), false),
            last + Duration::from_secs(180)
        );
        assert_eq!(
            slot.poll_due_at("claude", last + Duration::from_secs(1079), false),
            last + Duration::from_secs(180)
        );
        let (due, _) = crate::requests::select_due_round_robin(
            &registry.providers,
            vec![(key.clone(), slot.clone())],
            last + Duration::from_secs(1079),
            None,
            false,
            crate::refresh::CONCURRENCY_CAP,
        );
        assert_eq!(
            due.len(),
            1,
            "call silence must resume real scheduler admission"
        );
        assert_eq!(
            slot.poll_due_at("codex", last + Duration::from_secs(180), false),
            last + Duration::from_secs(179 + 60),
            "Codex resumes one base interval after its last reply reading"
        );
        let other = refresh::next_slot_after_attempt(
            &refresh::ProviderSlot::due_now(last, slot.incarnation),
            "codex",
            FetchAttempt::success(None, "api", Usage::default()),
            last,
            last,
        );
        assert_eq!(other.next_due_at, last + refresh::BASE_INTERVAL);
        slot.last_failure_class = Some(refresh::FetchClass::Transient);
        slot.next_due_at = last + Duration::from_secs(600);
        assert_eq!(
            slot.poll_due_at("claude", last + Duration::from_secs(180), false),
            slot.next_due_at
        );
        slot.next_due_at = last;
        assert_eq!(
            slot.poll_due_at("claude", last + Duration::from_secs(180), false),
            last
        );
        let cold = refresh::ProviderSlot::due_now(Instant::now(), slot.incarnation);
        assert_eq!(cold.poll_due_at("claude", last, false), cold.next_due_at);
    }
}
