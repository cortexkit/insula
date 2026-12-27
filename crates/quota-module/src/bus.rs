//! Quota notices carry identities and digests, not bodies. The bounded local
//! queue and body cache let serving and credential refresh outlive a bus outage.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::Engine;
use cortexkit_bus_naming::AccountNames;
use cortexkit_bus_nats::{ConnectConfig, NatsConnection};
use cortexkit_bus_trait::{ContentDigest, Headers, Stream};
use quota_core::{saved_resets::SavedResetUse, UsageSnapshot};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::{registration::ClaimMinter, vault_client::BusRoute};

pub const EVENT_NAME: &str = "quota_sampled";
pub const EVENTS_GET: &str = "events_get";
const QUEUE_CAP: usize = 256;
const BODY_CAP: usize = 1024;
const PER_ACCOUNT_CAP: usize = 16;
/// A seat has its own sequence. Accountless entries of a provider share one: an
/// event id and its headers don't name the credential, because released readers
/// refuse a member they don't know. The body names it as `credentialRef`.
type SequenceKey = (String, Option<String>, Option<String>);
/// (provider, account, person, credential): use the record id only without an account.
type Key = (String, Option<String>, Option<String>, Option<String>);

#[derive(Clone)]
struct Sample {
    key: Key,
    body: Value,
    id: String,
    digest: ContentDigest,
    headers: Headers,
    published_at: i64,
}

#[derive(Default)]
struct Pending {
    /// The number of the newest snapshot that `offer` accepted.
    newest: u64,
    queue: VecDeque<Sample>,
    current: BTreeMap<Key, Value>,
    seen: HashMap<Key, Value>,
    complete: BTreeSet<String>,
    reset_use: BTreeMap<&'static str, SavedResetUse>,
    seq: HashMap<SequenceKey, u64>,
    bodies: VecDeque<Sample>,
}

/// Process-lifetime metrics and queue; no network operation holds its mutex.
pub struct QuotaSamples {
    pub watches: crate::usage_watch::UsageWatches,
    epoch: String,
    capacity: usize,
    pending: Mutex<Pending>,
    wake: Notify,
    state: Mutex<(&'static str, &'static str)>,
    published: AtomicU64,
    dropped: AtomicU64,
}

impl Default for QuotaSamples {
    fn default() -> Self {
        Self::new(String::new())
    }
}

impl std::fmt::Debug for QuotaSamples {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuotaSamples")
            .field("metrics", &self.metrics())
            .finish_non_exhaustive()
    }
}

impl QuotaSamples {
    pub fn new(epoch: String) -> Self {
        Self::with_capacity(epoch, QUEUE_CAP)
    }

    fn with_capacity(epoch: String, capacity: usize) -> Self {
        assert!(capacity > 0);
        Self {
            watches: crate::usage_watch::UsageWatches::new(epoch.clone()),
            epoch,
            capacity,
            pending: Mutex::new(Pending::default()),
            wake: Notify::new(),
            state: Mutex::new(("disabled", "not_started")),
            published: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    /// Called after a refresher turn and after a forwarded call reading, with
    /// the same filtered entries that usage.get serves. Only local enqueue work
    /// is allowed at this boundary.
    pub async fn observe(&self, snapshot: UsageSnapshot) {
        self.offer(snapshot);
    }

    fn offer(&self, snapshot: UsageSnapshot) {
        let current = snapshot
            .entries
            .into_iter()
            .filter_map(|entry| {
                let mut value = serde_json::to_value(entry).ok()?;
                value.as_object_mut()?.remove("accountInfo");
                let account = value["account"].as_str().map(str::to_owned);
                let credential = if account.is_none() {
                    value["credentialRef"].as_str().map(str::to_owned)
                } else {
                    None
                };
                let key = (
                    value["provider"].as_str()?.to_owned(),
                    account,
                    value["personId"].as_str().map(str::to_owned),
                    credential,
                );
                Some((key, value))
            })
            .collect::<BTreeMap<_, _>>();
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        // The refresher and each forwarded reading take and offer a snapshot on
        // their own task. One that was overtaken here would publish an older
        // reading under a newer sequence, or report a new account as removed.
        if snapshot.number < pending.newest {
            return;
        }
        pending.newest = snapshot.number;
        let complete: BTreeSet<_> = snapshot.complete_providers.into_iter().collect();
        let reset_use: BTreeMap<_, _> = snapshot.saved_reset_use.into_iter().flatten().collect();
        let mut metadata_changes: BTreeSet<_> = pending
            .complete
            .symmetric_difference(&complete)
            .cloned()
            .collect();
        for &provider in pending.reset_use.keys().chain(reset_use.keys()) {
            if pending.reset_use.get(provider) != reset_use.get(provider) {
                metadata_changes.insert(provider.to_owned());
            }
        }
        pending.complete = complete;
        pending.reset_use = reset_use;
        let queued = pending.queue.len();
        pending.queue.retain(|s| current.contains_key(&s.key));
        self.dropped
            .fetch_add((queued - pending.queue.len()) as u64, Ordering::Relaxed);
        // A removal invalidates a reader's snapshot, but there is no reading
        // to publish. Forget the old value so a returning row is seen again.
        pending.seen.retain(|key, _| {
            let present = current.contains_key(key);
            if !present {
                metadata_changes.remove(&key.0);
                self.watches
                    .changed(&key.0, key.1.as_deref(), key.2.as_deref(), key.3.as_deref());
            }
            present
        });
        pending.current = current;
        let changed = pending
            .current
            .iter()
            .filter(|(key, entry)| pending.seen.get(*key) != Some(*entry))
            .map(|(key, entry)| (key.clone(), entry.clone()))
            .collect::<Vec<_>>();
        for (key, entry) in changed {
            metadata_changes.remove(&key.0);
            self.watches
                .changed(&key.0, key.1.as_deref(), key.2.as_deref(), key.3.as_deref());
            pending.seen.insert(key.clone(), entry.clone());
            self.enqueue(&mut pending, key, entry);
        }
        for provider in metadata_changes {
            self.watches.changed(&provider, None, None, None);
        }
        drop(pending);
        self.wake.notify_one();
    }

    fn enqueue(&self, pending: &mut Pending, key: Key, mut body: Value) {
        let seq = pending
            .seq
            .entry((key.0.clone(), key.1.clone(), key.2.clone()))
            .or_default();
        *seq = seq.checked_add(1).expect("quota sample sequence exhausted");
        body["epoch"] = json!(self.epoch);
        body["seq"] = json!(*seq);
        let mut identity = BTreeMap::from([
            ("provider", json!(key.0)),
            ("epoch", json!(self.epoch)),
            ("seq", json!(*seq)),
        ]);
        if let Some(account) = &key.1 {
            identity.insert("account", json!(account));
        }
        // Only present for a seat, so every other sample keeps its id.
        if let Some(person) = &key.2 {
            identity.insert("person", json!(person));
        }
        // These keys are ASCII, values are strings or exact unsigned integers.
        // The sorted map is their JCS spelling, without float rounding
        // that would collapse adjacent process sequences above 2^53.
        let id = format!(
            "{}",
            ContentDigest::of_bytes(&serde_json::to_vec(&identity).unwrap())
        );
        let bytes = serde_json::to_vec(&body).expect("serialized usage entry");
        let digest = ContentDigest::of_bytes(&bytes);
        let mut headers = Headers::from([
            ("kind".into(), EVENT_NAME.into()),
            ("provider".into(), key.0.clone()),
            ("epoch".into(), self.epoch.clone()),
            ("seq".into(), seq.to_string()),
        ]);
        // Readers check the headers against the body, so an account id is here even
        // when it is an email address, as for Antigravity.
        if let Some(account) = &key.1 {
            headers.insert("account".into(), account.clone());
        }
        if let Some(person) = &key.2 {
            headers.insert("person".into(), person.clone());
        }
        let sample = Sample {
            key,
            body,
            id,
            digest,
            headers,
            published_at: now_ms(),
        };
        if pending.queue.len() == self.capacity {
            pending.queue.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        pending.queue.push_back(sample);
    }

    fn replay_current(&self) {
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        // New credentials mean a new session. Keep queued first readings on the
        // first connection; on reconnection the current snapshot replaces history.
        let current = pending.current.clone();
        self.dropped
            .fetch_add(pending.queue.len() as u64, Ordering::Relaxed);
        pending.queue.clear();
        for (key, entry) in current {
            self.enqueue(&mut pending, key, entry);
        }
    }

    fn pop(&self) -> Option<Sample> {
        self.pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .queue
            .pop_front()
    }

    fn retain_body(&self, sample: &Sample) {
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        pending.bodies.push_back(sample.clone());
        let mut count = 0;
        pending.bodies = std::mem::take(&mut pending.bodies)
            .into_iter()
            .rev()
            .filter(|s| {
                if s.key != sample.key {
                    return true;
                }
                count += 1;
                count <= PER_ACCOUNT_CAP
            })
            .collect::<VecDeque<_>>()
            .into_iter()
            .rev()
            .collect();
        while pending.bodies.len() > BODY_CAP {
            pending.bodies.pop_front();
        }
    }

    /// Cache-only body retrieval. A missed/evicted key requires a usage.get
    /// snapshot, not an attempt to reconstruct history from the latest reading.
    pub fn events_get(&self, key: &str, name: &str) -> Value {
        if key.len() != 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return json!({"error":{"code":"invalid_request","message":"event_key must be 64 lowercase hex characters"}});
        }
        if name != EVENT_NAME {
            return json!({"error":{"code":"event_name_mismatch","message":"expected quota_sampled"}});
        }
        let pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        match pending.bodies.iter().find(|s| s.id == key) {
            Some(s) => json!({"result": {"body": s.body, "digest": s.digest.to_string(),
                "event_key": s.id, "event_name": EVENT_NAME, "published_at": s.published_at}}),
            None => {
                json!({"error":{"code":"event_not_found","message":"event expired or unknown; read usage.get"}})
            }
        }
    }

    fn set_state(&self, state: &'static str, reason: &'static str) {
        let mut previous = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if *previous != (state, reason) {
            eprintln!("{} bus: {state} ({reason})", quota_core::LOG_TAG);
            *previous = (state, reason);
        }
    }

    pub fn metrics(&self) -> Value {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut metrics = json!({"busPublishState": {"state": state.0, "reason": state.1},
            "quotaSamplesPublished": self.published.load(Ordering::Relaxed),
            "quotaSamplesDropped": self.dropped.load(Ordering::Relaxed)});
        metrics
            .as_object_mut()
            .unwrap()
            .extend(self.watches.metrics().as_object().unwrap().clone());
        metrics
    }

    pub fn spawn(
        self: &Arc<Self>,
        path: PathBuf,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_with_claims(path, cancel, None)
    }

    pub fn spawn_with_claims(
        self: &Arc<Self>,
        path: PathBuf,
        cancel: CancellationToken,
        claims: Option<ClaimMinter>,
    ) -> tokio::task::JoinHandle<()> {
        let samples = Arc::clone(self);
        tokio::spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => {},
                _ = samples.run(path, claims) => {},
            }
            samples.set_state("disabled", "shutdown");
        })
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

// Only these structural fields cross the credential boundary; credential values
// are never Debug-formatted or copied into health/error messages.
#[derive(Clone, Deserialize)]
struct Credential {
    jwt: String,
    exp: i64,
    acct: String,
    inbox_prefix: String,
    server_url: String,
    credential_public: String,
    spawn_generation: u64,
    credential_epoch: u64,
}

impl Credential {
    fn validate(&self) -> Result<(), &'static str> {
        AccountNames::derive(&self.acct).map_err(|_| "bus_invalid_account")?;
        let config = ConnectConfig::new(&self.credential_public).map_err(|_| "bus_invalid_key")?;
        if config.inbox_prefix() != self.inbox_prefix {
            return Err("bus_invalid_inbox");
        }
        let address = self
            .server_url
            .parse::<async_nats::ServerAddr>()
            .map_err(|_| "bus_invalid_url")?;
        if address.scheme() != "nats"
            || address.username().is_some()
            || address.password().is_some()
            || !matches!(address.host(), "127.0.0.1" | "localhost" | "::1")
        {
            return Err("bus_nonlocal_url");
        }
        if self.exp <= now_ms() / 1000 {
            return Err("bus_expired_credential");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Renewal {
    jwt: String,
    exp: i64,
    credential_public: String,
    spawn_generation: u64,
    credential_epoch: u64,
}

struct Session {
    credential: Credential,
    connection: NatsConnection,
    names: AccountNames,
    route: Arc<BusRoute>,
    transport: Option<SessionRuntime>,
}

// async-nats has graceful drain but no abortive close. A session-owned runtime
// lets shutdown and renewal stop reconnect tasks and buffered commands instead
// of leaving them alive with an expired credential snapshot.
struct SessionRuntime(Option<tokio::runtime::Runtime>);

impl Drop for SessionRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        drop(self.transport.take());
    }
}

impl Session {
    async fn open(route: Arc<BusRoute>) -> Result<Self, &'static str> {
        let credential = serde_json::from_value(route.call("ckbus.credential", json!({})).await?)
            .map_err(|_| "bus_invalid_credential")?;
        Self::connect(route, credential).await
    }

    async fn connect(route: Arc<BusRoute>, credential: Credential) -> Result<Self, &'static str> {
        credential.validate()?;
        let signer = Arc::clone(&route);
        let key = credential.credential_public.clone();
        let jwt = credential.jwt.clone();
        let options =
            async_nats::ConnectOptions::with_auth_callback(move |nonce| {
                let signer = Arc::clone(&signer);
                let key = key.clone();
                let jwt = jwt.clone();
                async move {
                    let signed = signer.call("ckbus.nonce_sign", json!({
                    "credential_public": key,
                    "nonce_b64": base64::engine::general_purpose::STANDARD.encode(nonce),
                })).await.map_err(async_nats::AuthError::new)?;
                    let signature = signed["signature_b64"]
                        .as_str()
                        .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
                        .filter(|bytes| bytes.len() == 64)
                        .ok_or_else(|| async_nats::AuthError::new("bus_invalid_signature"))?;
                    let mut auth = async_nats::Auth::new();
                    auth.jwt = Some(jwt);
                    auth.signature = Some(signature);
                    Ok(auth)
                }
            })
            .max_reconnects(1)
            .reconnect_delay_callback({
                let first = std::sync::atomic::AtomicBool::new(true);
                move |_| {
                    if first.swap(false, Ordering::Relaxed) {
                        Duration::ZERO
                    } else {
                        Duration::from_secs(365 * 24 * 3600)
                    }
                }
            })
            .ignore_discovered_servers()
            .connection_timeout(Duration::from_secs(2));
        let transport = SessionRuntime(Some(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .map_err(|_| "bus_runtime_failed")?,
        ));
        let config =
            ConnectConfig::new(&credential.credential_public).map_err(|_| "bus_invalid_key")?;
        let url = credential.server_url.clone();
        let connection = transport
            .0
            .as_ref()
            .unwrap()
            .spawn(async move { NatsConnection::connect(url, options, config).await })
            .await
            .map_err(|_| "bus_connect_join_failed")?
            .map_err(|_| "bus_connect_failed")?;
        let names = AccountNames::derive(&credential.acct).map_err(|_| "bus_invalid_account")?;
        Ok(Self {
            credential,
            connection,
            names,
            route,
            transport: Some(transport),
        })
    }

    async fn renew(&mut self) -> Result<(), &'static str> {
        let response = self
            .route
            .call(
                "ckbus.credential_renew",
                json!({"credential_public": self.credential.credential_public}),
            )
            .await;
        let mut credential = self.credential.clone();
        match response {
            Ok(value) => {
                let renewal: Renewal =
                    serde_json::from_value(value).map_err(|_| "bus_invalid_renewal")?;
                if renewal.credential_public != credential.credential_public
                    || renewal.spawn_generation != credential.spawn_generation
                    || renewal.credential_epoch != credential.credential_epoch
                    || renewal.exp <= credential.exp
                {
                    return Err("bus_renewal_mismatch");
                }
                credential.jwt = renewal.jwt;
                credential.exp = renewal.exp;
            }
            Err(
                "ckbus_credential_superseded"
                | "ckbus_credential_revoked"
                | "ckbus_generation_not_live",
            ) => {
                credential =
                    serde_json::from_value(self.route.call("ckbus.credential", json!({})).await?)
                        .map_err(|_| "bus_invalid_credential")?;
            }
            Err(error) => return Err(error),
        }
        // The nonce callback captures a JWT snapshot. A renewal therefore needs
        // a new transport, not just a later expiry on the old session metadata.
        drop(self.transport.take());
        *self = Self::connect(Arc::clone(&self.route), credential).await?;
        Ok(())
    }
}

impl QuotaSamples {
    /// Publish at most one queued notice through an already authenticated bus.
    /// Provisioning and credential lifecycle belong to the caller; the production
    /// drain and private-bus integration tests share this exact publishing path.
    pub async fn publish_pending(
        &self,
        connection: &NatsConnection,
        names: &AccountNames,
    ) -> Result<bool, &'static str> {
        let Some(sample) = self.pop() else {
            return Ok(false);
        };
        if let Err(reason) = self.publish(connection, names, sample).await {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Err(reason);
        }
        Ok(true)
    }

    async fn publish(
        &self,
        connection: &NatsConnection,
        names: &AccountNames,
        sample: Sample,
    ) -> Result<(), &'static str> {
        let subject = names
            .event_subject("insula", EVENT_NAME, 1)
            .map_err(|_| "bus_invalid_subject")?;
        // Install the immutable body before publishing so a fast consumer can
        // fetch it as soon as JetStream delivers the notice, even before our ack.
        self.retain_body(&sample);
        let receipt = tokio::time::timeout(
            Duration::from_secs(5),
            connection.stream(&names.streams().event).publish(
                &subject,
                &sample.id,
                sample.digest,
                sample.headers,
            ),
        )
        .await
        .map_err(|_| "bus_publish_timeout")?
        .map_err(|_| "bus_publish_failed")?;
        // A duplicate ack still confirms this immutable key is stored. Sequence
        // allocation never reuses a key, so it can only be an idempotent retry.
        let _duplicate = receipt.duplicate();
        self.published.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn run(&self, path: PathBuf, claims: Option<ClaimMinter>) {
        self.set_state("connecting", "startup");
        // The shared transport keeps reader tasks for its process-lifetime
        // connection. Reuse one bus route rather than orphaning one per retry.
        let route = Arc::new(BusRoute::new(path, claims));
        let mut failures = 0u32;
        let mut connected_before = false;
        loop {
            let result = async {
                let mut session = Session::open(Arc::clone(&route)).await?;
                if connected_before {
                    self.replay_current();
                }
                connected_before = true;
                self.set_state("publishing", "connected");
                loop {
                    if session.credential.exp.saturating_sub(now_ms() / 1000) < 300 {
                        session.renew().await?;
                        self.replay_current();
                    }
                    if session.connection.client().connection_state()
                        != async_nats::connection::State::Connected
                    {
                        return Err("bus_disconnected");
                    }
                    let wake = self.wake.notified();
                    if self
                        .publish_pending(&session.connection, &session.names)
                        .await?
                    {
                        failures = 0;
                    } else {
                        tokio::select! {
                            _ = wake => {},
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {},
                        }
                    }
                }
            }
            .await;
            let Err(reason): Result<(), &'static str> = result else {
                unreachable!()
            };
            self.set_state("unavailable", reason);
            failures = failures.saturating_add(1);
            let delay = (1u64 << failures.min(9)).min(300);
            tokio::time::sleep(Duration::from_secs(delay)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    struct ClaudePoll;
    #[async_trait::async_trait]
    impl quota_core::provider::UsageProvider for ClaudePoll {
        fn name(&self) -> &str {
            "claude"
        }
        fn handles(
            &self,
        ) -> Result<Vec<quota_core::provider::CredentialHandle>, quota_core::provider::HandlesError>
        {
            Ok(vec![quota_core::provider::CredentialHandle::scoped(
                "oauth:claude:synthetic",
                "oauth",
            )])
        }
        async fn fetch_handle(
            &self,
            _: &quota_core::provider::CredentialHandle,
        ) -> quota_core::provider::FetchAttempt {
            quota_core::provider::FetchAttempt::from_provider_usage(Ok(serde_json::from_value(serde_json::json!({
                "provider":"claude", "account":"work", "source":"oauth", "usage":{"primary":{"usedPercent":90.0}}
            })).unwrap()))
        }
    }

    #[tokio::test]
    async fn an_applied_call_reading_enters_the_existing_quota_sample_queue() {
        let registry = quota_core::Registry::new(vec![Box::new(ClaudePoll)]);
        registry
            .refresh_tick(&tokio_util::sync::CancellationToken::new())
            .await;
        let samples = super::QuotaSamples::new(registry.drop_page(None).await.epoch);
        samples.observe(registry.usage_snapshot(None).await).await;
        assert!(samples.pop().is_some());
        let result = registry.observe_calls(quota_core::call_observations::ObservationWriter::Broca, vec![serde_json::json!({"provider":"claude", "credentialId":"oauth:claude:synthetic", "observedAtMs":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64 + 1000,
            "headers":{"anthropic-ratelimit-unified-5h-utilization":"0.95"}})]);
        assert_eq!(result.accepted, 1);
        samples.observe(registry.usage_snapshot(None).await).await;
        let sample = samples
            .pop()
            .expect("call reading must queue a quota sample");
        assert_eq!(sample.body["usage"]["primary"]["usedPercent"], 95.0);
        assert_eq!(sample.body["account"], "work");
        assert!(samples.pop().is_none());
    }
    use super::*;
    use quota_core::model::ProviderUsage;

    /// Entries as a snapshot, for a test in which the order of arrival is right.
    fn taken(entries: Vec<ProviderUsage>) -> UsageSnapshot {
        UsageSnapshot {
            entries,
            ..Default::default()
        }
    }

    fn entry(account: Option<&str>, at: &str) -> ProviderUsage {
        let mut value = json!({"provider":"deepseek", "source":"api", "fetchedAt":at,
            "usage":{"primary":{"usedPercent":25.0,"modelScope":"all"}},
            "accountInfo":{"email":"private@example.com","orgName":"private org"}});
        if let Some(account) = account {
            value["account"] = json!(account);
        }
        serde_json::from_value(value).unwrap()
    }

    const BARE: &str = "apikey:deepseek";
    const SERVER: &str = "apikey:deepseek:server";
    const VECTOR_EPOCH: &str = "00000000-0000-4000-8000-000000000001";

    fn stored_key(id: &str, percent: f64) -> ProviderUsage {
        let label = (id == SERVER).then_some("server");
        let value = json!({
            "provider":"deepseek", "apiProvider":"deepseek", "credentialRef":id,
            "source":"vault", "fetchedAt":"2026-01-15T12:00:00.000000000+00:00",
            "sameKey":if id == SERVER { "3b80e5a1f6974c2d8e0a5d61c7f4b392" } else { "9f2c41d07be85a36c1d4e0f7382b6a95" },
            "usage":{"primary":{"usedPercent":percent,"windowMinutes":60,"windowKind":"hourly","resetsAt":"2026-01-15T13:00:00Z"}},
        });
        let mut row: ProviderUsage = serde_json::from_value(value).unwrap();
        row.label = label.map(str::to_owned);
        row
    }

    fn watch_samples(samples: &QuotaSamples) {
        let watch = subc_protocol::Frame::build(
            subc_protocol::FrameType::Request,
            subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
            5,
            7,
            91,
            Vec::new(),
        )
        .unwrap();
        samples.watches.subscribe(&watch).unwrap();
        samples.watches.try_next().unwrap();
    }

    fn assert_stored_key_identity(sample: &Sample, id: &str, seq: u64) {
        let identity = json!({"provider":"deepseek", "epoch":VECTOR_EPOCH, "seq":seq});
        let headers = Headers::from([
            ("provider".into(), "deepseek".into()),
            ("epoch".into(), VECTOR_EPOCH.into()),
            ("kind".into(), "quota_sampled".into()),
            ("seq".into(), seq.to_string()),
        ]);
        assert_eq!(sample.headers, headers);
        assert_eq!(
            sample.id,
            ContentDigest::of_bytes(&serde_json::to_vec(&identity).unwrap()).to_string()
        );
        assert_eq!(sample.body["credentialRef"], id);
    }

    /// Released readers compute the event id from provider, epoch and sequence
    /// and refuse unknown headers, so a second stored key must change neither.
    #[tokio::test]
    async fn stored_keys_share_one_sequence_and_keep_the_released_headers() {
        let samples = QuotaSamples::new(VECTOR_EPOCH.into());
        let bare = stored_key(BARE, 10.0);
        let server = stored_key(SERVER, 70.0);
        samples.observe(taken(vec![bare.clone()])).await;
        assert_stored_key_identity(&samples.pop().unwrap(), BARE, 1);
        watch_samples(&samples);

        // A second key is one new sample. The first key's reading didn't change.
        samples
            .observe(taken(vec![bare.clone(), server.clone()]))
            .await;
        assert_stored_key_identity(&samples.pop().unwrap(), SERVER, 2);
        assert!(samples.pop().is_none());
        assert_eq!(watched_credential(&samples), SERVER);

        // Its removal publishes nothing, but it is a change of the list.
        samples.observe(taken(vec![bare])).await;
        assert!(samples.pop().is_none());
        assert_eq!(watched_credential(&samples), SERVER);

        // Alone now, it still can't reuse a number of the other key.
        samples.observe(taken(vec![server])).await;
        assert_stored_key_identity(&samples.pop().unwrap(), SERVER, 3);
        assert!(samples.pop().is_none());
    }

    fn watched_credential(samples: &QuotaSamples) -> Value {
        let notice = samples.watches.try_next().unwrap();
        assert!(samples.watches.try_next().is_none());
        serde_json::from_slice::<Value>(&notice.body).unwrap()["credentialRef"].clone()
    }

    #[tokio::test]
    async fn a_cause_changes_the_bus_body_not_its_released_identity() {
        use quota_core::causes::UsageCause;
        let legacy = QuotaSamples::new(VECTOR_EPOCH.into());
        let with_cause = QuotaSamples::new(VECTOR_EPOCH.into());
        let mut row = ProviderUsage::degraded_with_class("deepseek", "401", "credential_rejected");
        row.credential_ref = Some(SERVER.into());
        legacy.observe(taken(vec![row.clone()])).await;
        row.causes = Some(
            UsageCause::KeyRefused {
                provider: "deepseek".into(),
            }
            .to_wire(None),
        );
        with_cause.observe(taken(vec![row])).await;
        let old = legacy.pop().unwrap();
        let new = with_cause.pop().unwrap();
        assert_stored_key_identity(&new, SERVER, 1);
        assert_eq!(old.id, new.id);
        assert_eq!(old.headers, new.headers);
        assert_ne!(old.digest, new.digest);
        assert_eq!(new.body["causes"][0]["code"], "key_refused");
        let mut projected = new.body;
        projected.as_object_mut().unwrap().remove("causes");
        assert_eq!(old.body, projected);
    }

    #[tokio::test]
    async fn committed_stored_key_bus_vector_matches() {
        let samples = QuotaSamples::new(VECTOR_EPOCH.into());
        let bare = stored_key(BARE, 10.0);
        samples
            .observe(taken(vec![bare.clone(), stored_key(SERVER, 70.0)]))
            .await;
        assert_stored_key_identity(&samples.pop().unwrap(), BARE, 1);
        assert_stored_key_identity(&samples.pop().unwrap(), SERVER, 2);
        // A new figure always comes with a new time; readers keep one per instant.
        let mut changed = stored_key(SERVER, 75.0);
        changed.fetched_at = Some("2026-01-15T12:01:00.000000000+00:00".into());
        samples.observe(taken(vec![bare, changed])).await;
        let sample = samples.pop().unwrap();
        assert_stored_key_identity(&sample, SERVER, 3);
        assert!(samples.pop().is_none());
        let bytes = serde_json::to_vec(&json!({"event_key":sample.id, "digest":sample.digest.to_string(), "headers":sample.headers, "body":sample.body})).unwrap();
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/quota-wire-v6/bus-change.json");
        if std::env::var("INSULA_WRITE_VECTORS").as_deref() == Ok("1") {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(path).expect("generate the bus sample first"),
            bytes
        );
    }

    /// The failed and the stale row of the recorded `usage.get`, as this
    /// publisher sends them.
    #[tokio::test]
    async fn committed_cause_bus_vectors_match() {
        let directory =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/quota-wire-v7");
        let reply = std::fs::read(directory.join("usage-get.json")).unwrap();
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        let mut recorded = 0;
        for row in reply["result"].as_array().unwrap() {
            if !row["causes"].is_array() {
                continue;
            }
            let name = if row["stale"].is_object() {
                "bus-stale.json"
            } else {
                "bus-failed.json"
            };
            let samples = QuotaSamples::new(VECTOR_EPOCH.into());
            samples
                .observe(taken(vec![serde_json::from_value(row.clone()).unwrap()]))
                .await;
            let sample = samples.pop().unwrap();
            assert_eq!(sample.body["causes"], row["causes"]);
            let bytes = serde_json::to_vec(&json!({"event_key":sample.id, "digest":sample.digest.to_string(), "headers":sample.headers, "body":sample.body})).unwrap();
            let path = directory.join(name);
            if std::env::var("INSULA_WRITE_VECTORS").as_deref() == Ok("1") {
                std::fs::write(&path, &bytes).unwrap();
            }
            assert_eq!(
                std::fs::read(path).expect("generate the bus samples first"),
                bytes
            );
            recorded += 1;
        }
        assert_eq!(recorded, 2);
    }

    #[tokio::test]
    async fn account_metadata_never_enters_a_sample() {
        let samples = QuotaSamples::new("epoch".into());
        samples
            .observe(taken(vec![entry(Some("a"), "2026-01-01T00:00:00Z")]))
            .await;
        let s = samples.pop().unwrap();
        assert!(
            s.body.get("accountInfo").is_none(),
            "accountInfo must not leave usage.get"
        );
        let encoded = serde_json::to_string(&s.body).unwrap();
        assert!(!encoded.contains("private@example.com"));
        assert!(!s.headers.values().any(|v| v.contains("private")));
    }

    /// The body is the row of `usage.get` without `accountInfo`. The headers name
    /// the same account, also when it is an email address: a reader refuses a
    /// sample whose header and body differ.
    #[tokio::test]
    async fn a_sample_has_exactly_the_agreed_body_and_headers() {
        let row = |account: &str| {
            json!({
                "provider":"antigravity", "apiProvider":"google", "account":account,
                "personId":"person-1", "credentialRef":"antigravity:google:label",
                "source":"vault", "fetchedAt":"2026-01-01T00:00:00Z",
                "stale":{"since":"2026-01-01T00:05:00Z","class":"upstream_failed"},
                "usage":{"primary":{"usedPercent":25.0}},
                "spend":[{"id":"credits","label":"Credits","funding":"purchased","basis":"reported"}],
                "savedResets":{"availableCount":1,"credits":[]},
                "errorClass":"upstream_failed", "error":"synthetic failure",
            })
        };
        for account in ["account-1", "person@example.com"] {
            let mut served = row(account);
            served["accountInfo"] = json!({"email":"private@example.com","orgName":"private org"});
            let samples = QuotaSamples::new("epoch".into());
            let watch = subc_protocol::Frame::build(
                subc_protocol::FrameType::Request,
                subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
                5,
                7,
                91,
                Vec::new(),
            )
            .unwrap();
            samples.watches.subscribe(&watch).unwrap();
            samples.watches.try_next().unwrap();
            samples
                .observe(taken(vec![serde_json::from_value(served).unwrap()]))
                .await;

            let sample = samples.pop().unwrap();
            let mut body = row(account);
            body["epoch"] = json!("epoch");
            body["seq"] = json!(1);
            assert_eq!(sample.body, body);
            let headers = [
                ("kind", "quota_sampled"),
                ("provider", "antigravity"),
                ("account", account),
                ("person", "person-1"),
                ("epoch", "epoch"),
                ("seq", "1"),
            ];
            let headers: Headers = headers
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect();
            assert_eq!(sample.headers, headers);

            let notice = samples.watches.try_next().unwrap();
            let notice: Value = serde_json::from_slice(&notice.body).unwrap();
            assert_eq!(notice["account"], account);
        }
    }

    /// Two seats of one workspace are two samples, each carrying a `person`
    /// header; a row without a person carries none and keeps its sample id.
    #[tokio::test]
    async fn each_seat_is_sampled_with_its_person_and_a_merged_row_without_one() {
        let samples = QuotaSamples::new("epoch".into());
        let seat = |person: Option<&str>| {
            let mut entry = entry(Some("workspace-1"), "2026-01-01T00:00:00Z");
            entry.person_id = person.map(str::to_string);
            entry
        };
        samples
            .observe(taken(vec![seat(Some("person-1")), seat(Some("person-2"))]))
            .await;
        let first = samples.pop().unwrap();
        let second = samples.pop().unwrap();
        assert!(samples.pop().is_none());
        assert_eq!(
            first.headers.get("person").map(String::as_str),
            Some("person-1")
        );
        assert_eq!(
            second.headers.get("person").map(String::as_str),
            Some("person-2")
        );
        assert_eq!(first.body["personId"], "person-1");
        assert_ne!(first.id, second.id);

        let merged_samples = QuotaSamples::new("epoch".into());
        let plain = QuotaSamples::new("epoch".into());
        merged_samples.observe(taken(vec![seat(None)])).await;
        plain
            .observe(taken(vec![entry(
                Some("workspace-1"),
                "2026-01-01T00:00:00Z",
            )]))
            .await;
        let merged = merged_samples.pop().unwrap();
        let plain = plain.pop().unwrap();
        assert!(!merged.headers.contains_key("person"));
        assert_eq!(
            (merged.id, merged.headers, merged.body),
            (plain.id, plain.headers, plain.body)
        );
    }

    #[tokio::test]
    async fn unchanged_turn_emits_nothing_and_changed_reading_advances_per_key() {
        let samples = QuotaSamples::new("epoch".into());
        let first = entry(Some("a"), "2026-01-01T00:00:00Z");
        samples
            .observe(taken(vec![first.clone(), first.clone()]))
            .await;
        assert_eq!(samples.pop().unwrap().body["seq"], 1);
        assert!(samples.pop().is_none(), "one sample per key per turn");
        samples.observe(taken(vec![first.clone()])).await;
        assert!(
            samples.pop().is_none(),
            "an unchanged turn must publish nothing"
        );
        samples
            .observe(taken(vec![first, entry(Some("b"), "2026-01-01T00:00:00Z")]))
            .await;
        let b = samples.pop().unwrap();
        assert_eq!(b.key.1.as_deref(), Some("b"));
        assert_eq!(b.body["seq"], 1);
        samples
            .observe(taken(vec![entry(Some("a"), "2026-01-01T00:01:00Z")]))
            .await;
        assert_eq!(samples.pop().unwrap().body["seq"], 2);
    }

    #[tokio::test]
    async fn external_audit_finding_15_removed_account_invalidates_usage_watches() {
        let samples = QuotaSamples::new("epoch".into());
        let retained = entry(Some("retained"), "2026-01-01T00:00:00Z");
        let removed = entry(Some("removed"), "2026-01-01T00:00:00Z");
        samples
            .observe(taken(vec![retained.clone(), removed.clone()]))
            .await;
        assert!(samples.pop().is_some());
        assert!(samples.pop().is_some());
        let frame = subc_protocol::Frame::build(
            subc_protocol::FrameType::Request,
            subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
            5,
            7,
            91,
            br#"{"method":"usage.watch"}"#.to_vec(),
        )
        .unwrap();
        samples.watches.subscribe(&frame).unwrap();
        let initial = samples.watches.try_next().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&initial.body).unwrap()["seq"],
            1
        );

        samples.observe(taken(vec![retained.clone()])).await;

        let removal = samples.watches.try_next().expect(
            "removing an account must invalidate watches even when survivors are unchanged",
        );
        let removal: Value = serde_json::from_slice(&removal.body).unwrap();
        assert_eq!(removal["seq"], 2);
        assert_eq!(removal["provider"], "deepseek");
        assert_eq!(removal["account"], "removed");
        assert!(removal.get("usage").is_none());
        assert!(samples.pop().is_none());

        samples.observe(taken(vec![retained.clone()])).await;
        assert!(samples.watches.try_next().is_none());

        samples.observe(taken(vec![retained, removed])).await;
        let returned = samples.watches.try_next().unwrap();
        let returned: Value = serde_json::from_slice(&returned.body).unwrap();
        assert_eq!(returned["seq"], 3);
        assert_eq!(returned["account"], "removed");
        assert!(samples.watches.try_next().is_none());
        let sample = samples.pop().unwrap();
        assert_eq!(sample.key.1.as_deref(), Some("removed"));
        assert_eq!(sample.body["seq"], 2);
    }

    #[tokio::test]
    async fn watches_see_completeness_and_reset_policy_changes_without_new_samples() {
        let samples = QuotaSamples::new("epoch".into());
        let frame = subc_protocol::Frame::build(
            subc_protocol::FrameType::Request,
            subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
            5,
            7,
            91,
            br#"{"method":"usage.watch"}"#.to_vec(),
        )
        .unwrap();
        let mut snapshot = UsageSnapshot {
            number: 1,
            saved_reset_use: Some([
                ("claude", SavedResetUse::ByHand),
                ("codex", SavedResetUse::ByHand),
            ]),
            ..UsageSnapshot::default()
        };
        samples.observe(snapshot.clone()).await;
        samples.watches.subscribe(&frame).unwrap();
        samples.watches.try_next().unwrap();

        snapshot.number += 1;
        snapshot.complete_providers.push("claude-console".into());
        samples.observe(snapshot.clone()).await;
        let next = samples
            .watches
            .try_next()
            .expect("an empty provider became authoritative");
        assert_eq!(
            serde_json::from_slice::<Value>(&next.body).unwrap()["provider"],
            "claude-console"
        );

        snapshot.number += 1;
        snapshot.saved_reset_use.as_mut().unwrap()[1].1 = SavedResetUse::BeforeExpiry;
        samples.observe(snapshot.clone()).await;
        let next = samples
            .watches
            .try_next()
            .expect("the Codex reset policy changed");
        assert_eq!(
            serde_json::from_slice::<Value>(&next.body).unwrap()["provider"],
            "codex"
        );

        snapshot.number += 1;
        samples.observe(snapshot).await;
        assert!(samples.watches.try_next().is_none());
        assert!(samples.pop().is_none());
    }

    /// A turn that is overtaken between its snapshot and its offer must not put
    /// the older reading back, neither in the queue nor for a reconnect.
    #[tokio::test]
    async fn a_reading_that_was_overtaken_is_not_published_as_the_newer_one() {
        let registry = quota_core::Registry::new(vec![Box::new(ClaudePoll)]);
        registry.refresh_tick(&CancellationToken::new()).await;
        let samples = QuotaSamples::new("epoch".into());
        let overtaken = registry.usage_snapshot(None).await;
        let result = registry.observe_calls(
            quota_core::call_observations::ObservationWriter::Broca,
            vec![
                json!({"provider":"claude", "credentialId":"oauth:claude:synthetic",
                "observedAtMs":now_ms() + 1000,
                "headers":{"anthropic-ratelimit-unified-5h-utilization":"0.95"}}),
            ],
        );
        assert_eq!(result.accepted, 1);
        samples.observe(registry.usage_snapshot(None).await).await;
        samples.observe(overtaken).await;

        let used = |sample: Sample| sample.body["usage"]["primary"]["usedPercent"].clone();
        assert_eq!(used(samples.pop().unwrap()), 95.0);
        assert!(
            samples.pop().is_none(),
            "the overtaken reading must not follow the newer one"
        );
        samples.replay_current();
        assert_eq!(used(samples.pop().unwrap()), 95.0);
    }

    /// An overtaken snapshot without a new account must not withdraw it.
    #[tokio::test]
    async fn an_overtaken_snapshot_does_not_report_a_new_account_as_removed() {
        let at = "2026-01-01T00:00:00Z";
        let snapshot = |number, accounts: &[&str]| UsageSnapshot {
            entries: accounts.iter().map(|id| entry(Some(id), at)).collect(),
            number,
            ..Default::default()
        };
        let samples = QuotaSamples::new("epoch".into());
        samples.observe(snapshot(1, &["old"])).await;
        samples.observe(snapshot(3, &["old", "new"])).await;
        samples.observe(snapshot(2, &["old"])).await;
        let queued = [samples.pop().unwrap(), samples.pop().unwrap()];
        assert_eq!(queued.map(|s| s.body["account"].clone()), ["old", "new"]);
        assert_eq!(samples.metrics()["quotaSamplesDropped"], 0);

        samples.observe(snapshot(4, &["old"])).await;
        samples.replay_current();
        assert_eq!(samples.pop().unwrap().body["account"], "old");
        assert!(samples.pop().is_none(), "a real removal still counts");
    }

    #[tokio::test]
    async fn unlabelled_rows_are_keys_and_absent_rows_are_withheld() {
        let samples = QuotaSamples::new("epoch".into());
        samples
            .observe(taken(vec![entry(None, "2026-01-01T00:00:00Z")]))
            .await;
        let first = samples.pop().unwrap();
        assert_eq!(first.key, ("deepseek".into(), None, None, None));
        assert!(!first.headers.contains_key("account"));
        samples
            .observe(taken(vec![entry(None, "2026-01-01T00:01:00Z")]))
            .await;
        assert_eq!(samples.pop().unwrap().body["seq"], 2);
        samples
            .observe(taken(vec![entry(None, "2026-01-01T00:02:00Z")]))
            .await;
        samples.observe(taken(vec![])).await;
        assert!(samples.pop().is_none());
        samples.replay_current();
        assert!(samples.pop().is_none());
    }

    #[tokio::test]
    async fn overflow_drops_oldest_and_counts() {
        let samples = QuotaSamples::with_capacity("epoch".into(), 2);
        for minute in 0..3 {
            samples
                .observe(taken(vec![entry(
                    None,
                    &format!("2026-01-01T00:0{minute}:00Z"),
                )]))
                .await;
        }
        assert_eq!(samples.metrics()["quotaSamplesDropped"], 1);
        assert_eq!(samples.pop().unwrap().body["seq"], 2);
        assert_eq!(samples.pop().unwrap().body["seq"], 3);
        assert!(samples.pop().is_none());
    }

    #[tokio::test]
    async fn refresher_never_waits_for_a_full_publish_queue() {
        let samples = QuotaSamples::with_capacity("epoch".into(), 1);
        samples
            .observe(taken(vec![entry(None, "2026-01-01T00:00:00Z")]))
            .await;
        let turn = samples.observe(taken(vec![entry(None, "2026-01-01T00:01:00Z")]));
        tokio::time::timeout(Duration::from_millis(100), turn)
            .await
            .expect("refresher must not await publish queue capacity");
        assert_eq!(samples.pop().unwrap().body["seq"], 2);
    }

    #[tokio::test]
    async fn cached_body_digest_matches_notice() {
        let samples = QuotaSamples::new("epoch".into());
        samples
            .observe(taken(vec![entry(Some("a"), "2026-01-01T00:00:00Z")]))
            .await;
        let s = samples.pop().unwrap();
        samples.retain_body(&s);
        let reply = samples.events_get(&s.id, EVENT_NAME);
        assert_eq!(
            reply["result"]["body"]["usage"]["primary"]["modelScope"],
            "all"
        );
        let digest =
            ContentDigest::of_bytes(&serde_json::to_vec(&reply["result"]["body"]).unwrap());
        assert_eq!(
            digest.to_string(),
            reply["result"]["digest"],
            "served body must match the notice digest"
        );
        assert_eq!(digest, s.digest);
        assert_eq!(reply["result"]["event_key"], s.id);
        assert!(reply["result"]["published_at"].as_i64().unwrap() > 0);
    }

    #[tokio::test]
    async fn bodies_have_account_and_global_bounds_and_reconnect_replays_current() {
        let samples = QuotaSamples::new("epoch".into());
        samples
            .observe(taken(vec![entry(None, "2026-01-01T00:00:00Z")]))
            .await;
        let first = samples.pop().unwrap();
        samples.retain_body(&first);
        for _ in 0..16 {
            samples.replay_current();
            samples.retain_body(&samples.pop().unwrap());
        }
        assert_eq!(
            samples.events_get(&first.id, EVENT_NAME)["error"]["code"],
            "event_not_found"
        );
        assert_eq!(samples.pending.lock().unwrap().bodies.len(), 16);
        for account in 0..BODY_CAP {
            samples
                .observe(taken(vec![entry(
                    Some(&format!("a{account}")),
                    "2026-01-01T00:00:00Z",
                )]))
                .await;
            samples.retain_body(&samples.pop().unwrap());
        }
        assert_eq!(samples.pending.lock().unwrap().bodies.len(), BODY_CAP);
        assert_eq!(
            samples.events_get("invalid", EVENT_NAME)["error"]["code"],
            "invalid_request"
        );
        assert_eq!(
            samples.events_get(&first.id, "other")["error"]["code"],
            "event_name_mismatch"
        );
    }

    #[tokio::test]
    async fn unavailable_bus_does_not_block_registry_reads() {
        let samples = Arc::new(QuotaSamples::new("epoch".into()));
        let cancel = CancellationToken::new();
        let task = samples.spawn(PathBuf::from("/does/not/exist/subc.json"), cancel.clone());
        tokio::time::timeout(Duration::from_secs(3), async {
            while samples.metrics()["busPublishState"]["state"] != "unavailable" {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("unavailable bus must be reported");
        let registry = quota_core::Registry::new(vec![]);
        tokio::time::timeout(Duration::from_millis(100), registry.get_usage(None))
            .await
            .expect("usage.get must answer during bus failure");
        assert_eq!(samples.metrics()["busPublishState"]["state"], "unavailable");
        cancel.cancel();
        task.await.unwrap();
    }
}
