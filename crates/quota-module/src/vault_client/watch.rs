//! Inventory notifications share the existing vault route, never another connection.
use super::*;
use cortexkit_claustrum_client::{WatchAction, WatchNotice, WatchTracker};

const POLL_INTERVAL: Duration = Duration::from_secs(60);
const REFUSAL_BACKOFF: Duration = Duration::from_secs(300);
/// How long a vault that answered `unknown_method` waits before it is asked again
/// when nothing else suggests it changed.
///
/// The main signal for an upgraded vault is its route reopening, but an upgrade
/// can keep the route (or the reopen can be missed), and without this backstop
/// the module would stay on the 60 s list poll until a restart. Long, because
/// each probe against a vault that still lacks the method is a wasted request.
const UNSUPPORTED_REPROBE: Duration = Duration::from_secs(30 * 60);

pub(super) struct StreamSender {
    pub generation: u64,
    pub route: RouteLease,
    pub sender: mpsc::Sender<Result<Frame, ClientFailure>>,
}

#[cfg(test)]
mod recognition_tests;
#[cfg(test)]
mod tests;

/// The vault answered `unknown_method` to `auth.watch_scoped`.
#[derive(Clone, Copy)]
struct Unsupported {
    /// The route the refusal arrived on. A vault module that restarts (for an
    /// upgrade, say) re-registers with the daemon and this client opens a new
    /// route to it, with a new route generation, on the same daemon connection.
    /// A different generation is therefore the cue to ask once more.
    route_generation: Option<u64>,
    /// When to ask again even if the route never changes.
    reprobe_at: Instant,
}

struct Subscription {
    state: Arc<ClientState>,
    connection: Arc<LiveConnection>,
    route: RouteLease,
    corr: u64,
    receiver: mpsc::Receiver<Result<Frame, ClientFailure>>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.state
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(self.route.route.epoch, self.corr));
        // A timed-out or malformed watch must release the vault's per-route slot.
        if let Ok(frame) = Frame::build(
            FrameType::Cancel,
            Flags::new(false, Priority::Interactive, false),
            self.route.route.channel,
            self.route.route.epoch,
            self.corr,
            Vec::new(),
        ) {
            let _ = self.connection.writer.try_send(frame);
        }
    }
}

#[derive(Default)]
pub(super) struct InventoryWatch {
    tracker: WatchTracker,
    subscription: Option<Subscription>,
    generation: Option<u64>,
    next_attempt: Option<Instant>,
    last_read: Option<Instant>,
    failures: u32,
    unsupported: Option<Unsupported>,
    dirty: bool,
    confirming_refusal: bool,
    /// When the first list was asked for, until one has been read.
    waiting_since: Option<Instant>,
    read_once: bool,
    recognition: Recognition,
    recognition_retry: Option<RecognitionRetry>,
}

struct RecognitionRetry {
    at: Instant,
    after_grace: usize,
}

/// How long the first list is asked for at a quick pace. After that the
/// ordinary backoff applies.
const FIRST_LIST_PATIENCE: Duration = Duration::from_secs(60);

impl VaultClient {
    pub fn vault_list_watch(&self) -> &'static str {
        match self.state.watch_health.load(Ordering::Relaxed) {
            1 => "watching",
            2 => "refused",
            3 => "unsupported",
            _ => "polling",
        }
    }

    pub fn vault_list_reads(&self) -> u64 {
        self.state.list_reads.load(Ordering::Relaxed)
    }
}

impl InventoryWatch {
    fn health(&self, client: &VaultClient, state: u8) {
        client.state.watch_health.store(state, Ordering::Relaxed);
    }

    /// Whether no list has been read since the start and the vault may simply
    /// not be ready. Both start together after a reboot, and it answers with a
    /// transient refusal until it has loaded everything.
    fn first_list_pending(
        &mut self,
        result: &Result<ScopedInventory, VaultGetError>,
        now: Instant,
    ) -> bool {
        let since = *self.waiting_since.get_or_insert(now);
        !self.read_once
            && now.saturating_duration_since(since) < FIRST_LIST_PATIENCE
            && matches!(
                result,
                Err(VaultGetError::Transient | VaultGetError::Locked | VaultGetError::Unavailable)
            )
    }

    fn retry_later(&mut self) {
        self.failures = self.failures.saturating_add(1);
        self.next_attempt = Some(
            Instant::now()
                + if self.failures > 1 {
                    REFUSAL_BACKOFF
                } else {
                    POLL_INTERVAL
                },
        );
    }

    async fn open(
        &mut self,
        client: &VaultClient,
        connection: Arc<LiveConnection>,
    ) -> Result<(), ClientFailure> {
        let route = client.state.route(&connection).await?;
        let corr = client.state.next_corr();
        let (sender, receiver) = mpsc::channel(64);
        let frame = Frame::build(
            FrameType::Request,
            Flags(
                Flags::new(false, Priority::Interactive, false).0
                    | subc_protocol::FLAG_SUBSCRIPTION,
            ),
            route.route.channel,
            route.route.epoch,
            corr,
            serde_json::to_vec(&serde_json::json!({"method":"auth.watch_scoped","params":{}}))
                .map_err(|_| ClientFailure::Protocol)?,
        )
        .map_err(|_| ClientFailure::Protocol)?;
        client
            .state
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                (route.route.epoch, corr),
                StreamSender {
                    generation: connection.generation,
                    route,
                    sender,
                },
            );
        self.subscription = Some(Subscription {
            state: Arc::clone(&client.state),
            connection: Arc::clone(&connection),
            route,
            corr,
            receiver,
        });
        self.tracker.opened();
        // A connection that was given up meanwhile may still have taken the frame,
        // but nobody sends it, and nobody ends this stream.
        if connection.writer.send(frame).await.is_err() || connection.given_up.is_cancelled() {
            client
                .state
                .invalidate_connection(connection.generation)
                .await;
            return Err(ClientFailure::Transport);
        }
        Ok(())
    }

    async fn frame(&mut self, client: &VaultClient, frame: Result<Frame, ClientFailure>) {
        let action = match frame {
            Ok(frame) if frame.header.ty == FrameType::StreamData => {
                match WatchNotice::decode(&frame.body) {
                    Ok(notice) => {
                        self.health(client, 1);
                        self.failures = 0;
                        self.next_attempt = None;
                        self.tracker.notice(&notice)
                    }
                    Err(_) => {
                        self.health(client, 2);
                        self.tracker.refused()
                    }
                }
            }
            Ok(frame) if frame.header.ty == FrameType::StreamEnd => self.tracker.closed(),
            Ok(frame) if frame.header.ty == FrameType::Error => {
                let body = serde_json::from_slice::<Value>(&frame.body).unwrap_or(Value::Null);
                let code = body
                    .get("code")
                    .or_else(|| body.pointer("/error/code"))
                    .and_then(Value::as_str);
                if code == Some("unknown_method") {
                    self.unsupported = Some(Unsupported {
                        route_generation: self
                            .subscription
                            .as_ref()
                            .map(|subscription| subscription.route.route_generation),
                        reprobe_at: Instant::now() + UNSUPPORTED_REPROBE,
                    });
                    self.health(client, 3);
                    self.tracker.unknown_method()
                } else {
                    if let Some(subscription) = &self.subscription {
                        client.state.invalidate_route(subscription.route).await;
                    }
                    self.health(client, 0);
                    self.tracker.route_lost()
                }
            }
            Ok(_) => {
                // Domain refusals arrive as RESPONSE, including enrollment revocation.
                self.health(client, 2);
                self.tracker.refused()
            }
            Err(_) => {
                self.health(client, 0);
                self.tracker.route_lost()
            }
        };
        match action {
            WatchAction::Reread { inventory, .. } => self.dirty |= inventory,
            WatchAction::ReadListOnce => {
                self.confirming_refusal = true;
                self.dirty = true;
                self.health(client, 2);
                self.subscription = None;
                self.retry_later();
            }
            WatchAction::ResubscribeAndReread | WatchAction::ReconnectAndReread => {
                self.dirty = true;
                self.health(client, 0);
                self.subscription = None;
                self.retry_later();
            }
            WatchAction::Fallback | WatchAction::Stop => {
                self.dirty = true;
                self.subscription = None;
                self.retry_later();
            }
            WatchAction::RetryLater => self.retry_later(),
        }
    }

    async fn read_inventory(
        &mut self,
        client: &VaultClient,
        retry_transport: bool,
    ) -> Result<ScopedInventory, VaultGetError> {
        let reply = client.request_scoped_list(retry_transport).await?;
        let result = reply
            .response
            .map_err(ClientFailure::vault_error)
            .and_then(|frame| decode_list_scoped_response(&frame.body));
        if client.require_declared_permissions {
            let tuples = match &result {
                Ok(list) => list.grant_tuples.as_slice(),
                Err(VaultGetError::NotFound) => &[],
                Err(error) => return Err(*error),
            };
            let now = Instant::now();
            if !self.recognition.admits(
                tuples,
                now,
                reply.connection.generation,
                self.recognition_retry.is_some(),
            ) {
                reply
                    .connection
                    .recognised_route
                    .store(0, Ordering::Release);
                if self.recognition_retry.is_none() {
                    client.state.warn(format!(
                        "{LOG_TAG} warning: vault list lacks declared access; retrying on fresh connections"
                    ));
                }
                // A watch on this route can only see the same short inventory.
                self.subscription = None;
                self.confirming_refusal = false;
                self.health(client, 0);
                return Ok(ScopedInventory::Unrecognised(
                    if self.recognition.in_grace(now) {
                        None
                    } else {
                        result.ok().map(snapshot_from_wire)
                    },
                ));
            }
        }
        let list = result?;
        if client.require_declared_permissions {
            *client.good_ids.lock().unwrap_or_else(|p| p.into_inner()) = list
                .credentials
                .iter()
                .filter(|row| row.state != "retired")
                .map(|row| row.id.clone())
                .collect();
            reply
                .connection
                .recognised_route
                .store(reply.route.route_generation, Ordering::Release);
        }
        self.tracker.inventory_read(list.view.clone());
        Ok(ScopedInventory::Recognised(snapshot_from_wire(list)))
    }

    fn schedule_recognition_retry(&mut self, client: &VaultClient) {
        let now = Instant::now();
        let after_grace = self
            .recognition_retry
            .as_ref()
            .map_or(0, |retry| retry.after_grace);
        let (delay, after_grace) = if self.recognition.in_grace(now) {
            (RECOGNITION_RETRY, after_grace)
        } else {
            (
                Duration::from_secs(match after_grace {
                    0 => 10,
                    1 => 30,
                    _ => 60,
                }),
                (after_grace + 1).min(2),
            )
        };
        let at = now + delay;
        self.recognition_retry = Some(RecognitionRetry { at, after_grace });
        let state = Arc::clone(&client.state);
        tokio::spawn(async move {
            tokio::time::sleep_until(at).await;
            state.watch_changed.notify_one();
        });
    }

    /// Read the list although no notice asked for it. The first question may only
    /// find out that the connection died in the sleep, and the client then drops
    /// it. So one that got no answer is asked once more, over a new connection.
    pub(super) async fn refresh_after_sleep(
        &mut self,
        client: &VaultClient,
    ) -> Option<Result<ScopedInventory, VaultGetError>> {
        self.dirty = true;
        let answer = self.refresh(client).await;
        if self.recognition_retry.is_some()
            || !matches!(answer, Some(Err(VaultGetError::Transient)))
        {
            return answer;
        }
        self.dirty = true;
        self.refresh(client).await
    }

    pub(super) async fn refresh(
        &mut self,
        client: &VaultClient,
    ) -> Option<Result<ScopedInventory, VaultGetError>> {
        let now = Instant::now();
        if let Some(retry) = &self.recognition_retry {
            if now < retry.at {
                return None;
            }
            // route.open on an existing socket does not present a fresh claim.
            // Retire that socket, including any requests waiting on it, first.
            client
                .state
                .drop_current_connection(ClientFailure::Rejudging)
                .await;
            let result = self.read_inventory(client, false).await;
            if matches!(result, Ok(ScopedInventory::Recognised(_))) {
                self.recognition_retry = None;
                self.read_once = true;
                client
                    .state
                    .warn(format!("{LOG_TAG} vault list has declared access again"));
                // Subscribe on the recognised connection. Its first notice can
                // catch an inventory change since the list was read.
                client.state.watch_changed.notify_one();
            } else {
                self.schedule_recognition_retry(client);
            }
            return Some(result);
        }
        let connection = match client.state.connection().await {
            Ok(connection) => Some(connection),
            Err(_) => {
                self.subscription = None;
                self.health(client, 0);
                None
            }
        };
        if let Some(connection) = connection.as_ref() {
            if self.generation != Some(connection.generation) {
                self.subscription = None;
                self.generation = Some(connection.generation);
                self.unsupported = None;
                self.next_attempt = None;
                self.dirty = true;
                self.health(client, 0);
            }
            // An older vault is asked again once its route has been reopened,
            // or once the long backstop has passed, and never more often: the
            // probe that follows either succeeds or records the current route
            // and a fresh deadline, so a vault that still lacks the method costs
            // one request per reopen or per backstop period.
            if let Some(unsupported) = self.unsupported {
                let reopened = client
                    .state
                    .ready_route_generation(connection.generation)
                    .await
                    .is_some_and(|generation| Some(generation) != unsupported.route_generation);
                if reopened || now >= unsupported.reprobe_at {
                    self.unsupported = None;
                    // A reopen can land inside the backoff the refusal set.
                    self.next_attempt = None;
                }
            }
        }
        if let Some(subscription) = self.subscription.as_mut() {
            let mut frames = Vec::new();
            let disconnected = loop {
                match subscription.receiver.try_recv() {
                    Ok(frame) => frames.push(frame),
                    Err(mpsc::error::TryRecvError::Empty) => break false,
                    Err(mpsc::error::TryRecvError::Disconnected) => break true,
                }
            };
            for frame in frames {
                self.frame(client, frame).await;
            }
            if disconnected && self.subscription.is_some() {
                self.frame(client, Err(ClientFailure::Transport)).await;
            }
        }
        if self.subscription.is_none()
            && self.unsupported.is_none()
            && self.next_attempt.is_none_or(|deadline| now >= deadline)
        {
            if let Some(connection) = connection {
                // An accepted watch sends seq 1 immediately. Waiting for it coalesces
                // the connection read and the tracker's mandatory first-notice read.
                let first = tokio::time::timeout(client.state.request_timeout, async {
                    self.open(client, connection).await?;
                    self.subscription
                        .as_mut()
                        .unwrap()
                        .receiver
                        .recv()
                        .await
                        .unwrap_or(Err(ClientFailure::Transport))
                })
                .await
                .unwrap_or(Err(ClientFailure::Transport));
                self.frame(client, first).await;
            }
        }
        let polling_due = self.subscription.is_none()
            && self
                .last_read
                .is_none_or(|read| now.saturating_duration_since(read) >= POLL_INTERVAL);
        if !self.dirty && !polling_due {
            return None;
        }
        self.dirty = false;
        self.last_read = Some(now);
        let result = self.read_inventory(client, true).await;
        let first_list_pending = self.first_list_pending(&result, now);
        if matches!(result, Ok(ScopedInventory::Unrecognised(_))) {
            self.schedule_recognition_retry(client);
            return Some(result);
        }
        if result.is_ok() {
            self.read_once = true;
        } else {
            // A failed read must be retried even if the producer sends no new digest.
            self.subscription = None;
            self.health(
                client,
                if self.unsupported.is_some() {
                    3
                } else if client.vault_list_watch() == "refused" {
                    2
                } else {
                    0
                },
            );
            if first_list_pending {
                // A vault that starts alongside the module may not answer yet.
                self.failures = 0;
                self.next_attempt = Some(now + RECOGNITION_RETRY);
                self.last_read = now.checked_sub(POLL_INTERVAL - RECOGNITION_RETRY);
                let state = Arc::clone(&client.state);
                tokio::spawn(async move {
                    tokio::time::sleep(RECOGNITION_RETRY).await;
                    state.watch_changed.notify_one();
                });
            } else if self.next_attempt.is_none() {
                self.retry_later();
            }
        }
        if self.confirming_refusal {
            self.confirming_refusal = false;
            let _ = if matches!(
                &result,
                Err(VaultGetError::Transient | VaultGetError::Locked | VaultGetError::Unavailable)
            ) {
                self.tracker.route_lost()
            } else {
                self.tracker.list_result(result.is_ok())
            };
        }
        Some(result)
    }
}

impl ClientState {
    /// The generation of the route that is open right now on this connection,
    /// without opening one.
    async fn ready_route_generation(&self, connection_generation: u64) -> Option<u64> {
        match &*self.route.lock().await {
            RouteState::Ready(lease) if lease.connection_generation == connection_generation => {
                Some(lease.route_generation)
            }
            _ => None,
        }
    }
}
