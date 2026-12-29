//! Multiplexed subc consumer for `cortexkit-credentials`.
//!
//! Connection and route readiness are separate single-flight state machines. A
//! route failure reopens only the route; transport death replaces the connection.
//! Generation checks prevent late failures from evicting newer state, and every
//! waiter owns a drop guard that removes its pending correlation on cancellation.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use quota_core::credential_source::{
    CopilotUsage, CopilotUsageError, CredentialSource, CredentialStatus, ScopedInventory,
    ScopedRowState, ScopedSnapshot, VaultCredential, VaultGetError,
};
use quota_core::LOG_TAG;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subc_protocol::{Flags, Frame, FrameType, Priority};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Notify};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::ids::CREDENTIALS_MODULE_ID;
use crate::registration::{present_claim, ClaimMinter};
mod copilot;
mod post;
pub(crate) use post::{PostRoute, Undelivered};
mod watch;
/// Bounds both the TCP connect and the HMAC handshake that follows it.
///
/// One constant covers two concerns because they share a budget: a peer that
/// accepts the socket and then stalls mid-handshake is as unreachable as one
/// that never accepts, and neither should hold a refresher tick. Named here
/// because reusing a connect timeout for an authentication deadline is the kind
/// of choice that looks like an oversight when it is read back.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const FAILED_CONNECT_COOLDOWN: Duration = Duration::from_secs(2);
const WRITER_BUFFER: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Route {
    channel: u16,
    epoch: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientFailure {
    /// A route could not be OPENED: the route.open request would not build, or its
    /// reply carried no usable `route_channel` / `route_epoch`.
    ///
    /// Distinct from `Protocol`, which means a reply arrived and could not be read.
    /// Here nothing has been asked yet, so nothing can have been answered -- and in
    /// particular the vault has said nothing about any credential.
    RouteSetup,
    Transport,
    /// Dropped so the vault can judge our access afresh; don't replay the old call.
    Rejudging,
    RouteGone,
    /// The daemon has no credential module by this id: `unknown_module`, or
    /// `module_removed` from its configuration.
    ///
    /// Split out of `RouteGone` because it is a fact about the HOST, not about a
    /// route that expired. On a host with no vault configured -- every fresh
    /// install -- this is the answer to every call, and reading it as transient
    /// kept enumeration waiting for a vault that will never answer, with every
    /// local lane dark. `unknown_channel` stays `RouteGone`: that is a channel
    /// the daemon forgot, and the module behind it may be perfectly present.
    ///
    /// Not retried inside `call`: the same daemon asked again a moment later
    /// gives the same answer, and the refresher asks again next turn anyway.
    ModuleAbsent,
    Classified(VaultGetError),
    /// A route-layer error frame carrying a code this client has not been taught.
    ///
    /// SEPARATE FROM `Protocol` BECAUSE THE TWO ARE DIFFERENT CLAIMS. `Protocol`
    /// means this client could not read the reply at all -- a body that does not
    /// decode, a field that is missing. This means the reply was well-formed and
    /// the daemon told us something about ROUTING that we do not recognise, which
    /// is a statement about the route rather than about the credential.
    UnknownRouteCode,
    /// The daemon refused this process's launch-identity claim on `route.open`.
    ///
    /// A claim is refused with an error frame and NO ROUTE rather than being
    /// downgraded to `Direct`, so this is a statement about the CLAIM and never
    /// about credentials or grants -- an operator who reads it as the latter will
    /// find both in perfect order.
    ///
    /// Its own variant rather than folding into `UnknownRouteCode` because the
    /// remedy differs and only this one has one: reopen without the claim.
    IdentityRefused,
    Protocol,
    CopilotUsageUnsupported,
}

impl ClientFailure {
    fn vault_error(self) -> VaultGetError {
        match self {
            Self::Transport | Self::Rejudging | Self::RouteGone => VaultGetError::Transient,
            Self::ModuleAbsent => VaultGetError::Unavailable,
            Self::Classified(error) => error,
            // TRANSIENT, AND IT SHOULD NEVER REACH HERE. `open_route` consumes
            // this variant by reopening without the claim, so a caller seeing it
            // means the reopen ALSO failed -- a route problem rather than a
            // credential one, which is what transient says. Failing closed would
            // replace healthy cached windows with `decode_failed` over a claim
            // this client already chose to drop.
            Self::IdentityRefused => VaultGetError::Transient,
            // TRANSIENT, THOUGH UNRECOGNISED. The vault states its verdict in
            // `class`; a frame without one is the ROUTE speaking, and no route
            // condition is evidence that a credential is bad. Failing closed here
            // spends 300 seconds and replaces a healthy cached window with
            // `decode_failed` on the strength of a code we simply have not read
            // yet -- which is precisely how `module_warming` cost five minutes a
            // restart (insula#14), and the exhaustiveness test cannot stop the
            // next one: Rust has no reflection over the daemon's constants, so a
            // new code falls through here silently.
            //
            // The vault's own TypeScript client (`asCredentialError` in claustrum's
            // packages/client/src/errors.ts) takes the same default from the other
            // side of the wire, and is stricter: it treats an error as transient
            // unless it carries both `class` and `code`, so a broken or hostile
            // peer can't force a permanent verdict with a bare `class`. That is
            // corroboration, not the reason: the paragraph above stands on its own.
            //
            // The default is safe here only because this background refresher
            // makes repeated failure visible: a stale-served entry publishes
            // `stale: { since, class }`. Retrying costs one tick; failing closed
            // costs an outage with a misattributed cause.
            //
            // The accepted risk is the same one the `unknown_channel` arm takes: a
            // permanently unrecognised code stale-serves a healthy-looking window
            // indefinitely. That is why this path logs the code -- the wire looks
            // fine, so stderr has to be where it does not.
            Self::UnknownRouteCode => VaultGetError::Transient,
            // TRANSIENT, AND SPLIT OUT OF `Protocol` RATHER THAN WIDENING IT.
            //
            // Every site is `open_route`: building the route.open request, or
            // reading `route_channel` / `route_epoch` back out of its reply. The
            // vault has NOT BEEN REACHED when these fire -- there is no route yet
            // to carry a question to it -- so none of them is the vault saying
            // anything about a credential.
            //
            // They used to be `Protocol`, which is the one arm here that fails
            // closed, and that contradicted the rule its siblings are justified by
            // three lines below: a frame without a class is the ROUTE speaking,
            // and no route condition is evidence that a credential is bad. It is
            // also the arm that fires at PROCESS START, when a route is opened for
            // the first time.
            //
            // WHAT THAT COST: `FailClosed` reaches enumeration as a failure, and a
            // failed enumeration on a COLD process retains a snapshot that does
            // not exist yet -- so every vault-backed lane enumerates nothing and
            // falls back to a local lane, or goes dark where custody is
            // vault-only. A hiccup opening one route took five labelled accounts
            // down to one unlabelled row.
            //
            // WHY NOT JUST WIDEN `Protocol`: an existing test refused that, and it
            // was right. A reply this client cannot READ AT ALL is a different
            // claim from a route that could not be opened -- the first says the
            // peer sent something untrustworthy, the second says nobody has spoken
            // yet. Widening would have spent that distinction to fix this.
            Self::RouteSetup => VaultGetError::Transient,
            Self::Protocol | Self::CopilotUsageUnsupported => VaultGetError::FailClosed,
        }
    }

    /// The same for the read of one credential. There the scheduler has to tell
    /// a vault that couldn't be read from one that answered: only the first is
    /// asked again within seconds.
    fn credential_read_error(self) -> VaultGetError {
        match self {
            Self::Classified(error) => error,
            unread => match unread.vault_error() {
                VaultGetError::Transient => VaultGetError::Unreachable,
                error => error,
            },
        }
    }
}

struct SharedAttempt<T: Clone> {
    result: Mutex<Option<Result<T, ClientFailure>>>,
    ready: Notify,
}

impl<T: Clone> SharedAttempt<T> {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            ready: Notify::new(),
        }
    }

    fn complete(&self, result: Result<T, ClientFailure>) {
        *self
            .result
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(result);
        self.ready.notify_waiters();
    }

    async fn wait(&self) -> Result<T, ClientFailure> {
        loop {
            let notified = self.ready.notified();
            if let Some(result) = self
                .result
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
            {
                return result;
            }
            notified.await;
        }
    }
}

struct LiveConnection {
    generation: u64,
    writer: mpsc::Sender<Frame>,
    /// Cancelled when the connection is given up. Its reader and writer then end
    /// and close the socket. The daemon may keep a silent one open forever, and a
    /// stuck read or write doesn't end by itself.
    given_up: CancellationToken,
    rejudging: AtomicBool,
    /// The recognised route generation, or zero when no route is recognised.
    recognised_route: AtomicU64,
}

impl LiveConnection {
    fn loss(&self) -> ClientFailure {
        if self.rejudging.load(Ordering::Acquire) {
            ClientFailure::Rejudging
        } else {
            ClientFailure::Transport
        }
    }
}

impl std::fmt::Debug for LiveConnection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LiveConnection")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

enum ConnectionState {
    Empty {
        retry_after: Option<Instant>,
    },
    Connecting {
        generation: u64,
        attempt: Arc<SharedAttempt<Arc<LiveConnection>>>,
    },
    Ready(Arc<LiveConnection>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct RouteLease {
    route: Route,
    connection_generation: u64,
    route_generation: u64,
}

struct RoutedReply {
    response: Result<Frame, ClientFailure>,
    connection: Arc<LiveConnection>,
    route: RouteLease,
    recognised_at_reply: bool,
}

struct ReceivedFrame {
    frame: Frame,
    /// Take the route's recognition at dispatch, before a later list can change it.
    recognised_route: u64,
}

enum RouteState {
    Empty,
    Opening {
        connection_generation: u64,
        route_generation: u64,
        attempt: Arc<SharedAttempt<RouteLease>>,
    },
    Ready(RouteLease),
}

struct Pending {
    connection_generation: u64,
    sender: oneshot::Sender<Result<ReceivedFrame, ClientFailure>>,
}

struct ClientState {
    connection_file_path: PathBuf,
    claims: Option<ClaimMinter>,
    target_module: &'static str,
    require_identity: bool,
    connection: AsyncMutex<ConnectionState>,
    route: AsyncMutex<RouteState>,
    copilot_usage_unsupported: AtomicBool,
    pending: Mutex<HashMap<(u32, u64), Pending>>,
    streams: Mutex<HashMap<(u32, u64), watch::StreamSender>>,
    watch_changed: Notify,
    watch_health: AtomicU8,
    list_reads: AtomicU64,
    next_connection_generation: AtomicU64,
    next_route_generation: AtomicU64,
    /// Frames the reader loop discarded, by class. See [`Self::dispatch`].
    unmatched_terminal_drops: AtomicU64,
    stale_generation_drops: AtomicU64,
    /// Route opens refused because the credential module was still coming up.
    ///
    /// Published because the retry that follows is SILENT ON SUCCESS: the lane
    /// recovers on the next tick and leaves no trace, so a working fix and a code
    /// path that never executed are the same observable from outside. Those have
    /// opposite investigations.
    route_warming_retries: AtomicU64,
    /// Whether this route's "no such module" refusal has already been logged.
    ///
    /// A host without the target module answers every retry the same way, so
    /// the warning is printed once when the module goes missing and again only
    /// after a route to it has opened in between. Cleared in `open_route_inner`.
    module_absence_logged: AtomicBool,
    /// Every warning this state printed, so tests can assert what was logged.
    #[cfg(test)]
    warnings: Mutex<Vec<String>>,
    next_corr: AtomicU64,
    request_timeout: Duration,
}

impl ClientState {
    fn new(connection_file_path: PathBuf) -> Self {
        Self::with_timeout(connection_file_path, REQUEST_TIMEOUT)
    }

    fn with_timeout(connection_file_path: PathBuf, request_timeout: Duration) -> Self {
        Self {
            connection_file_path,
            claims: None,
            target_module: CREDENTIALS_MODULE_ID,
            require_identity: false,
            connection: AsyncMutex::new(ConnectionState::Empty { retry_after: None }),
            route: AsyncMutex::new(RouteState::Empty),
            copilot_usage_unsupported: AtomicBool::new(false),
            pending: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            watch_changed: Notify::new(),
            watch_health: AtomicU8::new(0),
            list_reads: AtomicU64::new(0),
            next_connection_generation: AtomicU64::new(1),
            next_route_generation: AtomicU64::new(1),
            route_warming_retries: AtomicU64::new(0),
            module_absence_logged: AtomicBool::new(false),
            #[cfg(test)]
            warnings: Mutex::new(Vec::new()),
            unmatched_terminal_drops: AtomicU64::new(0),
            stale_generation_drops: AtomicU64::new(0),
            next_corr: AtomicU64::new(1),
            request_timeout,
        }
    }

    fn next_corr(&self) -> u64 {
        self.next_corr.fetch_add(1, Ordering::Relaxed)
    }

    fn warn(&self, line: String) {
        eprintln!("{line}");
        #[cfg(test)]
        self.warnings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(line);
    }

    /// Classify an error frame that arrived on this state's route.
    ///
    /// The vault client and the bus route share this type with different
    /// `target_module`s, so warnings must name the route's own module: naming a
    /// fixed id sent a reader to a healthy vault when the bus was the one absent.
    fn classify_error_frame(&self, body: &[u8]) -> ClientFailure {
        classify_error_frame(
            body,
            &RouteErrorSink {
                target_module: self.target_module,
                warming_retries: &self.route_warming_retries,
                absence_logged: &self.module_absence_logged,
                warn: &|line| self.warn(line),
            },
        )
    }

    async fn connection(self: &Arc<Self>) -> Result<Arc<LiveConnection>, ClientFailure> {
        let (attempt, opener, generation) = {
            let mut state = self.connection.lock().await;
            match &*state {
                ConnectionState::Ready(connection) => return Ok(Arc::clone(connection)),
                ConnectionState::Connecting {
                    generation,
                    attempt,
                } => (Arc::clone(attempt), false, *generation),
                ConnectionState::Empty { retry_after }
                    if retry_after.is_some_and(|deadline| deadline > Instant::now()) =>
                {
                    return Err(ClientFailure::Transport);
                }
                ConnectionState::Empty { .. } => {
                    let generation = self
                        .next_connection_generation
                        .fetch_add(1, Ordering::Relaxed);
                    let attempt = Arc::new(SharedAttempt::new());
                    *state = ConnectionState::Connecting {
                        generation,
                        attempt: Arc::clone(&attempt),
                    };
                    (attempt, true, generation)
                }
            }
        };

        if opener {
            let state_owner = Arc::clone(self);
            let shared_attempt = Arc::clone(&attempt);
            tokio::spawn(async move {
                let mut result = state_owner.open_connection(generation).await;
                {
                    let mut state = state_owner.connection.lock().await;
                    if matches!(
                        &*state,
                        ConnectionState::Connecting {
                            generation: current_generation,
                            attempt: current_attempt,
                        } if *current_generation == generation
                            && Arc::ptr_eq(current_attempt, &shared_attempt)
                    ) {
                        *state = match &result {
                            Ok(connection) => ConnectionState::Ready(Arc::clone(connection)),
                            Err(_) => ConnectionState::Empty {
                                retry_after: Some(Instant::now() + FAILED_CONNECT_COOLDOWN),
                            },
                        };
                    } else if let Ok(connection) = &result {
                        // It was given up while it was opening, so nothing else
                        // would ever close it.
                        connection.given_up.cancel();
                        result = Err(ClientFailure::Transport);
                    }
                }
                shared_attempt.complete(result);
            });
        }
        attempt.wait().await
    }

    async fn open_connection(
        self: &Arc<Self>,
        generation: u64,
    ) -> Result<Arc<LiveConnection>, ClientFailure> {
        let claim = if let Some(claims) = &self.claims {
            Some(
                claims
                    .mint(CONNECT_TIMEOUT)
                    .await
                    .ok_or(ClientFailure::Transport)?,
            )
        } else {
            None
        };
        let metadata = connection_file::read(&self.connection_file_path)
            .map_err(|_| ClientFailure::Transport)?;
        let endpoint = metadata.endpoints.first().ok_or(ClientFailure::Transport)?;
        let address = format!("{}:{}", endpoint.host, endpoint.port);
        let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
            .await
            .map_err(|_| ClientFailure::Transport)?
            .map_err(|_| ClientFailure::Transport)?;
        authenticate_client(&mut stream, &metadata, CONNECT_TIMEOUT)
            .await
            .map_err(|_| ClientFailure::Transport)?;
        if let Some(claim) = claim {
            present_claim(&mut stream, self.next_corr(), claim, CONNECT_TIMEOUT)
                .await
                .ok_or(ClientFailure::Transport)?;
        }

        let (reader, writer) = tokio::io::split(stream);
        let (writer_tx, writer_rx) = mpsc::channel(WRITER_BUFFER);
        let connection = Arc::new(LiveConnection {
            generation,
            writer: writer_tx,
            given_up: CancellationToken::new(),
            rejudging: AtomicBool::new(false),
            recognised_route: AtomicU64::new(0),
        });

        // Only the waits below end early. Giving up a connection is never cut
        // short itself, because it fails the calls that still wait.
        let writer_state = Arc::clone(self);
        let given_up = connection.given_up.clone();
        tokio::spawn(async move {
            let mut writer = writer;
            let mut outgoing = writer_rx;
            while let Some(Some(frame)) = given_up.run_until_cancelled(outgoing.recv()).await {
                let write = async {
                    write_frame(&mut writer, &frame).await.is_ok() && writer.flush().await.is_ok()
                };
                match given_up.run_until_cancelled(write).await {
                    Some(true) => {}
                    Some(false) => {
                        writer_state.invalidate_connection(generation).await;
                        return;
                    }
                    None => return,
                }
            }
        });

        let reader_state = Arc::clone(self);
        let reader_connection = Arc::clone(&connection);
        let pong_writer = connection.writer.clone();
        let given_up = connection.given_up.clone();
        tokio::spawn(async move {
            let mut reader = reader;
            while let Some(read) = given_up.run_until_cancelled(read_frame(&mut reader)).await {
                match read {
                    Ok(Some(frame)) if frame.header.ty == FrameType::Ping => {
                        if let Ok(pong) = Frame::build_with_version(
                            frame.header.ver,
                            FrameType::Pong,
                            frame.header.flags,
                            0,
                            0,
                            frame.header.corr,
                            Vec::new(),
                        ) {
                            let sent = given_up.run_until_cancelled(pong_writer.send(pong));
                            if let Some(Err(_)) = sent.await {
                                reader_state.invalidate_connection(generation).await;
                                return;
                            }
                        }
                    }
                    Ok(Some(frame)) if frame.header.ty == FrameType::Goodbye => {
                        if frame.header.channel == 0 {
                            reader_state.invalidate_connection(generation).await;
                            return;
                        }
                        let closed = {
                            let route = reader_state.route.lock().await;
                            match &*route {
                                RouteState::Ready(route)
                                    if route.connection_generation == generation
                                        && route.route.channel == frame.header.channel
                                        && route.route.epoch == frame.header.epoch =>
                                {
                                    Some(*route)
                                }
                                _ => None,
                            }
                        };
                        if let Some(route) = closed {
                            reader_state.invalidate_route(route).await;
                        }
                    }
                    Ok(Some(frame))
                        if matches!(
                            frame.header.ty,
                            FrameType::Response
                                | FrameType::Error
                                | FrameType::StreamData
                                | FrameType::StreamEnd
                        ) =>
                    {
                        reader_state.dispatch(
                            generation,
                            frame,
                            reader_connection.recognised_route.load(Ordering::Acquire),
                        );
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => {
                        reader_state.invalidate_connection(generation).await;
                        return;
                    }
                }
            }
        });
        Ok(connection)
    }

    /// Deliver one frame to its waiting caller, or count the drop.
    ///
    /// Two classes of frame are correctly discarded here: one whose
    /// (epoch, corr) matches no pending entry, and one that matches an entry
    /// belonging to an older connection. Both are right -- a reply to a request
    /// whose caller has gone, and a reply arriving after a reconnect that
    /// already failed the call.
    ///
    /// The DROPPING is correct; the invisibility is the defect. A silently
    /// discarded reply and a peer that sent nothing produce the same observable
    /// -- a call that waits and then times out -- and those two states have
    /// opposite investigations. Counting separates them without changing any
    /// behaviour: a non-zero count says the frames arrived and this client threw
    /// them away.
    ///
    /// The counters are cumulative for the process and deliberately not reset by
    /// a reconnect, since a reconnect is exactly when a burst is expected and
    /// clearing them would erase the evidence of the event that caused it.
    fn dispatch(&self, generation: u64, frame: Frame, recognised_route: u64) {
        let key = (frame.header.epoch, frame.header.corr);
        {
            let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(stream) = streams.get(&key) {
                if stream.generation != generation {
                    self.stale_generation_drops.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let terminal = frame.header.ty != FrameType::StreamData;
                let sent = stream.sender.try_send(Ok(frame)).is_ok();
                if terminal || !sent {
                    streams.remove(&key);
                    self.watch_health.store(0, Ordering::Relaxed);
                }
                self.watch_changed.notify_one();
                return;
            }
        }
        let (pending, stale_generation) = {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match pending.get(&key) {
                Some(entry) if entry.connection_generation == generation => {
                    (pending.remove(&key), false)
                }
                // Matched a caller, but one from a previous connection.
                Some(_) => (None, true),
                None => (None, false),
            }
        };
        if let Some(pending) = pending {
            let _ = pending.sender.send(Ok(ReceivedFrame {
                frame,
                recognised_route,
            }));
            return;
        }
        if stale_generation {
            self.stale_generation_drops.fetch_add(1, Ordering::Relaxed);
        } else {
            self.unmatched_terminal_drops
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Frames discarded because no caller was waiting for them.
    /// How many vault connections this process has established.
    ///
    /// 1 means the first connection is still in use; every increment is a
    /// reconnect after a transport failure. There is no idle timeout and no
    /// maximum lifetime here, and the client answers pings, so a healthy
    /// connection is held indefinitely -- this number can sit at 1 for the life
    /// of the process.
    ///
    /// PUBLISHED BECAUSE AN INCIDENT WAS NOT NARROWABLE WITHOUT IT. A vault
    /// record was re-sealed and this module kept publishing the pre-re-seal
    /// verdict for an hour, recovering only on restart (insula#8). Every
    /// in-process explanation was falsifiable by test; what remained was that a
    /// restart is the one event in such a timeline that establishes a NEW
    /// connection. Answering "did the connection change?" required reading this
    /// source, which is not available to whoever is looking at a stuck lane.
    ///
    /// Diagnostic, not a health signal: reconnects are ordinary around a daemon
    /// restart. It answers a question about a moment, not about whether anything
    /// is wrong.
    pub fn connections_established(&self) -> u64 {
        // The counter names the NEXT generation to hand out, so the number of
        // connections made so far is one less.
        self.next_connection_generation
            .load(std::sync::atomic::Ordering::Relaxed)
            .saturating_sub(1)
    }

    pub fn unmatched_terminal_drops(&self) -> u64 {
        self.unmatched_terminal_drops.load(Ordering::Relaxed)
    }

    /// Route opens refused because the credential module was still warming.
    ///
    /// Rising during a daemon restart is the mechanism working. Rising while
    /// nothing is restarting is the interesting reading, and a flat zero across a
    /// restart says the race did not happen rather than that the retry failed.
    pub fn route_warming_retries(&self) -> u64 {
        self.route_warming_retries.load(Ordering::Relaxed)
    }

    /// Frames discarded because their caller belonged to an older connection.
    pub fn stale_generation_drops(&self) -> u64 {
        self.stale_generation_drops.load(Ordering::Relaxed)
    }

    async fn invalidate_connection(&self, failed_generation: u64) {
        self.drop_connection(failed_generation, ClientFailure::Transport)
            .await;
    }

    async fn drop_connection(&self, failed_generation: u64, failure: ClientFailure) {
        {
            let mut state = self.connection.lock().await;
            let belongs_to_failed_generation = match &*state {
                ConnectionState::Ready(connection)
                    if connection.generation == failed_generation =>
                {
                    // Before the calls below are failed: one that is registered
                    // later sees this and doesn't wait for an answer.
                    if failure == ClientFailure::Rejudging {
                        connection.rejudging.store(true, Ordering::Release);
                    }
                    connection.given_up.cancel();
                    true
                }
                ConnectionState::Connecting { generation, .. } => *generation == failed_generation,
                ConnectionState::Ready(_) | ConnectionState::Empty { .. } => false,
            };
            if belongs_to_failed_generation {
                *state = ConnectionState::Empty { retry_after: None };
            }
        }
        {
            let mut route = self.route.lock().await;
            let belongs_to_failed_connection = match &*route {
                RouteState::Ready(lease) => lease.connection_generation == failed_generation,
                RouteState::Opening {
                    connection_generation,
                    ..
                } => *connection_generation == failed_generation,
                RouteState::Empty => false,
            };
            if belongs_to_failed_connection {
                *route = RouteState::Empty;
            }
        }
        let failed = {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let keys: Vec<_> = pending
                .iter()
                .filter_map(|(key, value)| {
                    (value.connection_generation == failed_generation).then_some(*key)
                })
                .collect();
            keys.into_iter()
                .filter_map(|key| pending.remove(&key))
                .collect::<Vec<_>>()
        };
        for pending in failed {
            let _ = pending.sender.send(Err(failure));
        }
        let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        streams.retain(|_, stream| {
            if stream.generation == failed_generation {
                let _ = stream.sender.try_send(Err(ClientFailure::Transport));
                self.watch_health.store(0, Ordering::Relaxed);
                self.watch_changed.notify_one();
                false
            } else {
                true
            }
        });
    }

    async fn route(
        self: &Arc<Self>,
        connection: &Arc<LiveConnection>,
    ) -> Result<RouteLease, ClientFailure> {
        let (attempt, opener, route_generation) = {
            let mut state = self.route.lock().await;
            if connection.given_up.is_cancelled() {
                return Err(connection.loss());
            }
            match &*state {
                RouteState::Ready(lease)
                    if lease.connection_generation == connection.generation =>
                {
                    return Ok(*lease);
                }
                RouteState::Opening {
                    connection_generation,
                    route_generation,
                    attempt,
                } if *connection_generation == connection.generation => {
                    (Arc::clone(attempt), false, *route_generation)
                }
                _ => {
                    let route_generation =
                        self.next_route_generation.fetch_add(1, Ordering::Relaxed);
                    let attempt = Arc::new(SharedAttempt::new());
                    *state = RouteState::Opening {
                        connection_generation: connection.generation,
                        route_generation,
                        attempt: Arc::clone(&attempt),
                    };
                    (attempt, true, route_generation)
                }
            }
        };
        if opener {
            let state_owner = Arc::clone(self);
            let connection = Arc::clone(connection);
            let shared_attempt = Arc::clone(&attempt);
            tokio::spawn(async move {
                let result = state_owner.open_route(&connection, route_generation).await;
                {
                    let mut state = state_owner.route.lock().await;
                    if matches!(
                        &*state,
                        RouteState::Opening {
                            connection_generation,
                            route_generation: current_generation,
                            attempt: current_attempt,
                        } if *connection_generation == connection.generation
                            && *current_generation == route_generation
                            && Arc::ptr_eq(current_attempt, &shared_attempt)
                    ) {
                        *state = match result {
                            Ok(lease) => {
                                state_owner
                                    .copilot_usage_unsupported
                                    .store(false, Ordering::Relaxed);
                                RouteState::Ready(lease)
                            }
                            Err(_) => RouteState::Empty,
                        };
                    }
                }
                shared_attempt.complete(result);
            });
        }
        attempt.wait().await
    }

    /// Only the legacy vault path may de-escalate from a refused launch nonce
    /// to Direct for handle-addressed operations. A claim-bound connection gets
    /// its principal at presentation and cannot override it in `route.open`.
    async fn open_route(
        self: &Arc<Self>,
        connection: &Arc<LiveConnection>,
        route_generation: u64,
    ) -> Result<RouteLease, ClientFailure> {
        if self.claims.is_some() {
            return self
                .open_route_inner(connection, route_generation, None)
                .await;
        }
        let identity = consumer_identity();
        if self.require_identity {
            if identity.is_none() {
                return Err(ClientFailure::IdentityRefused);
            }
            return self
                .open_route_inner(connection, route_generation, identity)
                .await;
        }
        match self
            .open_route_inner(connection, route_generation, identity)
            .await
        {
            Err(ClientFailure::IdentityRefused) => {
                eprintln!(
                    "{LOG_TAG} warning: launch identity refused on route.open, continuing as \
                     Direct. WHAT STOPS WORKING: grant-scoped credential reads. WHAT DOES NOT: \
                     handle-addressed reads, which today is every lane. Usual cause is a stale \
                     launch nonce after a daemon restart that did not respawn this process; a \
                     module restart clears it. This is a statement about the identity claim and \
                     NOT about credentials or grants, which will both look fine."
                );
                self.open_route_inner(connection, route_generation, None)
                    .await
            }
            other => other,
        }
    }

    async fn open_route_inner(
        self: &Arc<Self>,
        connection: &Arc<LiveConnection>,
        route_generation: u64,
        consumer_identity: Option<Value>,
    ) -> Result<RouteLease, ClientFailure> {
        let corr = self.next_corr();
        let mut body = serde_json::json!({
            "op": "route.open",
            "target": {
                "kind": "management_surface",
                "module_id": self.target_module,
            },
            // No project: since subc-protocol 0.34 a route's project comes only
            // from a session scope, and this route is a module's own, unscoped.
            "identity": {
                "harness": "ck-quota",
                "session": "vault-consumer",
            },
        });
        if self.claims.is_none() {
            // Legacy routes need the nonce to earn Reserved; preserve null when
            // opening as Direct. Claim-bound routes must omit the entire field.
            body["consumer_identity"] = consumer_identity.unwrap_or(Value::Null);
        }
        let body = serde_json::to_vec(&body).map_err(|_| ClientFailure::RouteSetup)?;
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            corr,
            body,
        )
        .map_err(|_| ClientFailure::RouteSetup)?;
        let response = tokio::time::timeout(self.request_timeout, self.request(connection, frame))
            .await
            .map_err(|_| ClientFailure::Transport)??
            .frame;
        if response.header.ty == FrameType::Error {
            return Err(self.classify_error_frame(&response.body));
        }
        let value: Value =
            serde_json::from_slice(&response.body).map_err(|_| ClientFailure::RouteSetup)?;
        let channel = value
            .get("route_channel")
            .and_then(Value::as_u64)
            .and_then(|value| u16::try_from(value).ok())
            .ok_or(ClientFailure::RouteSetup)?;
        let epoch = value
            .get("route_epoch")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(ClientFailure::RouteSetup)?;
        // The module answered, so a later "no such module" is a new absence and
        // is worth one more warning.
        self.module_absence_logged.store(false, Ordering::Relaxed);
        Ok(RouteLease {
            route: Route { channel, epoch },
            connection_generation: connection.generation,
            route_generation,
        })
    }

    async fn invalidate_route(&self, failed: RouteLease) {
        let mut state = self.route.lock().await;
        if matches!(
            &*state,
            RouteState::Ready(current)
                if current.connection_generation == failed.connection_generation
                    && current.route_generation == failed.route_generation
        ) {
            *state = RouteState::Empty;
            let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            streams.retain(|_, stream| {
                if stream.route == failed {
                    let _ = stream.sender.try_send(Err(ClientFailure::RouteGone));
                    self.watch_health.store(0, Ordering::Relaxed);
                    self.watch_changed.notify_one();
                    false
                } else {
                    true
                }
            });
        }
    }

    async fn request(
        self: &Arc<Self>,
        connection: &Arc<LiveConnection>,
        frame: Frame,
    ) -> Result<ReceivedFrame, ClientFailure> {
        let key = (frame.header.epoch, frame.header.corr);
        let (sender, receiver) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                key,
                Pending {
                    connection_generation: connection.generation,
                    sender,
                },
            );
        let mut guard = PendingGuard {
            state: Arc::clone(self),
            key,
            connection_generation: connection.generation,
            active: true,
        };
        if connection.writer.send(frame).await.is_err() {
            self.invalidate_connection(connection.generation).await;
            return Err(connection.loss());
        }
        let result = tokio::select! {
            biased;
            result = receiver => result.unwrap_or(Err(ClientFailure::Transport)),
            // Registered after the connection was given up, so nobody else fails
            // this call.
            _ = connection.given_up.cancelled() => return Err(connection.loss()),
        };
        guard.active = false;
        if connection.rejudging.load(Ordering::Acquire) {
            Err(ClientFailure::Rejudging)
        } else {
            result
        }
    }

    async fn call_once(
        self: &Arc<Self>,
        body: Vec<u8>,
        copilot_usage: bool,
    ) -> Result<RoutedReply, ClientFailure> {
        let connection = self.connection().await?;
        let route = self.route(&connection).await?;
        if copilot_usage && self.copilot_usage_unsupported.load(Ordering::Relaxed) {
            return Err(ClientFailure::CopilotUsageUnsupported);
        }
        let corr = self.next_corr();
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            route.route.channel,
            route.route.epoch,
            corr,
            body,
        )
        .map_err(|_| ClientFailure::Protocol)?;
        let ReceivedFrame {
            frame: response,
            recognised_route,
        } = self.request(&connection, frame).await?;
        let response = if response.header.ty == FrameType::Error {
            if copilot_usage && copilot::unknown_method(&response.body) {
                // A late refusal from an old route must not disable usage reads on the current route.
                let state = self.route.lock().await;
                if matches!(*state, RouteState::Ready(current) if current == route) {
                    self.copilot_usage_unsupported
                        .store(true, Ordering::Relaxed);
                    return Err(ClientFailure::CopilotUsageUnsupported);
                }
                return Err(ClientFailure::RouteGone);
            }
            let error = self.classify_error_frame(&response.body);
            if matches!(
                error,
                ClientFailure::RouteGone | ClientFailure::ModuleAbsent
            ) {
                self.invalidate_route(route).await;
            }
            if error == ClientFailure::Classified(VaultGetError::NotFound) {
                // A credential verdict must travel with the route that gave it.
                Err(error)
            } else {
                return Err(error);
            }
        } else {
            Ok(response)
        };
        Ok(RoutedReply {
            response,
            connection,
            route,
            recognised_at_reply: recognised_route == route.route_generation,
        })
    }

    async fn call(self: &Arc<Self>, body: Vec<u8>) -> Result<Frame, ClientFailure> {
        self.call_routed(body, false, true).await?.response
    }

    async fn call_routed(
        self: &Arc<Self>,
        body: Vec<u8>,
        copilot_usage: bool,
        retry_transport: bool,
    ) -> Result<RoutedReply, ClientFailure> {
        let outcome = tokio::time::timeout(self.request_timeout, async {
            let mut last = ClientFailure::Transport;
            for attempt in 0..2 {
                match self.call_once(body.clone(), copilot_usage).await {
                    Ok(frame) => return Ok(frame),
                    Err(error @ (ClientFailure::Transport | ClientFailure::RouteGone))
                        if attempt == 0 && retry_transport =>
                    {
                        last = error;
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(last)
        })
        .await;

        match outcome {
            Ok(result) => result,
            Err(_elapsed) => {
                // THE CONNECTION DID NOT ANSWER, SO IT MUST NOT BE KEPT.
                //
                // Every other way this client drops a connection needs the
                // socket to SAY something: the reader sees EOF or an error, or a
                // write fails. A socket killed while the host slept says
                // nothing -- writes are accepted into the void, no FIN arrives,
                // and the reader stays blocked forever. Silence is the only
                // symptom, and a timeout is the only place it surfaces.
                //
                // Leaving it installed made every later call reuse it, spend the
                // full budget, and fail, so all vault-served lanes stayed dark
                // until the process restarted. That is the shape of insula#8 and
                // of a fleet-wide wake, which kills every connection at once
                // without closing any.
                //
                // Discarding a connection that was merely SLOW costs one
                // handshake, and `call` already retries a transport failure
                // once. That asymmetry is the whole argument: a needless
                // reconnect is a few milliseconds, a retained dead connection is
                // an outage that ends only with a restart.
                self.invalidate_current_connection().await;
                Err(ClientFailure::Transport)
            }
        }
    }

    async fn invalidate_current_connection(self: &Arc<Self>) {
        self.drop_current_connection(ClientFailure::Transport).await;
    }

    /// Drop whichever connection is installed right now.
    ///
    /// Separate from `invalidate_connection`, which fences on a generation so a
    /// late failure cannot evict the connection that replaced it. Here there is
    /// no generation to fence on: the timeout fires OUTSIDE the attempt, so the
    /// caller cannot know which connection was in play, and the danger is
    /// keeping a dead one rather than dropping a live one.
    async fn drop_current_connection(self: &Arc<Self>, failure: ClientFailure) {
        let generation = {
            let state = self.connection.lock().await;
            match &*state {
                ConnectionState::Ready(connection) => Some(connection.generation),
                ConnectionState::Connecting { generation, .. } => Some(*generation),
                ConnectionState::Empty { .. } => None,
            }
        };
        if let Some(generation) = generation {
            self.drop_connection(generation, failure).await;
        }
    }
}

struct PendingGuard {
    state: Arc<ClientState>,
    key: (u32, u64),
    connection_generation: u64,
    active: bool,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut pending = self
            .state
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pending
            .get(&self.key)
            .is_some_and(|pending| pending.connection_generation == self.connection_generation)
        {
            pending.remove(&self.key);
        }
    }
}

/// Process-wide credential source. It connects lazily so a missing vault module
/// cannot stop ck-quota from registering and serving health.
pub struct VaultClient {
    state: Arc<ClientState>,
    watch: AsyncMutex<watch::InventoryWatch>,
    require_declared_permissions: bool,
    good_ids: Mutex<HashSet<String>>,
}

/// The categories insula's manifest asks the vault for.
pub const DECLARED_CATEGORIES: [&str; 3] = ["llm-provider", "browser-session", "media-provider"];

/// How long to wait for expected categories after the first list at startup or
/// after replacing a recognised connection.
const RECOGNITION_GRACE: Duration = Duration::from_secs(20);

#[derive(Default)]
struct Recognition {
    first_list: Option<Instant>,
    last_connection: Option<u64>,
    last_categories: Option<u8>,
}

/// How soon a list is asked for again while the module isn't recognised yet.
const RECOGNITION_RETRY: Duration = Duration::from_secs(2);

impl Recognition {
    /// Whether the permissions may still come into force within the grace.
    fn in_grace(&self, now: Instant) -> bool {
        self.first_list
            .is_some_and(|first| now.saturating_duration_since(first) < RECOGNITION_GRACE)
    }

    fn admits(
        &mut self,
        tuples: &[ScopedGrant],
        now: Instant,
        connection: u64,
        retrying: bool,
    ) -> bool {
        // A reconnect starts a grace; sockets opened to retry recognition share it.
        if !retrying && self.last_connection.is_some_and(|last| last != connection) {
            self.first_list = None;
        }
        self.first_list.get_or_insert(now);
        let categories = DECLARED_CATEGORIES
            .iter()
            .enumerate()
            .filter(|(_, category)| {
                tuples.iter().any(|tuple| {
                    tuple.selector_kind.as_deref() == Some("category")
                        && tuple.selector.as_deref() == Some(**category)
                })
            })
            .fold(0, |mask, (index, _)| mask | (1 << index));
        let recognised = if self.in_grace(now) {
            let required = self
                .last_categories
                .unwrap_or((1 << DECLARED_CATEGORIES.len()) - 1);
            categories & required == required
        } else {
            categories != 0
        };
        if recognised {
            self.last_connection = Some(connection);
            self.last_categories = Some(categories);
        }
        recognised
    }
}

/// Reuses the vault transport with a separate connection and route lease so a
/// stalled bus cannot occupy a credential lane. Bus routes never fall back to
/// Direct: ck-bus requires the supervisor's reserved launch principal.
pub(crate) struct BusRoute {
    state: Arc<ClientState>,
    runtime: tokio::runtime::Handle,
}

impl BusRoute {
    pub(crate) fn new(path: PathBuf, claims: Option<ClaimMinter>) -> Self {
        let mut state = ClientState::new(path);
        state.claims = claims;
        state.target_module = "ckbus";
        state.require_identity = true;
        Self {
            state: Arc::new(state),
            runtime: tokio::runtime::Handle::current(),
        }
    }

    pub(crate) async fn call(&self, method: &str, params: Value) -> Result<Value, &'static str> {
        let body = serde_json::to_vec(&serde_json::json!({"method": method, "params": params}))
            .map_err(|_| "bus_request_encode")?;
        // Nonce callbacks run on a short-lived NATS runtime. Keep subc reader
        // and writer tasks on the module runtime so renewing NATS cannot kill
        // a freshly reconnected credential route underneath the next session.
        let state = Arc::clone(&self.state);
        let frame = self
            .runtime
            .spawn(async move { state.call(body).await })
            .await
            .map_err(|_| "bus_route_task_failed")?
            .map_err(|_| "bus_route_unavailable")?;
        let reply: Value = serde_json::from_slice(&frame.body).map_err(|_| "bus_invalid_reply")?;
        if let Some(error) = reply.get("error") {
            // Do not echo peer text: a malformed response may contain a JWT.
            return Err(match error.get("code").and_then(Value::as_str) {
                Some("ckbus_credential_superseded") => "ckbus_credential_superseded",
                Some("ckbus_credential_revoked") => "ckbus_credential_revoked",
                Some("ckbus_generation_not_live") => "ckbus_generation_not_live",
                _ => "bus_credential_refused",
            });
        }
        reply.get("result").cloned().ok_or("bus_missing_result")
    }
}

/// The supervisor-issued identity that earns a `Reserved` principal, or `None`.
///
/// Both halves are handed over at spawn -- the module id in `SUBC_MODULE_ID`, the
/// launch nonce on the descriptor the daemon passes -- and are present on the
/// running module; they are absent when the binary is run by hand, which is
/// exactly when `Direct` is the honest answer. So an absent value is omitted
/// rather than defaulted -- a fabricated nonce would be refused with
/// `bad_consumer_identity`, turning "I am not supervised" into "I tried to forge
/// an identity".
///
/// THE NONCE COMES FROM `subc_os::launch_nonce()`, NEVER THE ENVIRONMENT. That
/// accessor reads the descriptor once, closes it and caches the answer; `main`
/// makes the first call at startup and refuses to start on an error, so this
/// call only ever sees the cached value. Reading the environment copy instead
/// would stop working when the daemon stops setting it, and a second reader of
/// the descriptor would close whatever the process had since opened at that
/// number. An error here (unreachable after startup) is treated as no nonce.
///
/// THE NONCE IS NEVER LOGGED. It is the proof of supervised launch, so it goes on
/// the wire and nowhere else -- not into an error string, not into a Debug.
fn consumer_identity() -> Option<serde_json::Value> {
    let launch_nonce = subc_os::launch_nonce().ok().flatten();
    consumer_identity_from(
        |key| std::env::var(key).ok(),
        launch_nonce.as_ref().map(|nonce| nonce.value()),
    )
}

/// Over an arbitrary environment, so both outcomes are testable without mutating
/// the process environment mid-suite.
///
/// This workspace removed its last twenty env-mutating test sites today: cargo
/// runs a crate's tests on one thread pool, so a `set_var` is visible to every
/// concurrent test and nothing flakes only until two files touch the same name.
/// Injection is the established shape here (`env::home_dir_from`,
/// `opencode_auth::auth_path_from`).
///
/// The nonce is a parameter rather than a lookup key because it no longer lives
/// in the environment (see `consumer_identity`).
fn consumer_identity_from(
    lookup: impl Fn(&str) -> Option<String>,
    launch_nonce: Option<&str>,
) -> Option<serde_json::Value> {
    let module_id = lookup("SUBC_MODULE_ID").filter(|value| !value.is_empty())?;
    let launch_nonce = launch_nonce.filter(|value| !value.is_empty())?;
    Some(serde_json::json!({
        "module_id": module_id,
        "launch_nonce": launch_nonce,
    }))
}

impl VaultClient {
    /// Frames the reader loop discarded because no caller was waiting.
    ///
    /// See [`ClientState::dispatch`] for why both drop classes are counted
    /// rather than merely being correct.
    pub fn unmatched_terminal_drops(&self) -> u64 {
        self.state.unmatched_terminal_drops()
    }

    /// Route opens refused because the credential module was still warming.
    /// See [`ClientState::route_warming_retries`] for why this is counted.
    pub fn route_warming_retries(&self) -> u64 {
        self.state.route_warming_retries()
    }

    /// Frames discarded because their caller belonged to an older connection.
    /// See [`ClientState::connections_established`].
    pub fn connections_established(&self) -> u64 {
        self.state.connections_established()
    }

    pub fn stale_generation_drops(&self) -> u64 {
        self.state.stale_generation_drops()
    }

    pub fn new(connection_file_path: impl Into<PathBuf>) -> Self {
        Self::new_with_claims(connection_file_path, None)
    }

    pub fn new_with_claims(
        connection_file_path: impl Into<PathBuf>,
        claims: Option<ClaimMinter>,
    ) -> Self {
        let mut state = ClientState::new(connection_file_path.into());
        state.claims = claims;
        Self {
            state: Arc::new(state),
            watch: AsyncMutex::new(watch::InventoryWatch::default()),
            require_declared_permissions: false,
            good_ids: Mutex::default(),
        }
    }

    /// For the module itself, whose manifest asks for [`DECLARED_CATEGORIES`].
    #[must_use]
    pub fn waiting_for_declared_permissions(mut self) -> Self {
        self.require_declared_permissions = true;
        self
    }

    #[cfg(test)]
    fn with_timeout(connection_file_path: impl Into<PathBuf>, request_timeout: Duration) -> Self {
        Self {
            state: Arc::new(ClientState::with_timeout(
                connection_file_path.into(),
                request_timeout,
            )),
            watch: AsyncMutex::new(watch::InventoryWatch::default()),
            require_declared_permissions: false,
            good_ids: Mutex::default(),
        }
    }
}

impl std::fmt::Debug for VaultClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultClient")
            .field("target", &CREDENTIALS_MODULE_ID)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct GetScopedRequest {
    method: &'static str,
    params: GetScopedParams,
}

#[derive(Serialize)]
struct GetScopedParams {
    credential_id: String,
    min_ttl_ms: Option<u64>,
}

#[derive(Serialize)]
struct ReportRequest {
    method: &'static str,
    params: ReportParams,
}

#[derive(Serialize)]
struct ReportParams {
    // Keep the null field for wire compatibility; credential_id is the only address.
    handle: (),
    credential_id: String,
    provider_status: u16,
    record_version: u64,
}

#[derive(Serialize)]
struct StatusRequest {
    method: &'static str,
    params: StatusParams,
}

#[derive(Serialize)]
struct StatusParams {
    // Keep the null field for wire compatibility; credential_id is the only address.
    handle: (),
    credential_id: String,
}

impl StatusParams {
    fn for_credential_id(credential_id: &str) -> Self {
        Self {
            handle: (),
            credential_id: credential_id.to_string(),
        }
    }
}

impl ReportParams {
    fn for_credential_id(credential_id: &str, provider_status: u16, record_version: u64) -> Self {
        Self {
            handle: (),
            credential_id: credential_id.to_string(),
            provider_status,
            record_version,
        }
    }
}

fn encode_status_request(params: StatusParams) -> Result<Vec<u8>, VaultGetError> {
    serde_json::to_vec(&StatusRequest {
        method: "credential.status",
        params,
    })
    .map_err(|_| VaultGetError::FailClosed)
}

fn encode_report_request(params: ReportParams) -> Result<Vec<u8>, VaultGetError> {
    serde_json::to_vec(&ReportRequest {
        method: "credential.report_auth_failure",
        params,
    })
    .map_err(|_| VaultGetError::FailClosed)
}

#[derive(Deserialize)]
struct VaultSuccessResult {
    payload: Vec<u8>,
    #[serde(default)]
    expires_at_ms: Option<i64>,
    record_version: u64,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    person_id: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    org_name: Option<String>,
}

/// The longest person id the vault may send, matching its own limit on
/// provider identity ids.
const MAX_PERSON_ID_BYTES: usize = 256;

/// Read a vault `person_id` as a known person, or as not known.
///
/// The vault promises the field is either absent or a provider identity id
/// (ASCII letters, digits, `-`, `_`, `.`, `:`). Anything else is read as "not
/// known" rather than failing the reply: an unknown person keeps a ChatGPT
/// workspace on one merged row, which is the cautious state, whereas failing
/// the whole listing would take every vault lane dark over one field.
fn person_id_from_wire(value: String) -> Option<String> {
    let valid = !value.is_empty()
        && value.len() <= MAX_PERSON_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'));
    valid.then_some(value)
}

/// `credential.list_scoped` request.
///
/// EMPTY PARAMS ON PURPOSE. A supervised module is identified by its bus
/// principal, so the enrollment token in the wire schema is not ours to send --
/// it addresses host-launched consumers. The vault decodes this request with
/// `deny_unknown_fields`, so sending one anyway would be REFUSED AT DECODE rather
/// than answered from the wrong principal, which is the safe direction and the
/// reason the field is omitted here rather than sent empty.
#[derive(Serialize)]
struct ListScopedRequest {
    method: &'static str,
    params: ListScopedParams,
}

#[derive(Serialize)]
struct ListScopedParams {}

#[derive(Deserialize)]
struct VaultStatusResult {
    // Validate metadata types without treating readiness as proof of repair.
    #[serde(rename = "ready")]
    _ready: bool,
    #[serde(default)]
    record_version: Option<u64>,
    #[serde(default, rename = "stale_pending")]
    _stale_pending: Option<bool>,
}

/// The only recovery cursor exposed by scoped status.
///
/// The vault's `ready` bit is metadata-derived and can be true even when a read
/// of the same credential is refused. Callers can therefore observe only the
/// record version and may accelerate repair only when it advances monotonically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedCredentialStatus {
    record_version: Option<u64>,
}

impl ScopedCredentialStatus {
    pub fn record_version(&self) -> Option<u64> {
        self.record_version
    }

    pub fn record_version_advanced_since(&self, observed: u64) -> bool {
        self.record_version
            .is_some_and(|current| current > observed)
    }
}

/// What an operator probe may see of one scoped credential row.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopedRow {
    pub credential_id: String,
    pub credential_type: String,
    pub state: String,
    pub record_version: u64,
    pub id: String,
    pub account_id: Option<String>,
    pub email: Option<String>,
}

/// What an operator probe may see of a `credential.list_scoped` reply.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopedListing {
    /// Length only. The digest itself says SOMETHING moved and never what, so
    /// printing it invites treating a change as evidence of a specific one.
    pub view_len: usize,
    /// How many grants authorise these rows, as the vault counts them.
    pub grants: usize,
    /// How many selector tuples came with them. Reported beside `grants` rather
    /// than folded into it because they answer different questions -- one grant
    /// can carry several selectors, so a probe that printed only one of these
    /// would read as agreement whenever they happened to match.
    pub grant_tuples: usize,
    pub credentials: Vec<ScopedRow>,
}

/// One credential row from `credential.list_scoped`.
///
/// DECODED PERMISSIVELY IN SHAPE AND STRICTLY IN MEANING. Unknown fields are
/// ignored so an additive change on the vault's side cannot take every lane dark
/// here; the fields we do read are typed, and anything malformed fails the whole
/// decode rather than yielding a partial row.
///
/// THE THREE IDENTITY FIELDS ARE ABSENT RATHER THAN NULL when unknown, and they
/// stay `Option` all the way through. Defaulting them would make an account whose
/// identity is UNKNOWN compare equal to one whose provider genuinely supplies
/// nothing -- a distinction already load-bearing on our own wire, where an absent
/// `account` is how a consumer learns identity was unresolvable rather than
/// empty.
#[derive(Deserialize, Debug, Clone, PartialEq)]
struct ScopedCredential {
    id: String,
    #[serde(default)]
    categories: Vec<String>,
    /// THE WIRE KEY IS `type`, AND SPELLING IT `kind` COST A PRODUCTION OUTAGE.
    ///
    /// The vault serialises this field `#[serde(rename = "type")]` and has since
    /// the scoped listing was introduced (claustrum 9716081). A rewrite of this
    /// struct renamed it `kind`; the fixture it was tested against spelled `kind`
    /// too, and the e2e stub copied the fixture -- so every test agreed with every
    /// other test and none agreed with the producer. Every real reply then failed
    /// with `missing field kind`, a cold process had no snapshot to fall back on,
    /// and every vault-backed lane went dark or collapsed onto its local lane.
    ///
    /// Deliberately NO `alias = "kind"`. The producer has never sent `kind`, so an
    /// alias would accept a shape that does not exist and hide the next drift
    /// rather than surface it.
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    serves: Vec<String>,
    /// `active`, `needs_reauth`, and whatever the vault adds later.
    ///
    /// KEPT AS A STRING, NOT AN ENUM, and the direction of failure is why: an
    /// unknown state must not be readable as `active`. Recovery keys on the
    /// transition INTO `active` (a `reactivate` clears `needs_reauth` without
    /// re-sealing, so `record_version` deliberately does not move and only the
    /// state says the credential came back). An enum would either reject the row
    /// -- taking a live account dark on a vocabulary change -- or need a fallback
    /// variant, and every fallback here has to mean "not active" anyway.
    state: String,
    record_version: u64,
    /// The record's life under this id: a new one after a removal and a new store,
    /// where `record_version` starts again.
    #[serde(default)]
    incarnation: Option<String>,
    /// Equal on every computer that holds this shared key or sign-in.
    #[serde(default)]
    same_key: Option<String>,
    #[serde(default)]
    operations: Vec<String>,
    #[serde(default)]
    account_id: Option<String>,
    /// The person this ChatGPT sign-in belongs to inside its workspace, when
    /// the vault knows it. Absent means not known yet.
    #[serde(default)]
    person_id: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    org_name: Option<String>,
}

fn scoped_row_from_wire(row: ScopedCredential) -> ScopedRow {
    let credential_id = row.id;
    ScopedRow {
        id: credential_id.clone(),
        credential_id,
        credential_type: row.kind,
        state: row.state,
        record_version: row.record_version,
        account_id: row.account_id,
        email: row.email,
    }
}

/// One grant tuple, as the vault sees our authority.
#[derive(Deserialize, Debug, Clone, PartialEq)]
struct ScopedGrant {
    #[serde(default)]
    selector_kind: Option<String>,
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    operation: Option<String>,
}

/// The `credential.list_scoped` success payload.
#[derive(Deserialize, Debug, Clone, PartialEq)]
struct ScopedListResult {
    /// Digest over the visible rows and our grant tuples. Says SOMETHING moved,
    /// never what -- identity is inside it, so a changed `view` beside an
    /// unchanged `record_version` is not evidence of a re-seal. Use it to skip
    /// work, never to infer a transition.
    view: String,
    /// A COUNT, NOT A LIST. The tuples live in `grant_tuples`; this is how many
    /// grants authorise the rows above.
    ///
    /// I modelled it as `Vec<ScopedGrant>` and the whole decode failed on the first
    /// real reply -- `#[serde(default)]` covers a MISSING field, never a present
    /// one of the wrong type, so the reply arrived, authorised and complete, and
    /// was thrown away. From outside that is indistinguishable from a refusal, and
    /// it cost a peer a round trip reading their audit log for a refusal row that
    /// was never written.
    ///
    /// The shape I had was not invented: it is `grant_tuples`, one field over. Two
    /// fields whose names share a stem, one scalar and one array, and I bound the
    /// array to the scalar's name.
    grants: Option<u64>,
    /// The selector tuples themselves, which is what `ScopedGrant` models.
    #[serde(default)]
    grant_tuples: Vec<ScopedGrant>,
    credentials: Option<Vec<ScopedCredential>>,
}

#[derive(Debug, Clone, PartialEq)]
struct CompleteScopedListResult {
    view: String,
    grants: u64,
    grant_tuples: Vec<ScopedGrant>,
    credentials: Vec<ScopedCredential>,
}

#[derive(Deserialize)]
struct VaultErrorResult {
    error: VaultReadError,
}

#[derive(Deserialize)]
struct VaultReadError {
    class: String,
    /// The vault's finer-grained reason, where it sends one.
    ///
    /// The class decides retry behaviour and is the only field to branch on for
    /// that. The code exists so a failure can be *described* accurately when two
    /// situations share a class -- which they do here: a record that was never
    /// created and one the vault has quarantined as corrupt are both permanent,
    /// and an operator's next step differs completely between them.
    #[serde(default)]
    code: Option<String>,
}

/// Map a vault failure onto the outcome this module reports.
///
/// Retry behaviour follows the **class** alone, per the agreed contract. The
/// code refines only how the outcome is described, and an unrecognised one
/// falls back to the class -- so a vault that adds a code cannot change how this
/// module retries, and a code that stops being sent degrades to the plain class
/// rather than to a wrong one.
fn read_error_to_outcome(class: &str, code: Option<&str>) -> VaultGetError {
    // A quarantined record is permanent like an absent one, and needs the
    // opposite response: absent means nobody has logged in, corrupt means a
    // record exists and the vault refuses to serve it. Reported distinctly so
    // the first sighting -- which will be the day something went wrong -- is not
    // rendered as "never configured".
    if class == "permanent" && code == Some("corrupt") {
        return VaultGetError::Corrupt;
    }

    // No credential exists for this handle. Distinguished from the general
    // permanent answer because the remedies are opposite: a corrupt or
    // unavailable record is something an operator repairs, while this one means
    // the handle names a credential that is gone, and the only fix is to stop
    // configuring it.
    //
    // BRANCHING ON THE CLASS IS LOAD-BEARING, not defensive. The vault produces
    // this code only on a clean zero-row lookup -- a store it cannot read maps
    // to a transient class, and a vault that is down returns no body at all --
    // so the pair cannot occur during an outage. Matching the CODE alone would
    // drop that guarantee the moment any producer arm hands out the same code
    // in a transient context, and callers may act on this answer rather than
    // merely report it.
    if class == "permanent" && code == Some("not_found") {
        return VaultGetError::NotFound;
    }

    // Retried like every transient answer, but only a person can end it.
    if class == "transient" && code == Some("vault_locked") {
        return VaultGetError::Locked;
    }

    match class {
        "transient" => VaultGetError::Transient,
        "auth_required" => VaultGetError::AuthRequired,
        "permanent" => VaultGetError::Permanent,
        "context_overflow" => VaultGetError::FailClosed,
        _ => VaultGetError::FailClosed,
    }
}

/// The state of one route that its error frames are counted and reported against.
struct RouteErrorSink<'a> {
    /// The module the route was opened to. Warnings print this, never a fixed
    /// id, because the vault and the bus route share this code.
    target_module: &'a str,
    warming_retries: &'a AtomicU64,
    /// Set when a "no such module" refusal has been logged; see
    /// `ClientState::module_absence_logged`.
    absence_logged: &'a AtomicBool,
    warn: &'a dyn Fn(String),
}

/// Map a control-plane error frame onto a retry policy.
///
/// THE CODES ARE READ FROM `subc_protocol::error_codes` RATHER THAN SPELLED AS
/// literals. A literal agrees only with itself: when the daemon added
/// `module_warming` it became a code this match had never heard of, and nothing
/// here or upstream could notice, because a string that no arm matches is
/// indistinguishable from a string that does not exist.
///
/// THE FALLTHROUGH IS THE DANGEROUS ARM, not the matched ones. An unrecognised
/// code lands on `Protocol` -> `FailClosed` -> `FetchError::Decode`, which is
/// non-transient: a flat 300s before the lane is asked again, and an
/// `errorClass` of `decode_failed` on the wire, which tells a reader the vault
/// sent an unparseable payload and sends them to this repo hunting a parse bug.
/// That is how a router's "try again in a moment" became a five-minute outage
/// with a misleading cause, reported as insula#14.
fn classify_error_frame(body: &[u8], route: &RouteErrorSink<'_>) -> ClientFailure {
    use subc_protocol::error_codes as codes;

    let module = route.target_module;
    let value = serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
    match value.get("code").and_then(Value::as_str) {
        // The target is not there. Retrying is right for a module that is coming
        // back and futile for a name that will never resolve, and this arm cannot
        // tell them apart -- so it retries and NAMES THE ID, because the futile
        // case is otherwise silent forever.
        //
        // The per-call retry is bounded; the refresher's is not. A transient
        // failure with a prior healthy window serves that window and tries again
        // next tick, indefinitely -- so a wrong or retired id publishes a
        // healthy-looking wire forever. This client hand-rolls its frame loop
        // rather than using an SDK, and the SDKs are where the
        // retry-budget-exhausted error that names the target lives, so without
        // this warning the id is printed nowhere in this process.
        // The launch-identity claim was rejected. NOT a credential or grant
        // problem, and not transient: retrying the same claim produces the same
        // refusal forever. `open_route` reopens without it, which de-escalates to
        // the `Direct` principal this client used before claims existed.
        Some("bad_consumer_identity") => ClientFailure::IdentityRefused,
        Some(code @ "unknown_channel") => {
            (route.warn)(format!(
                "{LOG_TAG} warning: daemon answered {code:?} for module id \
                 {module:?} -- restarting, renamed, or removed from the config?"
            ));
            ClientFailure::RouteGone
        }
        // No credential module by this id on this daemon. Not retried: it is
        // what a host without a vault answers every time, and the enumeration
        // reads it as "no vault here" so the local lanes serve. The warning stays
        // because the same code is also what a wrong or retired id produces.
        //
        // Printed once per absence rather than per refusal: a host that never
        // runs the module answers every retry identically, and repeating the
        // line every few minutes buries everything else in the log. A route
        // opening to the module re-arms it, so absent -> present -> absent logs
        // twice.
        Some(code @ (codes::UNKNOWN_MODULE | codes::MODULE_REMOVED)) => {
            if !route.absence_logged.swap(true, Ordering::Relaxed) {
                (route.warn)(format!(
                    "{LOG_TAG} warning: daemon answered {code:?} for module id \
                     {module:?} -- restarting, renamed, or removed from the config? \
                     Not repeated until a route to {module:?} opens again."
                ));
            }
            ClientFailure::ModuleAbsent
        }
        // The target exists and is not ready yet. `module_warming` is emphatically
        // NOT a failure: the daemon is telling us the module is mid-handshake and
        // to come back. On a daemon restart the lanes race the vault's own
        // registration, and whichever fires first can lose it by a millisecond --
        // so treating this as anything but a next-tick retry converts routine
        // startup ordering into a per-lane outage.
        //
        // COUNTED, BECAUSE A SILENT SUCCESS AND A PATH NEVER TAKEN LOOK THE SAME.
        // This arm was added to stop a daemon restart costing a lane 300 seconds,
        // and it then produced no observable at all: "the retry worked" and "the
        // arm was never entered" are both nothing, and they send a reader in
        // opposite directions. The filer watched five restarts trying to witness
        // it from outside and could not tell a clean miss from a silent hit.
        //
        // The same argument the `vaultUnmatchedDrops` comment makes on this
        // surface, which is why the treatment now matches it: a COUNTER rather
        // than a log line, because the recovery is per-lane per-restart and log
        // lines at that cadence are noise, while the journal on a busy host is
        // size-capped to hours and loses them anyway. A monotonic count read off
        // the health surface has neither problem.
        Some(code @ (codes::MODULE_RELOADING | codes::MODULE_WARMING)) => {
            route.warming_retries.fetch_add(1, Ordering::Relaxed);
            // The daemon's detail string is the half worth keeping, and it is
            // already in hand here rather than needing to be plumbed: `state=`
            // separates a restart mid-handshake from a module that is enabled and
            // not coming back. Emitted only when the DETAIL is present, so the
            // bare-code case stays silent and the line cannot become the noise the
            // counter exists to avoid.
            if let Some(detail) = value
                .get("detail")
                .or_else(|| value.pointer("/error/detail"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|detail| !detail.is_empty())
            {
                (route.warn)(format!(
                    "{LOG_TAG} {module} not ready ({code}), retrying: {}",
                    quota_core::text::truncate_for_wire(detail, 200)
                ));
            }
            ClientFailure::RouteGone
        }
        Some(codes::TARGET_UNAVAILABLE | codes::MODULE_TIMEOUT | "backend_error") => {
            ClientFailure::Transport
        }
        // ck-bus's transient refusals to issue a bus credential, relayed by the
        // daemon. ck-bus issues nothing while it can't read the module's
        // credential census (broker down, census stream missing, no reply in 5 s),
        // so a retry with backoff while serving on the current credential is the
        // whole remedy. Documented in subconscious docs/ck-bus.md; ck-bus has no
        // published client crate, so the strings are matched as written there.
        // Without this arm, a bus outage logs an "unclassified" warning on every
        // retry for as long as it lasts.
        Some(
            "ckbus_census_unavailable"
            | "ckbus_not_ready"
            | "ckbus_spawn_snapshot_unavailable"
            | "ckbus_signing_failed",
        ) => ClientFailure::Transport,
        // The module that keeps notices refused one. It's no route condition, and
        // the sender of the notice logs it.
        Some(code) if code.starts_with("notice.") => ClientFailure::Protocol,
        _ => {
            // The code sits beside the class wherever the VAULT sends one, so it
            // is read from the same object rather than defaulted -- otherwise a
            // quarantined record reaching this path would render as an absent one.
            let code = value
                .get("code")
                .or_else(|| value.pointer("/error/code"))
                .and_then(Value::as_str);
            match value
                .get("class")
                .or_else(|| value.pointer("/error/class"))
                .and_then(Value::as_str)
            {
                Some(class) => ClientFailure::Classified(read_error_to_outcome(class, code)),
                // NEITHER a class NOR a code: this is not an error frame this
                // client can read at all, which is a different claim from one it
                // reads and does not recognise. Fail closed -- refusing to trust
                // an unreadable reply is right, and there is no route condition
                // here to be lenient about.
                None if code.is_none() => ClientFailure::Protocol,
                None => {
                    // NAME THE CODE WE ARE ABOUT TO DISCARD. The frame carried a
                    // distinction and this arm destroys it; without this line the
                    // only trace is the word `FailClosed`, and reconstructing
                    // insula#14 took the daemon's journal plus the vault module's
                    // audit log as a negative control. One line here would have
                    // made it a one-line read.
                    //
                    // A code with no vault `class` is a ROUTE-LAYER reply this
                    // match has not been taught, which in practice means the
                    // daemon grew a code since this was written.
                    (route.warn)(format!(
                        "{LOG_TAG} warning: unclassified control error code {:?} from the \
                         daemon -- retrying next tick and serving the cached window. If \
                         this condition is permanent it will repeat forever while the wire \
                         reads healthy; give it an arm in classify_error_frame.",
                        code.unwrap_or("<absent>")
                    ));
                    ClientFailure::UnknownRouteCode
                }
            }
        }
    }
}

/// Decode a `credential.get` reply.
///
/// **The field names here are not proven by any test in this crate.** The
/// loopback fixtures construct the reply themselves, so they speak whatever
/// spelling this function reads and would pass with any of them: a rename on
/// either side leaves the suite green and breaks production. What actually
/// proves them is the `vault-lanes` example, which dials the live vault and
/// reports how many handles each provider is serving — a lane that decodes
/// nothing reports zero and the example exits non-zero.
///
/// The general shape, worth recognising elsewhere: a test that builds both ends
/// of a contract certifies the contract against itself. It is a real test of
/// this function's LOGIC — which branches it takes, what it does with an empty
/// payload — and no evidence at all about the NAMES, because the names are the
/// half the fixture supplies rather than checks.
///
/// **`vault-lanes` proves these names only for the DEPLOYED binary.** It dials
/// the running daemon through its connection file, so it exercises whatever was
/// last installed, not the working tree. Renaming a wire field here and running
/// it reports `findings: none` — verified by doing exactly that — because the
/// edit is not in the process being asked. That does not weaken the check, it
/// names its subject: the names are proven for the deployment, and a
/// working-tree change is covered only once deployed, which makes
/// deploy-then-check the order that carries evidence.
fn decode_get_response(body: &[u8]) -> Result<VaultCredential, VaultGetError> {
    let response: Value = serde_json::from_slice(body).map_err(|_| VaultGetError::FailClosed)?;
    let result = response
        .get("result")
        .and_then(Value::as_object)
        .ok_or(VaultGetError::FailClosed)?;
    let has_error = result.contains_key("error");
    let has_success = [
        "payload",
        "expires_at_ms",
        "record_version",
        "account_id",
        "project_id",
        "email",
        "org_name",
    ]
    .iter()
    .any(|field| result.contains_key(*field));
    match (has_success, has_error) {
        (true, false) => {
            let success: VaultSuccessResult = serde_json::from_value(Value::Object(result.clone()))
                .map_err(|_| VaultGetError::FailClosed)?;
            // A success reply carrying no credential bytes is not a credential.
            // Every lane converts the payload straight into a bearer, and an
            // empty one converts cleanly into an empty bearer -- so without this
            // the request goes out unauthenticated and the upstream answers 401,
            // which reads as a dead session and sends whoever investigates to
            // re-authenticate an account whose credential was never sent.
            //
            // Reported as its own class rather than as a rejected reply: this one
            // parsed correctly, so the fault is in the record, and the remedy
            // differs from both an absent credential and a malformed response.
            if success.payload.is_empty() {
                return Err(VaultGetError::EmptyPayload);
            }
            Ok(VaultCredential {
                person_id: success.person_id.and_then(person_id_from_wire),
                payload: success.payload,
                expires_at_ms: success.expires_at_ms,
                record_version: success.record_version,
                account_id: success
                    .account_id
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty()),
                project_id: success
                    .project_id
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty()),
                email: success
                    .email
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty()),
                org_name: success
                    .org_name
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty()),
            })
        }
        (false, true) => {
            let failure: VaultErrorResult = serde_json::from_value(Value::Object(result.clone()))
                .map_err(|_| VaultGetError::FailClosed)?;
            Err(read_error_to_outcome(
                &failure.error.class,
                failure.error.code.as_deref(),
            ))
        }
        (true, true) | (false, false) => Err(VaultGetError::FailClosed),
    }
}

/// Decode a `credential.list_scoped` reply.
///
/// Mirrors [`decode_status_result`]: a result object is either a success or an
/// error, never both and never neither, and an ambiguous reply fails closed.
///
/// SUCCESS IS DISCRIMINATED ON `view`, NOT ON `credentials`. An authorised caller
/// with zero visible rows is a legitimate success -- it is the "granted and
/// genuinely empty" state -- so keying on a non-empty list would read that as a
/// malformed reply and, worse, would make the empty case fail closed exactly
/// where the wire is trying to tell us something specific. `view` is present on
/// every success and on no error.
/// Why a `list_scoped` body could not be read, for the log line only.
///
/// EVERY ARM HERE USED TO RENDER AS THE SAME WORD. That cost a whole evening: a
/// deploy emptied the lane set on a cold process, the only artefact was
/// `FailClosed`, and the credential owner's audit could say the call was NOT
/// refused while this side could only say it could not be read. Six causes, one
/// rendering, and no way to tell from either end which had happened.
///
/// The reasons are deliberately shaped so a reader can act on one without asking
/// anybody: an empty body is a transport question, absent `view` is a producer
/// shape question, a rejected row is a schema question naming the field.
fn describe_list_scoped_failure(body: &[u8]) -> String {
    if body.is_empty() {
        return "the frame carried no body at all".to_string();
    }
    let response: Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(error) => {
            return format!("the body is not JSON ({} bytes): {error}", body.len());
        }
    };
    let Some(result) = response.get("result").and_then(Value::as_object) else {
        return format!(
            "no `result` object; top-level keys were [{}]",
            response
                .as_object()
                .map(|map| map.keys().cloned().collect::<Vec<_>>().join(", "))
                .unwrap_or_else(|| "<not an object>".to_string())
        );
    };
    let keys = result.keys().cloned().collect::<Vec<_>>().join(", ");
    match (result.contains_key("view"), result.contains_key("error")) {
        // THE ONE I WOULD BET ON, and the reason this function exists. Success is
        // detected by the presence of `view`, which the producer documents as a
        // digest over the visible rows -- so a reply that omits it when nothing
        // moved is neither success nor error to this decoder, and a perfectly good
        // inventory is thrown away as unreadable.
        (false, false) => format!(
            "neither `view` nor `error` present, so the reply reads as neither \
             success nor refusal; keys were [{keys}]"
        ),
        (true, true) => format!("both `view` and `error` present; keys were [{keys}]"),
        (true, false) => {
            match serde_json::from_value::<ScopedListResult>(Value::Object(result.clone())) {
                Err(error) => format!("a success reply did not match the schema: {error}"),
                Ok(decoded) if decoded.grants.is_none() => {
                    format!("`grants` absent from a success reply; keys were [{keys}]")
                }
                Ok(decoded) if decoded.credentials.is_none() => {
                    format!("`credentials` absent from a success reply; keys were [{keys}]")
                }
                Ok(_) => "the body decodes; this reason should be unreachable".to_string(),
            }
        }
        // NOT NECESSARILY A SCHEMA PROBLEM, and saying so would send a reader to
        // the wrong repository. A refusal arrives as a SUCCESS FRAME carrying
        // `result.error`, so a well-formed refusal reaches here too -- and only an
        // UNRECOGNISED `class` maps to FailClosed, since `permanent`, `transient`
        // and `auth_required` all map to verdicts of their own. So the interesting
        // case is a class this client has never heard of, and the only useful thing
        // to print is the pair the producer sent.
        (false, true) => {
            match serde_json::from_value::<VaultErrorResult>(Value::Object(result.clone())) {
                Ok(failure) => format!(
                    "a refusal this client cannot classify: class={:?} code={:?} -- \
                 a class outside [permanent, transient, auth_required] is why this \
                 reads as unreadable rather than as the verdict it is",
                    failure.error.class, failure.error.code
                ),
                Err(error) => format!("an error reply did not match the schema: {error}"),
            }
        }
    }
}

fn decode_list_scoped_response(body: &[u8]) -> Result<CompleteScopedListResult, VaultGetError> {
    let decoded = decode_list_scoped_inner(body);
    if list_scoped_reply_was_unreadable(&decoded) {
        // NOT GATED ON A VERBOSITY FLAG. It fires only when an enumeration is
        // already being thrown away, and the cost of that silence has been
        // measured once.
        eprintln!(
            "{LOG_TAG} list_scoped body unreadable: {}",
            describe_list_scoped_failure(body)
        );
    }
    decoded
}

/// Whether a decoded `list_scoped` reply is one this client could not read.
///
/// Only `FailClosed` qualifies. A recognised refusal (`permanent`, `transient`,
/// `auth_required`) is a verdict the vault stated, not an unreadable body, and
/// logging it as "body unreadable" printed a sentence claiming `permanent` was
/// a class outside `[permanent, ...]`.
fn list_scoped_reply_was_unreadable(
    decoded: &Result<CompleteScopedListResult, VaultGetError>,
) -> bool {
    matches!(decoded, Err(VaultGetError::FailClosed))
}

fn decode_list_scoped_inner(body: &[u8]) -> Result<CompleteScopedListResult, VaultGetError> {
    let response: Value = serde_json::from_slice(body).map_err(|_| VaultGetError::FailClosed)?;
    let result = response
        .get("result")
        .and_then(Value::as_object)
        .ok_or(VaultGetError::FailClosed)?;
    let has_error = result.contains_key("error");
    let has_success = result.contains_key("view");
    match (has_success, has_error) {
        (true, false) => {
            let decoded: ScopedListResult = serde_json::from_value(Value::Object(result.clone()))
                .map_err(|_| VaultGetError::FailClosed)?;
            Ok(CompleteScopedListResult {
                view: decoded.view,
                grants: decoded.grants.ok_or(VaultGetError::FailClosed)?,
                grant_tuples: decoded.grant_tuples,
                credentials: decoded.credentials.ok_or(VaultGetError::FailClosed)?,
            })
        }
        (false, true) => {
            let failure: VaultErrorResult = serde_json::from_value(Value::Object(result.clone()))
                .map_err(|_| VaultGetError::FailClosed)?;
            Err(read_error_to_outcome(
                &failure.error.class,
                failure.error.code.as_deref(),
            ))
        }
        (true, true) | (false, false) => Err(VaultGetError::FailClosed),
    }
}

/// Decode a `credential.status` reply.
///
/// Same two-level shape as [`decode_get_response`]: a `result` object is either
/// a success body or an `error` body, never both, never neither. Extra wire
/// fields (`last_error_code`, `lease_held`) are ignored. Status metadata is
/// validated, but only the monotonic record version is exposed to callers.
///
/// A decode failure here is returned to the caller. It must not be fed into
/// slot transition: status is an accelerator, and an accelerator that can
/// condemn a credential is a defect.
fn decode_status_result(body: &[u8]) -> Result<VaultStatusResult, VaultGetError> {
    let response: Value = serde_json::from_slice(body).map_err(|_| VaultGetError::FailClosed)?;
    let result = response
        .get("result")
        .and_then(Value::as_object)
        .ok_or(VaultGetError::FailClosed)?;
    let has_error = result.contains_key("error");
    let has_success = ["ready", "record_version", "stale_pending"]
        .iter()
        .any(|field| result.contains_key(*field));
    match (has_success, has_error) {
        (true, false) => serde_json::from_value(Value::Object(result.clone()))
            .map_err(|_| VaultGetError::FailClosed),
        (false, true) => {
            let failure: VaultErrorResult = serde_json::from_value(Value::Object(result.clone()))
                .map_err(|_| VaultGetError::FailClosed)?;
            Err(read_error_to_outcome(
                &failure.error.class,
                failure.error.code.as_deref(),
            ))
        }
        (true, true) | (false, false) => Err(VaultGetError::FailClosed),
    }
}

#[cfg(test)]
fn decode_status_response(body: &[u8]) -> Result<CredentialStatus, VaultGetError> {
    let success = decode_status_result(body)?;
    Ok(CredentialStatus {
        ready: success._ready,
        record_version: success.record_version,
        stale_pending: success._stale_pending,
    })
}

fn decode_scoped_status_response(body: &[u8]) -> Result<ScopedCredentialStatus, VaultGetError> {
    let success = decode_status_result(body)?;
    Ok(ScopedCredentialStatus {
        record_version: success.record_version,
    })
}

fn decode_report_response(body: &[u8]) -> Result<(), VaultGetError> {
    let response: Value = serde_json::from_slice(body).map_err(|_| VaultGetError::FailClosed)?;
    if let Some(class) = response
        .pointer("/result/error/class")
        .and_then(Value::as_str)
    {
        let code = response
            .pointer("/result/error/code")
            .and_then(Value::as_str);
        return Err(read_error_to_outcome(class, code));
    }
    response
        .get("result")
        .filter(|result| result.is_object())
        .map(|_| ())
        .ok_or(VaultGetError::FailClosed)
}

impl VaultClient {
    /// Enumerate the credentials our grants cover.
    ///
    /// ABSENCE FROM THE LIST MEANS UNGRANTED, NEVER BROKEN. A `needs_reauth`
    /// credential is PRESENT with that state (verified at the vault's source: the
    /// row selection carries no state predicate, and its only skip fires on zero
    /// covered operations). So a degraded account can be published degraded while
    /// completeness still holds over the set -- which is what stops one bad
    /// sibling from costing four healthy accounts their completeness claim.
    /// A non-secret view of [`Self::list_scoped`], for operator tooling.
    ///
    /// The wire types stay private: they are a decode contract with the vault, and
    /// widening them to `pub` would make every additive field a semver surface
    /// here. This carries only what a probe needs to report, and deliberately no
    /// grant selectors -- those describe the authority rather than the
    /// credentials, and a tool that prints them invites reading them as a list of
    /// what someone may do.
    pub async fn list_scoped_report(&self) -> Result<ScopedListing, VaultGetError> {
        let result = self.list_scoped().await?;
        Ok(ScopedListing {
            view_len: result.view.len(),
            grants: result.grants as usize,
            grant_tuples: result.grant_tuples.len(),
            credentials: result
                .credentials
                .into_iter()
                .map(scoped_row_from_wire)
                .collect(),
        })
    }

    async fn list_scoped(&self) -> Result<CompleteScopedListResult, VaultGetError> {
        let reply = self.request_scoped_list(true).await?;
        decode_list_scoped_response(&reply.response.map_err(ClientFailure::vault_error)?.body)
    }

    async fn request_scoped_list(
        &self,
        retry_transport: bool,
    ) -> Result<RoutedReply, VaultGetError> {
        self.state.list_reads.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_vec(&ListScopedRequest {
            method: "credential.list_scoped",
            params: ListScopedParams {},
        })
        .map_err(|_| VaultGetError::FailClosed)?;
        self.state
            .call_routed(body, false, retry_transport)
            .await
            .map_err(ClientFailure::vault_error)
    }

    fn may_hide(&self, recognised_at_reply: bool, credential_id: &str) -> bool {
        !recognised_at_reply
            && self
                .good_ids
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains(credential_id)
    }

    /// Fetch a scoped credential using only the caller's principal.
    pub async fn get_scoped(
        &self,
        credential_id: &str,
        min_ttl_ms: u64,
    ) -> Result<VaultCredential, VaultGetError> {
        let body = serde_json::to_vec(&GetScopedRequest {
            method: "credential.get_scoped",
            params: GetScopedParams {
                credential_id: credential_id.to_string(),
                min_ttl_ms: Some(min_ttl_ms),
            },
        })
        .map_err(|_| VaultGetError::FailClosed)?;
        let reply = self
            .state
            .call_routed(body, false, true)
            .await
            .map_err(ClientFailure::credential_read_error)?;
        let credential = reply
            .response
            .map_err(ClientFailure::credential_read_error)
            .and_then(|frame| decode_get_response(&frame.body));
        if matches!(credential, Err(VaultGetError::NotFound))
            && self.may_hide(reply.recognised_at_reply, credential_id)
        {
            Err(VaultGetError::Unreachable)
        } else {
            credential
        }
    }

    /// Read the scoped credential's monotonic record version so callers can detect a newer record.
    pub async fn status_scoped(
        &self,
        credential_id: &str,
    ) -> Result<ScopedCredentialStatus, VaultGetError> {
        let body = encode_status_request(StatusParams::for_credential_id(credential_id))?;
        let frame = self
            .state
            .call(body)
            .await
            .map_err(ClientFailure::vault_error)?;
        decode_scoped_status_response(&frame.body)
    }

    /// Report that the exact scoped record version served was refused upstream.
    pub async fn report_auth_failure_scoped(
        &self,
        credential_id: &str,
        provider_status: u16,
        record_version: u64,
    ) {
        self.send_auth_failure_report(ReportParams::for_credential_id(
            credential_id,
            provider_status,
            record_version,
        ))
        .await;
    }

    async fn send_auth_failure_report(&self, params: ReportParams) {
        let result: Result<(), VaultGetError> = async {
            let body = encode_report_request(params)?;
            let frame = self
                .state
                .call(body)
                .await
                .map_err(ClientFailure::vault_error)?;
            decode_report_response(&frame.body)
        }
        .await;
        if let Err(error) = result {
            eprintln!("{LOG_TAG} warning: vault auth-failure report failed class={error:?}");
        }
    }
}

#[async_trait]
impl CredentialSource for VaultClient {
    async fn copilot_usage(&self, credential_id: &str) -> Result<CopilotUsage, CopilotUsageError> {
        VaultClient::copilot_usage(self, credential_id).await
    }

    fn copilot_usage_unsupported(&self) -> bool {
        self.state.copilot_usage_unsupported.load(Ordering::Relaxed)
    }

    async fn refresh_scoped(&self) -> Option<Result<ScopedSnapshot, VaultGetError>> {
        self.refresh_inventory(false).await.map(rows_from_inventory)
    }

    async fn refresh_scoped_after_sleep(&self) -> Option<Result<ScopedSnapshot, VaultGetError>> {
        self.refresh_inventory(true).await.map(rows_from_inventory)
    }

    async fn refresh_inventory(
        &self,
        after_sleep: bool,
    ) -> Option<Result<ScopedInventory, VaultGetError>> {
        let mut watch = self.watch.lock().await;
        if after_sleep {
            watch.refresh_after_sleep(self).await
        } else {
            watch.refresh(self).await
        }
    }

    async fn scoped_changed(&self) {
        self.state.watch_changed.notified().await;
    }

    async fn list_scoped(&self) -> Result<ScopedSnapshot, VaultGetError> {
        let result = VaultClient::list_scoped(self).await?;
        Ok(snapshot_from_wire(result))
    }

    async fn get_scoped(
        &self,
        credential_id: &str,
        min_ttl_ms: u64,
    ) -> Result<VaultCredential, VaultGetError> {
        VaultClient::get_scoped(self, credential_id, min_ttl_ms).await
    }

    async fn status_scoped(&self, credential_id: &str) -> Result<CredentialStatus, VaultGetError> {
        let status = VaultClient::status_scoped(self, credential_id).await?;
        Ok(CredentialStatus {
            ready: false,
            record_version: status.record_version(),
            stale_pending: None,
        })
    }

    async fn report_auth_failure_scoped(
        &self,
        credential_id: &str,
        provider_status: u16,
        record_version: u64,
    ) {
        VaultClient::report_auth_failure_scoped(
            self,
            credential_id,
            provider_status,
            record_version,
        )
        .await;
    }
}

fn rows_from_inventory(
    inventory: Result<ScopedInventory, VaultGetError>,
) -> Result<ScopedSnapshot, VaultGetError> {
    match inventory? {
        ScopedInventory::Recognised(rows) | ScopedInventory::Unrecognised(Some(rows)) => Ok(rows),
        ScopedInventory::Unrecognised(None) => Err(VaultGetError::NotFound),
    }
}

fn snapshot_from_wire(result: CompleteScopedListResult) -> ScopedSnapshot {
    ScopedSnapshot {
        grants: result.grants,
        rows: result
            .credentials
            .into_iter()
            .map(|row| ScopedRowState {
                same_key: row.same_key,
                incarnation: row.incarnation,
                person_id: row.person_id.and_then(person_id_from_wire),
                credential_id: row.id,
                credential_type: row.kind,
                record_version: row.record_version,
                state: row.state,
                account_id: row.account_id,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Seen live on 23 December 2026: a restart left only one hand-made exact
    /// permission in force, and its one-row list hid every other account.
    #[test]
    fn a_list_without_the_declared_permissions_waits_for_recognition() {
        let tuple = |kind: &str, selector: &str| ScopedGrant {
            selector_kind: Some(kind.to_string()),
            selector: Some(selector.to_string()),
            operation: Some("read".to_string()),
        };
        let by_hand = || vec![tuple("exact", "apikey:example:one")];
        let half = || vec![tuple("category", "llm-provider")];
        let without_media = || {
            vec![
                tuple("category", "llm-provider"),
                tuple("category", "browser-session"),
            ]
        };
        let all = || {
            let mut tuples = by_hand();
            tuples.extend(DECLARED_CATEGORIES.map(|category| tuple("category", category)));
            tuples
        };
        let start = Instant::now();
        let just_before = start + RECOGNITION_GRACE - Duration::from_millis(1);

        let mut recognised = Recognition::default();
        assert!(!recognised.admits(&by_hand(), start, 1, false));
        assert!(!recognised.admits(&half(), just_before, 1, false));
        assert!(
            !recognised.admits(&without_media(), just_before, 1, false),
            "a list without media-provider must not publish vault lanes before recognition"
        );
        assert!(recognised.admits(&all(), just_before, 1, false));
        // A later short list may have come from a newly judged connection.
        assert!(!recognised.admits(&by_hand(), just_before, 1, false));

        let after_grace = start + RECOGNITION_GRACE;
        assert!(!recognised.admits(&by_hand(), after_grace, 1, false));
        assert!(recognised.admits(&half(), after_grace, 1, false));
    }

    /// A refused identity claim is its own outcome, not an unknown route code.
    ///
    /// The vault's maintainer measured this against the live daemon: a wrong nonce
    /// is answered with an error frame and NO ROUTE, rather than being silently
    /// downgraded to `Direct`. Good on their side, and it creates a failure mode
    /// here that did not exist before the claim did -- a stale nonce refuses every
    /// `route.open` and takes every vault lane dark at once.
    ///
    /// Without this arm the code lands in the unknown-code default, which is
    /// transient, so it would retry the same doomed claim forever while the lanes
    /// serve stale and nothing names the cause. An operator would go looking at
    /// credentials and grants, and find both in order.
    #[test]
    fn a_refused_identity_claim_is_distinguished_from_an_unknown_route_code() {
        assert_eq!(
            classify("bad_consumer_identity"),
            ClientFailure::IdentityRefused,
            "the one route refusal with a remedy must be told apart from those without"
        );

        // NOT VACUOUS: an unrecognised code still reaches the default, so this
        // cannot pass by classifying everything as an identity refusal.
        assert_eq!(
            classify("some_code_this_client_has_never_read"),
            ClientFailure::UnknownRouteCode
        );

        // And it stays transient at the boundary: reaching a caller means the
        // reopen without the claim ALSO failed, which is a route problem and must
        // not degrade a healthy cached window.
        assert_eq!(
            ClientFailure::IdentityRefused.vault_error(),
            VaultGetError::Transient
        );
    }

    /// Our `consumer_identity` field names match the ones the daemon stamps from.
    ///
    /// THE JOIN IS A STRING AND IT FAILS QUIETLY. `route.open` is deliberately NOT
    /// `deny_unknown_fields` on the daemon side -- refusing unknown keys would
    /// break every client the moment they add a field -- so a misspelling here
    /// parses to `None` and the daemon stamps `Direct`. Capability-wise that is the
    /// safe direction; diagnostically it is the worst one, because the module keeps
    /// working for everything handle-addressed and fails only on scoped ops, with
    /// `NotFound` -- the same answer as "the vault has nothing for you".
    ///
    /// Not hypothetical: it is what this host did before the field existed, and it
    /// took reading the daemon's source to tell the two apart.
    #[test]
    fn consumer_identity_fields_match_the_daemons_wire_names() {
        let identity = consumer_identity_from(
            |key| (key == "SUBC_MODULE_ID").then(|| "insula".to_string()),
            Some("nonce-value"),
        )
        .expect("a supervised environment yields an identity");

        assert_eq!(
            identity["module_id"], "insula",
            "route.open must emit module_id"
        );
        assert_eq!(
            identity["launch_nonce"], "nonce-value",
            "route.open must emit launch_nonce"
        );

        let mut keys: Vec<&str> = identity
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec!["launch_nonce", "module_id"],
            "a renamed or extra key demotes every scoped call to Direct, silently"
        );
    }

    /// Unsupervised means NO identity, never a fabricated one.
    ///
    /// Running this binary by hand is exactly when `Direct` is the honest answer.
    /// A made-up nonce would be refused as `bad_consumer_identity`, turning "I am
    /// not supervised" into "I tried to forge an identity" -- a worse error about a
    /// different thing.
    #[test]
    fn an_unsupervised_process_presents_no_identity() {
        assert!(consumer_identity_from(|_| None, None).is_none());

        // A HALF-SET ENVIRONMENT IS ALSO NO IDENTITY. A module id without a nonce
        // cannot be validated, so presenting it earns a refusal rather than being
        // ignored -- and this arm is the one a `?` on only the first lookup would
        // miss.
        assert!(consumer_identity_from(
            |key| (key == "SUBC_MODULE_ID").then(|| "insula".to_string()),
            None,
        )
        .is_none());
        assert!(consumer_identity_from(|_| None, Some("nonce")).is_none());

        // An empty value is absence, not a value: the supervisor sets both, so a
        // blank one means something upstream went wrong and forging past it would
        // hide that.
        assert!(consumer_identity_from(|_| Some(String::new()), Some("")).is_none());
        // Each blank on its own, so a filter dropped from either half reddens.
        assert!(consumer_identity_from(|_| Some("insula".to_string()), Some("")).is_none());
        assert!(consumer_identity_from(|_| Some(String::new()), Some("nonce")).is_none());
    }

    fn classify(code: &str) -> ClientFailure {
        classify_error_frame(
            format!(r#"{{"code":"{code}"}}"#).as_bytes(),
            &AtomicU64::new(0),
        )
    }

    /// The production classifier as the credential route calls it, with a fresh
    /// absence flag and warnings printed. The classification tests only read the
    /// returned failure and the warming counter, so they need nothing else.
    fn classify_error_frame(body: &[u8], warming_retries: &AtomicU64) -> ClientFailure {
        super::classify_error_frame(
            body,
            &RouteErrorSink {
                target_module: CREDENTIALS_MODULE_ID,
                warming_retries,
                absence_logged: &AtomicBool::new(false),
                warn: &|line| eprintln!("{line}"),
            },
        )
    }

    fn warnings(state: &ClientState) -> Vec<String> {
        state
            .warnings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// A refused bus route names `ckbus`, not the credential vault.
    ///
    /// The bus route reuses the vault's client state with a different target
    /// module. When the warning printed a fixed id, a host without a bus logged
    /// `module id "claustrum"` on every retry while the vault was registered and
    /// serving, which sends a reader to the one module that is fine.
    #[tokio::test]
    async fn a_refused_bus_route_names_ckbus() {
        let bus = BusRoute::new(PathBuf::from("/nonexistent/subc-connection.json"), None);
        bus.state.classify_error_frame(
            format!(
                r#"{{"code":"{}"}}"#,
                subc_protocol::error_codes::UNKNOWN_MODULE
            )
            .as_bytes(),
        );
        bus.state
            .classify_error_frame(br#"{"code":"unknown_channel"}"#);
        let logged = warnings(&bus.state);
        assert_eq!(logged.len(), 2, "one warning per refusal kind: {logged:?}");
        for line in &logged {
            assert!(
                line.contains(r#"module id "ckbus""#) && !line.contains(CREDENTIALS_MODULE_ID),
                "a bus route refusal must name ckbus, not the vault: {line}"
            );
        }
    }

    /// The credential route still names its own module, so the bus fix did not
    /// just swap one fixed id for another.
    #[test]
    fn a_refused_vault_route_names_claustrum() {
        let vault = ClientState::new(PathBuf::from("/nonexistent/subc-connection.json"));
        vault.classify_error_frame(
            format!(
                r#"{{"code":"{}"}}"#,
                subc_protocol::error_codes::UNKNOWN_MODULE
            )
            .as_bytes(),
        );
        let logged = warnings(&vault);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(
            logged[0].contains(&format!("module id {CREDENTIALS_MODULE_ID:?}")),
            "a vault route refusal must name the vault's module id: {}",
            logged[0]
        );
    }

    fn error_reply(request: &Frame, code: &str) -> Frame {
        Frame::build(
            FrameType::Error,
            Flags::new(false, Priority::Passive, false),
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            serde_json::to_vec(&subc_protocol::ErrorBody::new(code, "no such module")).unwrap(),
        )
        .unwrap()
    }

    /// A module that stays absent is logged once per change of state, not once
    /// per retry.
    ///
    /// The daemon refuses three route opens, then opens one and answers a call
    /// on it, then refuses a call on that route and the reopen that follows.
    /// That is absent, present, absent: two warnings. Logging every refusal
    /// printed the same line every five minutes for the life of a host that
    /// never runs the module.
    #[tokio::test]
    async fn an_absent_module_is_logged_once_per_absence() {
        use subc_protocol::error_codes::UNKNOWN_MODULE;
        let (listener, path, key, daemon_id, _dir) = loopback_listener("absent-once").await;
        let server = tokio::spawn(async move {
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            for _ in 0..3 {
                let open = read_frame(&mut stream).await.unwrap().unwrap();
                assert_eq!(open.header.channel, 0, "expected route.open");
                write_frame(&mut stream, &error_reply(&open, UNKNOWN_MODULE))
                    .await
                    .unwrap();
            }
            reply_route(&mut stream, 4, 5).await;
            let call = read_frame(&mut stream).await.unwrap().unwrap();
            let answer = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                call.header.channel,
                call.header.epoch,
                call.header.corr,
                br#"{"result":{"error":{"class":"permanent","code":"not_found"}}}"#.to_vec(),
            )
            .unwrap();
            write_frame(&mut stream, &answer).await.unwrap();
            let call = read_frame(&mut stream).await.unwrap().unwrap();
            assert_ne!(call.header.channel, 0, "expected a call on the open route");
            write_frame(&mut stream, &error_reply(&call, UNKNOWN_MODULE))
                .await
                .unwrap();
            let open = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(open.header.channel, 0, "expected route.open");
            write_frame(&mut stream, &error_reply(&open, UNKNOWN_MODULE))
                .await
                .unwrap();
        });
        let client = VaultClient::with_timeout(&path, Duration::from_secs(2));

        for _ in 0..3 {
            assert_eq!(
                CredentialSource::list_scoped(&client).await.unwrap_err(),
                VaultGetError::Unavailable
            );
        }
        assert_eq!(
            warnings(&client.state).len(),
            1,
            "repeated refusals of an absent module must log once: {:?}",
            warnings(&client.state)
        );
        assert_eq!(
            CredentialSource::list_scoped(&client).await.unwrap_err(),
            VaultGetError::NotFound,
            "the module answered on an open route"
        );
        for _ in 0..2 {
            assert_eq!(
                CredentialSource::list_scoped(&client).await.unwrap_err(),
                VaultGetError::Unavailable
            );
        }
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("stub server did not finish")
            .unwrap();
        let logged = warnings(&client.state);
        assert_eq!(
            logged.len(),
            2,
            "a module that returns and goes missing again must log again: {logged:?}"
        );
        assert!(logged.iter().all(|line| line.contains(r#""claustrum""#)));
    }

    /// A daemon restart must not cost a vault lane a non-transient backoff.
    ///
    /// On restart the lanes race the vault module's own registration, and the
    /// first to fire can lose by a millisecond. The daemon answers
    /// `module_warming` -- "it exists, it is mid-handshake, come back" -- which
    /// this classifier did not recognise, so it fell through to fail-closed and
    /// became `FetchError::Decode`: 300 seconds before the lane was asked again,
    /// published as `decode_failed`, which accuses the vault of sending an
    /// unparseable payload. Measured at 10 consecutive samples over 5 minutes on
    /// the `claude` lane, insula#14.
    ///
    /// Asserted through `vault_error()` rather than on the ClientFailure variant,
    /// because the variant is not what costs the 300s -- the mapping onto
    /// `Transient` is, and a refactor that renamed the variant while changing
    /// that mapping would keep a variant-level assertion green.
    #[test]
    fn a_warming_module_is_retried_rather_than_failed_closed() {
        assert_eq!(
            classify(subc_protocol::error_codes::MODULE_WARMING).vault_error(),
            VaultGetError::Transient,
            "a warming target is the textbook retry-next-tick case; failing closed \
             converts routine startup ordering into a 300s per-lane outage"
        );
    }

    /// The warming retry is COUNTED, so a silent recovery is distinguishable from
    /// a path that never ran.
    ///
    /// Without this the fix above has no observable at all: the lane retries on
    /// the next tick and succeeds, leaving "it worked" and "the arm was never
    /// entered" as the same nothing. The filer of insula#14 watched five daemon
    /// restarts trying to witness it from outside and could not separate a clean
    /// miss from a silent hit, which is what a counter is for.
    ///
    /// The must-not-fire half is the load-bearing one. A counter that also ticks
    /// on unrelated route errors would rise on a healthy host, and a number that
    /// is never zero when nothing is wrong stops being read within a week --
    /// taking the real signal with it.
    #[test]
    fn a_warming_retry_is_counted_and_nothing_else_is() {
        let warming = AtomicU64::new(0);
        for code in [
            subc_protocol::error_codes::MODULE_WARMING,
            subc_protocol::error_codes::MODULE_RELOADING,
        ] {
            classify_error_frame(format!(r#"{{"code":"{code}"}}"#).as_bytes(), &warming);
        }
        assert_eq!(
            warming.load(Ordering::Relaxed),
            2,
            "both warming spellings must count, or a restart reads as no race"
        );

        // Every other route condition this client classifies. None is a warming
        // retry, and counting one would put the metric permanently above zero.
        let quiet = AtomicU64::new(0);
        for code in [
            "unknown_channel",
            subc_protocol::error_codes::UNKNOWN_MODULE,
            subc_protocol::error_codes::MODULE_REMOVED,
            subc_protocol::error_codes::TARGET_UNAVAILABLE,
            subc_protocol::error_codes::MODULE_TIMEOUT,
            "backend_error",
            "a_code_this_client_has_never_been_taught",
        ] {
            classify_error_frame(format!(r#"{{"code":"{code}"}}"#).as_bytes(), &quiet);
        }
        assert_eq!(
            quiet.load(Ordering::Relaxed),
            0,
            "only a warming refusal may move this counter"
        );
    }

    /// An unrecognised route-layer reply is retried, not treated as a bad credential.
    ///
    /// The vault states its verdict in `class`. A frame carrying a code and no
    /// class is the ROUTE speaking, and no route condition is evidence that a
    /// credential is bad -- so failing closed on one spends 300 seconds and
    /// replaces a healthy cached window with `decode_failed`, accusing the vault
    /// of sending an unparseable payload, on the strength of a code this client
    /// has merely not read yet.
    ///
    /// That is `module_warming` exactly (insula#14), and naming that one code did
    /// not fix the class: the exhaustiveness test above cannot see a seventh code
    /// added upstream, so the next one lands here. This is the vault's own
    /// TypeScript client's default, reached independently from the other side of
    /// the wire.
    ///
    /// A frame this client cannot READ at all is still fail-closed -- that is a
    /// different claim, and `ClientFailure::Protocol` keeps it.
    /// A route that could not be OPENED costs a tick, not a credential.
    ///
    /// This is the arm that fired on a real host. Opening a route is what happens
    /// at PROCESS START, and `open_route` failing to read `route_channel` out of a
    /// reply used to map to `FailClosed` -- which reaches enumeration as a failure,
    /// and a failed enumeration on a cold process has no previous snapshot to
    /// retain. Every vault-backed lane then enumerates nothing: the ones with a
    /// local lane quietly fall back to it, and the ones under vault-only custody go
    /// dark. Five labelled accounts became one unlabelled row that way.
    ///
    /// The paired assertion below is the one that keeps this honest. Widening
    /// `Protocol` itself would also have fixed the outage and would have spent a
    /// real distinction doing it: a reply this client cannot READ is a peer sending
    /// something untrustworthy, while a route that will not open is nobody having
    /// spoken yet. Both directions are asserted here because each survives the
    /// other's mutation.
    #[test]
    fn a_route_that_will_not_open_is_transient_while_an_unreadable_reply_is_not() {
        assert_eq!(
            ClientFailure::RouteSetup.vault_error(),
            VaultGetError::Transient,
            "a route that could not be opened must cost one tick: the vault has not \
             been reached, so it has said nothing about any credential"
        );

        assert_eq!(
            ClientFailure::Protocol.vault_error(),
            VaultGetError::FailClosed,
            "a reply that arrived and could not be read is a different claim, and \
             must still refuse to trust the peer"
        );
    }

    /// Only a vault that couldn't be read is asked again within seconds. What it
    /// answered about the credential, also "not right now", keeps its own wait.
    #[test]
    fn a_credential_read_tells_no_answer_from_the_vaults_own_answer() {
        for unread in [
            ClientFailure::Transport,
            ClientFailure::RouteGone,
            ClientFailure::RouteSetup,
            ClientFailure::UnknownRouteCode,
        ] {
            assert_eq!(
                unread.credential_read_error(),
                VaultGetError::Unreachable,
                "{unread:?}"
            );
        }
        for answer in [
            VaultGetError::Transient,
            VaultGetError::AuthRequired,
            VaultGetError::Corrupt,
        ] {
            assert_eq!(
                ClientFailure::Classified(answer).credential_read_error(),
                answer
            );
        }
        assert_eq!(
            ClientFailure::ModuleAbsent.credential_read_error(),
            VaultGetError::Unavailable
        );
        assert_eq!(
            ClientFailure::Protocol.credential_read_error(),
            VaultGetError::FailClosed
        );
    }

    #[test]
    fn an_unrecognised_route_code_is_retried_rather_than_blamed_on_the_credential() {
        assert_eq!(
            classify("a_code_the_daemon_grew_last_week").vault_error(),
            VaultGetError::Transient,
            "a route-layer code we have not been taught must cost one tick, not an outage"
        );

        // The other half, and the reason this is a new variant rather than a
        // widened `Protocol`: an unreadable body is not a route condition, and
        // must still refuse to trust the reply.
        assert_eq!(
            classify_error_frame(b"not json at all", &AtomicU64::new(0)).vault_error(),
            VaultGetError::FailClosed,
            "a reply this client cannot read is a different claim from one it can \
             read and does not recognise"
        );
    }

    /// Every control error code the protocol crate exports is classified here.
    ///
    /// THE FALLTHROUGH IS SILENT AND EXPENSIVE: an unrecognised code lands on
    /// fail-closed, which is non-transient, so a code this match has not been
    /// taught costs a lane 300 seconds and publishes `decode_failed` -- a cause
    /// that sends a reader to this repository looking for a parse bug. That is
    /// exactly how `module_warming` cost five minutes per daemon restart while
    /// every surface here read as a vault problem.
    ///
    /// WHAT THIS TEST CANNOT DO, stated because the gap is why the fallthrough's
    /// own behaviour had to change: Rust has no reflection over a module's
    /// constants, so this list is written by hand and pins the six that exist
    /// today. A SEVENTH CODE ADDED UPSTREAM STILL REACHES THE FALLTHROUGH and
    /// this test still passes. The mitigations are both there rather than here --
    /// the fallthrough retries instead of failing closed, so an unknown code
    /// costs one tick rather than an outage, and it logs the code, so the next
    /// one is a single line rather than a reconstruction from the daemon journal.
    #[test]
    fn every_exported_control_error_code_has_an_arm() {
        use subc_protocol::error_codes as codes;
        let exported = [
            codes::UNKNOWN_MODULE,
            codes::MODULE_REMOVED,
            codes::MODULE_RELOADING,
            codes::MODULE_WARMING,
            codes::TARGET_UNAVAILABLE,
            codes::MODULE_TIMEOUT,
        ];

        let unclassified: Vec<&str> = exported
            .iter()
            .copied()
            .filter(|code| classify(code) == ClientFailure::UnknownRouteCode)
            .collect();

        assert!(
            unclassified.is_empty(),
            "these daemon error codes reach the fallthrough rather than a named arm, \
             so this client is guessing at their retry policy: {unclassified:?}"
        );

        // ck-bus's documented transient issuance refusals are named too, so a
        // bus outage reads as one in the log, not as an unknown daemon code.
        for code in [
            "ckbus_census_unavailable",
            "ckbus_not_ready",
            "ckbus_spawn_snapshot_unavailable",
            "ckbus_signing_failed",
        ] {
            assert_eq!(
                classify(code),
                ClientFailure::Transport,
                "ck-bus refusal {code} must be a transient transport failure"
            );
        }

        // THE CONTROL, and it is what keeps the filter above from being vacuous.
        // The filter looks for codes landing on `UnknownRouteCode`; if the
        // fallthrough ever stopped producing that variant, every code would pass
        // trivially and this test would certify a classifier that classifies
        // nothing. This pins the fallthrough it measures against.
        assert_eq!(
            classify("a_code_no_daemon_sends"),
            ClientFailure::UnknownRouteCode,
            "an unrecognised code must reach the fallthrough for the filter above to mean anything"
        );
    }

    /// The private directory a loopback test's connection file lives in,
    /// removed with everything in it when the test drops this guard.
    ///
    /// Kept when the dropping thread is panicking, so a failed test's
    /// connection file stays behind for inspection. This mirrors the scratch
    /// guard in quota-core's unit tests, which this crate cannot reach because
    /// test-only code is not exported across crates.
    pub(super) struct LoopbackDir(PathBuf);

    impl Drop for LoopbackDir {
        fn drop(&mut self) {
            if std::thread::panicking() {
                eprintln!(
                    "keeping connection-file directory of a failed test: {}",
                    self.0.display()
                );
                return;
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Returns the listener, the connection file pointing at it, its key and
    /// daemon id, and the guard that removes the file's directory. Bind the
    /// guard to a named variable (`_dir`, not `_`) so it lives until the test
    /// ends; `_` would drop it, and remove the file, immediately.
    pub(super) async fn loopback_listener(
        label: &str,
    ) -> (TcpListener, PathBuf, Vec<u8>, [u8; 16], LoopbackDir) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let key = vec![0x5a; 32];
        let daemon_id = [0x31; 16];
        // A PRIVATE DIRECTORY, NOT THE SHARED TEMP ROOT.
        //
        // `connection_file::write_atomic` sweeps its parent directory for stale
        // temps on every write, so writing one small file costs O(entries in that
        // directory). Pointed at the shared temp root that is O(everything every
        // process on this host has ever left there) -- 3,829 entries when this was
        // measured, and these three tests went from milliseconds to not finishing.
        //
        // Measured, not inferred: `sample` on the hung binary parked every frame in
        // `__getdirentries64` under `sweep_stale_temps -> fs::read_dir`, nowhere
        // near the client logic the tests exist to exercise.
        //
        // A private directory also lets the sweep do its job: it can only contain
        // this test's own leftovers, which is the population it was written for.
        let dir = std::env::temp_dir().join(format!(
            "ck-quota-vault-client-{}-{}",
            std::process::id(),
            NEXT_LOOPBACK_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("private connection-file dir");
        let path = dir.join(format!("{label}.json"));
        let dir = LoopbackDir(dir);
        connection_file::write_atomic(
            &path,
            &connection_file::ConnectionInfo {
                schema: connection_file::SCHEMA_VERSION,
                wire_version: Some(subc_protocol::PROTOCOL_VERSION),
                endpoints: vec![connection_file::Endpoint {
                    host: std::net::Ipv4Addr::LOCALHOST.to_string(),
                    port: listener.local_addr().unwrap().port(),
                }],
                key: key.clone(),
                daemon_id,
                pid: std::process::id(),
                daemon_ver: "vault-loopback-test".to_string(),
            },
        )
        .unwrap();
        (listener, path, key, daemon_id, dir)
    }

    static NEXT_LOOPBACK_ID: AtomicU64 = AtomicU64::new(0);

    pub(super) async fn accept_authenticated(
        listener: &TcpListener,
        key: &[u8],
        daemon_id: &[u8; 16],
    ) -> TcpStream {
        let (mut stream, _) = listener.accept().await.unwrap();
        subc_transport::authenticate_server(
            &mut stream,
            key,
            daemon_id,
            "vault-loopback-test",
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        stream
    }

    pub(super) async fn reply_route(stream: &mut TcpStream, channel: u16, epoch: u32) {
        let request = read_frame(stream).await.unwrap().unwrap();
        send_route_reply(stream, &request, channel, epoch).await;
    }

    async fn send_route_reply(stream: &mut TcpStream, request: &Frame, channel: u16, epoch: u32) {
        assert_eq!(request.header.ty, FrameType::Request);
        assert_eq!(request.header.channel, 0);
        let response = Frame::build(
            FrameType::Response,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            request.header.corr,
            serde_json::to_vec(&serde_json::json!({
                "route_channel": channel,
                "route_epoch": epoch
            }))
            .unwrap(),
        )
        .unwrap();
        write_frame(stream, &response).await.unwrap();
    }

    #[tokio::test]
    async fn claim_bound_vault_and_bus_present_fresh_claims_before_route_open() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("claim-routes").await;
        let (writer, mut outgoing) = mpsc::channel(4);
        let claims = ClaimMinter::new(&writer);
        let vault = VaultClient::new_with_claims(path.clone(), Some(claims.clone()));
        let bus = BusRoute::new(path, Some(claims.clone()));
        let server = async {
            for (target, token) in [
                (CREDENTIALS_MODULE_ID, "vault-claim"),
                ("ckbus", "bus-claim"),
                ("ckbus", "bus-reconnect-claim"),
            ] {
                let mint = outgoing.recv().await.unwrap();
                assert_eq!(mint.header.ty, FrameType::Request);
                assert_eq!((mint.header.channel, mint.header.epoch), (0, 0));
                assert_eq!(
                    serde_json::from_slice::<Value>(&mint.body).unwrap(),
                    serde_json::json!({"op":"claim.mint", "purpose":"self"})
                );
                claims.dispatch(claim_test_frame(
                    FrameType::Response,
                    mint.header.corr,
                    serde_json::json!({"op":"claim.mint", "claim":token, "expires_at_ms":0}),
                ));
                let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
                let present = read_frame(&mut stream).await.unwrap().unwrap();
                assert_eq!(present.header.ty, FrameType::Request);
                assert_eq!((present.header.channel, present.header.epoch), (0, 0));
                assert_eq!(
                    serde_json::from_slice::<Value>(&present.body).unwrap(),
                    serde_json::json!({"op":"claim.present", "claim":token}),
                    "the first frame after authentication must present this connection's claim"
                );
                write_frame(
                    &mut stream,
                    &claim_test_frame(
                        FrameType::Response,
                        present.header.corr,
                        serde_json::json!({"op":"claim.present"}),
                    ),
                )
                .await
                .unwrap();
                let request = read_frame(&mut stream).await.unwrap().unwrap();
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(body["op"], "route.open");
                assert_eq!(body["target"]["module_id"], target);
                assert!(body.get("consumer_identity").is_none());
                send_route_reply(&mut stream, &request, 7, 3).await;
            }
        };
        let clients = async {
            for state in [&vault.state, &bus.state, &bus.state] {
                let connection = state.connection().await.unwrap();
                state.route(&connection).await.unwrap();
                state.invalidate_connection(connection.generation).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, clients)
        })
        .await
        .expect("claim mint, presentation and route open must finish");
    }

    #[tokio::test]
    async fn legacy_route_open_is_first_and_carries_launch_identity() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("legacy-route").await;
        let state = Arc::new(ClientState::new(path));
        let server = async {
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["op"], "route.open");
            assert_eq!(
                body["consumer_identity"],
                serde_json::json!({"module_id":"insula", "launch_nonce":"fixture-nonce"})
            );
            send_route_reply(&mut stream, &request, 7, 3).await;
        };
        let client = async {
            let connection = state.connection().await.unwrap();
            let identity = consumer_identity_from(|_| Some("insula".into()), Some("fixture-nonce"));
            state
                .open_route_inner(&connection, 1, identity)
                .await
                .unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, client)
        })
        .await
        .expect("legacy route open must finish without a claim");
    }

    #[tokio::test]
    async fn refused_claim_presentation_closes_without_opening_a_direct_route() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("refused-claim").await;
        let (writer, mut outgoing) = mpsc::channel(1);
        let claims = ClaimMinter::new(&writer);
        let client = VaultClient::new_with_claims(path, Some(claims.clone()));
        let server = async {
            let mint = outgoing.recv().await.unwrap();
            claims.dispatch(claim_test_frame(
                FrameType::Response,
                mint.header.corr,
                serde_json::json!({"op":"claim.mint", "claim":"refused-claim", "expires_at_ms":0}),
            ));
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            let present = read_frame(&mut stream).await.unwrap().unwrap();
            write_frame(
                &mut stream,
                &claim_test_frame(
                    FrameType::Error,
                    present.header.corr,
                    serde_json::json!({"code":"claim_invalid", "message":"claim refused"}),
                ),
            )
            .await
            .unwrap();
            assert!(read_frame(&mut stream).await.unwrap().is_none());
        };
        let call = async {
            let error = client.state.call(Vec::new()).await.unwrap_err();
            assert_eq!(error, ClientFailure::Transport);
            assert_eq!(error.vault_error(), VaultGetError::Transient);
        };
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(server, call) })
            .await
            .expect("refusal must close the socket without further requests");
    }

    fn claim_test_frame(ty: FrameType, corr: u64, body: Value) -> Frame {
        Frame::build(
            ty,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            corr,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap()
    }

    fn get_success(request: &Frame, payload: &[u8]) -> Frame {
        Frame::build(
            FrameType::Response,
            Flags::new(false, Priority::Interactive, false),
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            serde_json::to_vec(&serde_json::json!({
                "result": {
                    "payload": payload,
                    "record_version": 1,
                    "account_id": "loopback-account"
                }
            }))
            .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn bus_subc_transport_outlives_a_nonce_callback_runtime() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("bus-runtime").await;
        let server = tokio::spawn(async move {
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            reply_route(&mut stream, 7, 3).await;
            for _ in 0..2 {
                let request = read_frame(&mut stream)
                    .await
                    .unwrap()
                    .expect("subc connection must survive NATS runtime shutdown");
                write_frame(&mut stream, &get_success(&request, b"fixture"))
                    .await
                    .unwrap();
            }
        });
        // Identity negotiation is covered separately. This fixture isolates the
        // lifetime of the shared TCP dispatcher after its first nonce callback.
        let route = Arc::new(BusRoute {
            state: Arc::new(ClientState::new(path)),
            runtime: tokio::runtime::Handle::current(),
        });
        let nonce_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let callback_route = Arc::clone(&route);
        let first = nonce_runtime.spawn(async move {
            callback_route
                .call("ckbus.nonce_sign", serde_json::json!({}))
                .await
        });
        tokio::time::timeout(Duration::from_secs(3), first)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        nonce_runtime.shutdown_background();
        tokio::time::timeout(
            Duration::from_secs(3),
            route.call("ckbus.nonce_sign", serde_json::json!({})),
        )
        .await
        .unwrap()
        .expect("renewing NATS must not destroy the subc dispatcher");
        assert_eq!(route.state.connections_established(), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn get_scoped_serializes_the_120_second_floor() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("get-scoped-floor").await;
        let server = tokio::spawn(async move {
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            reply_route(&mut stream, 7, 3).await;
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(
                body,
                serde_json::json!({
                    "method": "credential.get_scoped",
                    "params": {
                        "credential_id": "oauth:anthropic:umutaday",
                        "min_ttl_ms": 120_000
                    }
                }),
                "the scoped fetch must carry the caller's floor and no capability"
            );
            let response = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                request.header.channel,
                request.header.epoch,
                request.header.corr,
                include_bytes!("../tests/fixtures/credential_get_scoped_success.json").to_vec(),
            )
            .unwrap();
            write_frame(&mut stream, &response).await.unwrap();
        });
        let client = VaultClient::new(&path);

        let credential = client
            .get_scoped("oauth:anthropic:umutaday", 120_000)
            .await
            .expect("the published get_scoped reply decodes");
        assert_eq!(credential.payload, b"vault-token");
        assert_eq!(credential.record_version, 41);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn scoped_status_and_report_use_only_the_credential_id() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("scoped-addresses").await;
        let server = tokio::spawn(async move {
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            reply_route(&mut stream, 7, 3).await;

            let status_request = read_frame(&mut stream).await.unwrap().unwrap();
            let status_body: Value = serde_json::from_slice(&status_request.body).unwrap();
            assert_eq!(
                status_body,
                serde_json::json!({
                    "method": "credential.status",
                    "params": {
                        "handle": null,
                        "credential_id": "apikey:deepseek"
                    }
                })
            );
            let status_response = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                status_request.header.channel,
                status_request.header.epoch,
                status_request.header.corr,
                include_bytes!("../tests/fixtures/credential_status_metadata_ready.json").to_vec(),
            )
            .unwrap();
            write_frame(&mut stream, &status_response).await.unwrap();

            let report_request = read_frame(&mut stream).await.unwrap().unwrap();
            let report_body: Value = serde_json::from_slice(&report_request.body).unwrap();
            assert_eq!(
                report_body,
                serde_json::json!({
                    "method": "credential.report_auth_failure",
                    "params": {
                        "handle": null,
                        "credential_id": "apikey:deepseek",
                        "provider_status": 401,
                        "record_version": 41
                    }
                })
            );
            let report_response = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                report_request.header.channel,
                report_request.header.epoch,
                report_request.header.corr,
                include_bytes!("../tests/fixtures/credential_report_success.json").to_vec(),
            )
            .unwrap();
            write_frame(&mut stream, &report_response).await.unwrap();
        });
        let client = VaultClient::new(&path);

        let status = client
            .status_scoped("apikey:deepseek")
            .await
            .expect("the published status response decodes");
        assert_eq!(status.record_version(), Some(41));
        client
            .report_auth_failure_scoped("apikey:deepseek", 401, 41)
            .await;
        server.await.unwrap();
    }

    #[test]
    fn class_mapping_is_exhaustive_and_unknown_fails_closed() {
        let map = |class| read_error_to_outcome(class, None);
        assert_eq!(map("transient"), VaultGetError::Transient);
        assert_eq!(map("auth_required"), VaultGetError::AuthRequired);
        assert_eq!(map("permanent"), VaultGetError::Permanent);
        assert_eq!(map("context_overflow"), VaultGetError::FailClosed);
        assert_eq!(map("future_class"), VaultGetError::FailClosed);
    }

    /// A quarantined record is told apart from one that never existed.
    ///
    /// Both are permanent, so retry behaviour is identical and the class alone
    /// cannot separate them -- but the operator's next step is opposite: an
    /// absent credential is created by logging in, while a corrupt one already
    /// exists and something damaged it. The vault sends a finer-grained code
    /// beside the class, and reading only the class discards exactly that.
    /// A transient class keeps its class whatever code rides with it.
    ///
    /// `not_found` is the one code a caller may ACT on rather than merely
    /// report -- a handle naming a removed credential is a handle to stop
    /// configuring. That is safe only because the vault emits it on a clean
    /// zero-row lookup, while a store it cannot read maps to a transient class
    /// instead. Matching the code alone would discard that guarantee and let a
    /// future producer arm turn an outage into a reap.
    #[test]
    fn a_transient_class_is_never_read_as_a_missing_credential() {
        assert_eq!(
            read_error_to_outcome("transient", Some("not_found")),
            VaultGetError::Transient,
            "a transient answer must not be read as a permanently missing credential"
        );
        assert_eq!(
            read_error_to_outcome("auth_required", Some("not_found")),
            VaultGetError::AuthRequired
        );
    }

    /// The whole refusal of a vault that waits for its password, as it answers a
    /// listing. It is retried as before, and it says that it's locked.
    #[test]
    fn a_locked_vault_is_told_from_one_that_is_only_busy() {
        let locked = br#"{"result":{"error":{"code":"vault_locked","class":"transient"}}}"#;
        assert_eq!(
            decode_list_scoped_inner(locked).unwrap_err(),
            VaultGetError::Locked
        );
        assert_eq!(
            quota_core::refresh::classify(
                &quota_core::provider::FetchAttempt::unverified_vault_failure(
                    VaultGetError::Locked
                )
                .usage
                .unwrap_err()
            ),
            quota_core::refresh::FetchClass::Transient,
        );
    }

    #[test]
    fn a_quarantined_record_is_not_reported_as_an_absent_one() {
        assert_eq!(
            read_error_to_outcome("permanent", Some("corrupt")),
            VaultGetError::Corrupt
        );
        assert_eq!(
            read_error_to_outcome("permanent", Some("not_found")),
            VaultGetError::NotFound
        );

        // Retry behaviour is unchanged: the code refines the description only,
        // and both remain non-transient.
        for outcome in [VaultGetError::Corrupt, VaultGetError::NotFound] {
            assert_eq!(
                quota_core::refresh::classify(
                    &quota_core::provider::FetchAttempt::unverified_vault_failure(outcome)
                        .usage
                        .unwrap_err()
                ),
                quota_core::refresh::FetchClass::NonTransient,
            );
        }

        // An unrecognised code falls back to the class rather than to a wrong
        // outcome, so a vault adding one cannot change how this module behaves.
        assert_eq!(
            read_error_to_outcome("permanent", Some("a_code_from_a_newer_vault")),
            VaultGetError::Permanent
        );
        // And the code is only consulted for the class it belongs to.
        assert_eq!(
            read_error_to_outcome("transient", Some("corrupt")),
            VaultGetError::Transient
        );
        assert_eq!(
            read_error_to_outcome("permanent", Some("vault_locked")),
            VaultGetError::Permanent
        );
    }

    /// The code is read from the wire, not just from the mapping function.
    ///
    /// The decode and the mapping are separate steps, so a mapping that handles
    /// the code correctly still reports the wrong outcome if the decoder drops
    /// the field before it gets there.
    #[test]
    fn a_quarantined_record_survives_the_decode() {
        let body = serde_json::json!({
            "result": { "error": { "class": "permanent", "code": "corrupt" } }
        });
        assert!(matches!(
            decode_get_response(&serde_json::to_vec(&body).unwrap()),
            Err(VaultGetError::Corrupt)
        ));

        // The pair a caller may ACT on, asserted through the real body rather
        // than by calling the classifier with two strings. This is the shape a
        // dead handle produces -- one naming a credential the vault no longer
        // holds -- and the class half is what makes it safe to act on, since a
        // vault that cannot read its store answers transient instead. Testing
        // the classifier alone leaves the extraction untested, so a decoder that
        // stopped reading either field would keep every classifier test green.
        let body = serde_json::json!({
            "result": { "error": { "class": "permanent", "code": "not_found" } }
        });
        assert_eq!(
            decode_get_response(&serde_json::to_vec(&body).unwrap()),
            Err(VaultGetError::NotFound)
        );

        // Not vacuous: the same shape without the code still decodes, as the
        // plain permanent outcome.
        let body = serde_json::json!({
            "result": { "error": { "class": "permanent" } }
        });
        assert!(matches!(
            decode_get_response(&serde_json::to_vec(&body).unwrap()),
            Err(VaultGetError::Permanent)
        ));
    }

    #[test]
    fn i1_mixed_success_and_error_result_fails_closed() {
        let body = serde_json::json!({
            "result": {
                "payload": b"must-not-be-served",
                "record_version": 12,
                "error": {"code": "needs_reauth", "class": "auth_required"}
            }
        });
        assert_eq!(
            decode_get_response(&serde_json::to_vec(&body).unwrap()).unwrap_err(),
            VaultGetError::FailClosed
        );
    }

    #[test]
    fn status_decode_reads_ready_version_and_stale_pending() {
        let body = serde_json::json!({
            "result": {
                "ready": true,
                "record_version": 12,
                "stale_pending": false,
                "last_error_code": null,
                "lease_held": true
            }
        });
        assert_eq!(
            decode_status_response(&serde_json::to_vec(&body).unwrap()).unwrap(),
            CredentialStatus {
                ready: true,
                record_version: Some(12),
                stale_pending: Some(false),
            }
        );
    }

    #[test]
    fn status_decode_omitted_version_is_absent_not_zero() {
        let body = serde_json::json!({
            "result": {
                "ready": false,
                "last_error_code": null,
                "lease_held": false
            }
        });
        let status = decode_status_response(&serde_json::to_vec(&body).unwrap()).unwrap();
        assert!(!status.ready);
        assert_eq!(status.record_version, None);
        assert_eq!(status.stale_pending, None);
    }

    #[test]
    fn status_decode_classifies_errors_the_same_way_as_get() {
        let body = serde_json::json!({
            "result": { "error": { "class": "permanent", "code": "not_found" } }
        });
        assert_eq!(
            decode_status_response(&serde_json::to_vec(&body).unwrap()),
            Err(VaultGetError::NotFound)
        );
    }

    #[test]
    fn status_decode_mixed_success_and_error_fails_closed() {
        let body = serde_json::json!({
            "result": {
                "ready": true,
                "record_version": 4,
                "error": { "class": "permanent", "code": "not_found" }
            }
        });
        assert_eq!(
            decode_status_response(&serde_json::to_vec(&body).unwrap()).unwrap_err(),
            VaultGetError::FailClosed
        );
    }

    #[test]
    fn status_params_address_the_scoped_credential() {
        let by_id = StatusParams::for_credential_id("oauth:anthropic:umutaday");
        let by_id_body: Value =
            serde_json::from_slice(&encode_status_request(by_id).unwrap()).unwrap();
        assert_eq!(
            by_id_body,
            serde_json::json!({
                "method": "credential.status",
                "params": {
                    "handle": null,
                    "credential_id": "oauth:anthropic:umutaday"
                }
            })
        );
    }

    #[test]
    fn scoped_status_closes_the_unauthorized_nonexistent_oracle() {
        let unauthorized =
            include_bytes!("../tests/fixtures/credential_status_unavailable_unauthorized.json");
        let nonexistent =
            include_bytes!("../tests/fixtures/credential_status_unavailable_nonexistent.json");
        assert_eq!(
            unauthorized, nonexistent,
            "the two published replies must remain byte-identical"
        );

        let published: Value = serde_json::from_slice(unauthorized).unwrap();
        assert_eq!(
            published["result"],
            serde_json::json!({
                "last_error_code": "not_found",
                "lease_held": true,
                "ready": false
            })
        );
        let unauthorized = decode_scoped_status_response(unauthorized).unwrap();
        let nonexistent = decode_scoped_status_response(nonexistent).unwrap();
        assert_eq!(unauthorized, nonexistent);
        assert_eq!(unauthorized.record_version(), None);
    }

    #[test]
    fn scoped_status_repairs_only_after_a_monotonic_version_advance() {
        let status = decode_scoped_status_response(include_bytes!(
            "../tests/fixtures/credential_status_metadata_ready.json"
        ))
        .expect("the published status shape decodes");
        assert_eq!(
            decode_get_response(include_bytes!(
                "../tests/fixtures/credential_get_scoped_refused.json"
            )),
            Err(VaultGetError::NotFound),
            "the same address can report ready metadata while refusing the read"
        );
        assert_eq!(status.record_version(), Some(41));
        assert!(status.record_version_advanced_since(40));
        assert!(
            !status.record_version_advanced_since(41),
            "ready=true is not a repair signal when the version did not advance"
        );
        assert!(!status.record_version_advanced_since(42));
    }

    #[test]
    fn auth_failure_params_address_the_scoped_credential_and_require_record_version() {
        let by_id = ReportParams::for_credential_id("apikey:deepseek", 401, 17);
        let body: Value = serde_json::from_slice(&encode_report_request(by_id).unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "method": "credential.report_auth_failure",
                "params": {
                    "handle": null,
                    "credential_id": "apikey:deepseek",
                    "provider_status": 401,
                    "record_version": 17
                }
            })
        );

        let malformed_request = serde_json::json!({
            "method": "credential.report_auth_failure",
            "params": {
                "credential_id": "apikey:deepseek",
                "provider_status": 401
            }
        });
        assert!(malformed_request["params"].get("record_version").is_none());
        let published_reply =
            include_bytes!("../tests/fixtures/credential_report_missing_record_version.json");
        let reply: Value = serde_json::from_slice(published_reply).unwrap();
        assert_eq!(
            reply.pointer("/result/error/code").and_then(Value::as_str),
            Some("invalid_params")
        );
        assert_eq!(
            decode_report_response(published_reply),
            Err(VaultGetError::Permanent),
            "a missing CAS version must be refused, never accepted against the current record"
        );
    }

    #[test]
    fn i3_module_reloading_is_transient_route_availability() {
        // `unknown_module` used to be listed here. It now means "no credential
        // module on this daemon" and maps to `Unavailable`, pinned by
        // `an_absent_credential_module_is_unavailable_and_an_unknown_channel_is_not`.
        for code in [
            "target_unavailable",
            "module_reloading",
            "module_timeout",
            "backend_error",
        ] {
            let body = serde_json::to_vec(&serde_json::json!({
                "code": code,
                "message": "module is temporarily unavailable"
            }))
            .unwrap();
            assert_eq!(
                classify_error_frame(&body, &AtomicU64::new(0)).vault_error(),
                VaultGetError::Transient,
                "availability code {code} became fail-closed"
            );
        }
        // THIS EXPECTATION WAS DELIBERATELY REVERSED, and the reason is not
        // that the old one was thoughtless. It pinned a real judgement: a code
        // that is not a known availability code might be an AUTHORIZATION
        // condition, and retrying one of those forever is futile.
        //
        // What changed is the visibility of forever. When this was written, a
        // transient failure with a prior healthy window stale-served it with
        // nothing on the wire to say so, and "retry indefinitely" really did
        // mean a healthy-looking wire hiding a permanent condition. Since then
        // this module publishes `stale: { since, class }` on exactly those
        // entries, plus `staleEpisodesByProvider` -- so a code retried forever
        // now shows as a `since` that keeps receding and an episode count that
        // climbs. The wire is no longer silent, and the argument for failing
        // closed rested on it being silent.
        //
        // Against that, failing closed costs a real outage on the retryable
        // case with a cause that names the wrong subsystem, which is what
        // `module_warming` did for five minutes a restart (insula#14). The
        // reporter's vault TypeScript client reaches the same default from the
        // other side of the wire -- though the transfer is not automatic, since
        // a request/response client surfaces a repeated failure to its caller
        // while a background refresher does not, and only the staleness
        // disclosure closes that gap here.
        let unknown = serde_json::to_vec(&serde_json::json!({
            "code": "future_authorization_error",
            "message": "not an availability class"
        }))
        .unwrap();
        assert_eq!(
            classify_error_frame(&unknown, &AtomicU64::new(0)).vault_error(),
            VaultGetError::Transient,
            "a route-layer code with no vault class is the ROUTE speaking, and no \
                 route condition is evidence a credential is bad"
        );
    }

    /// A call that times out must not leave the dead connection in place.
    ///
    /// THE HAZARD, which is why this is worth a loopback stub. This client holds
    /// ONE long-lived connection with no idle timeout and no maximum lifetime.
    /// It is dropped when the reader sees EOF or an error, and when a write
    /// fails -- all of which need the socket to SAY something. A socket killed
    /// while the host slept says nothing: writes are accepted into the void, no
    /// FIN arrives, and the reader stays blocked. The only symptom is that
    /// replies stop.
    ///
    /// If a timeout leaves the connection installed, every later call reuses it,
    /// costs the full request budget, and fails -- so every vault-served lane
    /// stays dark until the process restarts. That is the shape filed as
    /// insula#8 (`credential_unusable` sticky across a re-seal, cured only by a
    /// restart) and the shape a fleet-wide mass route-invalidation event
    /// produces: a host wake kills every connection at once without closing any.
    ///
    /// Observable is `connections_established`, which increments per connection:
    /// if the timed-out one was discarded the second call builds a new one, and
    /// if it was retained the second call reuses it and the count stays at 1.
    #[tokio::test]
    async fn a_timed_out_call_discards_the_connection_it_could_not_reach() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("wedged").await;
        // A daemon that accepts, completes the handshake and the route, and then
        // never answers -- the observable shape of a connection that died
        // without closing. It accepts twice, so a client that DOES reconnect is
        // not blocked by the stub.
        let server = tokio::spawn(async move {
            let mut accepted = 0usize;
            for _ in 0..2 {
                let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
                reply_route(&mut stream, 7, 3).await;
                let _ = read_frame(&mut stream).await;
                accepted += 1;
                // Hold the socket open: closing it would invalidate the
                // connection through the EOF path and prove nothing about the
                // timeout path this test exists for.
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            accepted
        });
        let client = VaultClient::with_timeout(&path, Duration::from_millis(600));

        let first = client.get_scoped("oauth:test:wedged", 120_000).await;
        assert_eq!(first.unwrap_err(), VaultGetError::Unreachable);
        assert_eq!(
            client.state.connections_established(),
            1,
            "precondition: exactly one connection was built for the first call"
        );

        let second = client.get_scoped("oauth:test:wedged", 120_000).await;
        assert_eq!(second.unwrap_err(), VaultGetError::Unreachable);
        assert_eq!(
            client.state.connections_established(),
            2,
            "the second call must build a NEW connection: reusing one that did \
             not answer wedges every vault lane until the process restarts"
        );

        server.abort();
    }

    #[tokio::test]
    async fn i9_public_client_timeout_deregisters_and_discards_late_response() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("timeout").await;
        // The client timeout must fire strictly BETWEEN the request being sent
        // and the response arriving, on any runner speed: the 1s budget is
        // generous for loopback connect + auth + route.open (so the request is
        // always sent), while the response is delayed well past the timeout.
        // A tighter budget hangs slow runners: if the timeout expires before
        // the request is even written, the server waits on a request that
        // never comes and `server.await` never returns.
        let server = tokio::spawn(async move {
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            reply_route(&mut stream, 7, 3).await;
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            tokio::time::sleep(Duration::from_millis(2_500)).await;
            let _ = write_frame(&mut stream, &get_success(&request, b"late-token")).await;
        });
        let client = VaultClient::with_timeout(&path, Duration::from_secs(1));

        let result = client.get_scoped("oauth:test:timeout", 120_000).await;
        assert_eq!(result.unwrap_err(), VaultGetError::Unreachable);
        // The caller's own pending entry is removed by its drop guard at
        // cancellation, but the detached single-flight route opener may still
        // hold a channel-0 entry on a slow runner until its response lands, so
        // deregistration is asserted as an eventually-empty map, not instant.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if client.state.pending.lock().unwrap().is_empty() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "pending entries were not deregistered after the request timeout"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Bounded: a stub stuck waiting for a request that was never sent must
        // fail the test, not wedge the whole test binary.
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("stub server did not finish: the get request never reached it")
            .unwrap();
        // The late credential.get_scoped response arrived after the timeout: it must
        // have been discarded without reviving or leaking a pending entry.
        assert!(client.state.pending.lock().unwrap().is_empty());
    }

    /// The socket closes only when its reader and its writer are both gone. So
    /// the daemon's side sees whether a connection that was given up is still held.
    async fn wait_for_close(stream: &mut TcpStream) -> usize {
        use tokio::io::AsyncReadExt as _;
        let mut taken = 0;
        let mut buffer = vec![0; 1 << 20];
        loop {
            let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
                .await
                .expect("a connection that was given up stays open");
            match read {
                Ok(0) | Err(_) => return taken,
                Ok(count) => taken += count,
            }
        }
    }

    /// The daemon keeps the silent connection open. The client closes it by
    /// itself, and its next call gets the answer to its own question.
    #[tokio::test]
    async fn a_connection_that_did_not_answer_is_closed() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("given-up").await;
        let server = tokio::spawn(async move {
            let mut silent = accept_authenticated(&listener, &key, &daemon_id).await;
            reply_route(&mut silent, 7, 3).await;
            let unanswered = read_frame(&mut silent).await.unwrap().unwrap();
            wait_for_close(&mut silent).await;
            let _ = write_frame(&mut silent, &get_success(&unanswered, b"late-token")).await;
            let mut next = accept_authenticated(&listener, &key, &daemon_id).await;
            reply_route(&mut next, 7, 3).await;
            let request = read_frame(&mut next).await.unwrap().unwrap();
            write_frame(&mut next, &get_success(&request, b"token"))
                .await
                .unwrap();
            next
        });
        let client = VaultClient::with_timeout(&path, Duration::from_secs(1));
        let first = client.get_scoped("oauth:test:silent", 120_000).await;
        assert_eq!(first.unwrap_err(), VaultGetError::Unreachable);
        let second = client.get_scoped("oauth:test:silent", 120_000).await;
        assert_eq!(second.unwrap().payload, b"token");
        server.await.unwrap();
    }

    /// The daemon takes nothing more, so the write never ends by itself. Windows
    /// buffers even writes of this size whole, so there the test shows only that
    /// the connection is closed, not that a stuck write is ended.
    #[tokio::test]
    async fn a_connection_with_a_stuck_write_is_closed() {
        const BODY: usize = 32 << 20;
        let (listener, path, key, daemon_id, _dir) = loopback_listener("stuck-write").await;
        let (gave_up, given_up) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            reply_route(&mut stream, 7, 3).await;
            given_up.await.unwrap();
            wait_for_close(&mut stream).await
        });
        let client = VaultClient::with_timeout(&path, Duration::from_secs(1));
        let result = client.state.call(vec![0; BODY]).await;
        assert_eq!(result.unwrap_err(), ClientFailure::Transport);
        gave_up.send(()).unwrap();
        let taken = server.await.unwrap();
        assert!(
            cfg!(windows) || taken < BODY,
            "fixture: the write went through"
        );
        assert!(client.state.pending.lock().unwrap().is_empty());
    }

    /// The daemon answers the handshake only after the client gave up on it.
    #[tokio::test]
    async fn a_connection_that_opens_too_late_is_closed() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("late-open").await;
        let (gave_up, given_up) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            given_up.await.unwrap();
            subc_transport::authenticate_server(
                &mut stream,
                &key,
                &daemon_id,
                "vault-loopback-test",
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            wait_for_close(&mut stream).await
        });
        let client = VaultClient::with_timeout(&path, Duration::from_millis(300));
        let result = client.get_scoped("oauth:test:late", 120_000).await;
        assert_eq!(result.unwrap_err(), VaultGetError::Unreachable);
        gave_up.send(()).unwrap();
        assert_eq!(server.await.unwrap(), 0, "nothing is asked on it");
    }

    #[tokio::test]
    async fn i9_public_client_connection_death_completes_waiters() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("connection-death").await;
        let server = tokio::spawn(async move {
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            reply_route(&mut stream, 7, 3).await;
            let _ = read_frame(&mut stream).await;
            drop(stream);
            drop(listener);
        });
        let client = VaultClient::with_timeout(&path, Duration::from_millis(200));
        let first = client.get_scoped("oauth:test:dead-one", 120_000);
        let second = client.get_scoped("oauth:test:dead-two", 120_000);
        let (first, second) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(first, second)
        })
        .await
        .expect("connection-death waiters hung");
        assert_eq!(first.unwrap_err(), VaultGetError::Unreachable);
        assert_eq!(second.unwrap_err(), VaultGetError::Unreachable);
        assert!(client.state.pending.lock().unwrap().is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn i9_public_client_unknown_channel_reopens_route_on_same_connection() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("route-reopen").await;
        let accepts = Arc::new(AtomicU64::new(0));
        let server_accepts = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            server_accepts.fetch_add(1, Ordering::Relaxed);
            reply_route(&mut stream, 7, 3).await;
            let first = read_frame(&mut stream).await.unwrap().unwrap();
            let route_error = Frame::build(
                FrameType::Error,
                Flags::new(false, Priority::Interactive, false),
                first.header.channel,
                first.header.epoch,
                first.header.corr,
                serde_json::to_vec(&subc_protocol::ErrorBody::new(
                    "unknown_channel",
                    "route expired",
                ))
                .unwrap(),
            )
            .unwrap();
            write_frame(&mut stream, &route_error).await.unwrap();
            reply_route(&mut stream, 8, 4).await;
            let second = read_frame(&mut stream).await.unwrap().unwrap();
            write_frame(&mut stream, &get_success(&second, b"recovered-token"))
                .await
                .unwrap();
        });
        let client = VaultClient::with_timeout(&path, Duration::from_millis(500));

        let credential = client
            .get_scoped("oauth:test:route", 120_000)
            .await
            .unwrap();
        assert_eq!(credential.payload, b"recovered-token");
        server.await.unwrap();
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn two_level_reply_decode_normalizes_metadata_and_redacts_payload_debug() {
        let secret = b"vault-token-secret";
        let body = serde_json::json!({
            "result": {
                "payload": secret,
                "expires_at_ms": null,
                "record_version": 9,
                "account_id": "  acct-9  "
            }
        });
        let credential = decode_get_response(&serde_json::to_vec(&body).unwrap()).unwrap();
        assert_eq!(credential.payload, secret);
        assert_eq!(credential.account_id.as_deref(), Some("acct-9"));
        assert_eq!(credential.email, None);
        assert_eq!(credential.org_name, None);
        assert!(!format!("{credential:?}").contains("vault-token-secret"));
    }

    /// The credential store's reply field names are a cross-repository join:
    /// this struct names them, the vault daemon writes them, and nothing but a
    /// matching string connects the two.
    ///
    /// `account_id` is the load-bearing one. Every field here is optional, so a
    /// renamed or misspelled key parses cleanly and yields `None` -- and an
    /// identity-less handle collapses every account of that provider into a
    /// single unlabeled entry, because labeled entries are emitted only when
    /// all handles resolve an account. Multi-account visibility disappears with
    /// nothing failing anywhere.
    ///
    /// Kept separate from the normalization test below even though both parse a
    /// reply. That one is named for trimming and redaction, so narrowing it to
    /// its stated subject would take this assertion with it, and the person
    /// narrowing would have no reason to look for it.
    #[test]
    fn the_served_account_identity_survives_the_reply_field_names() {
        // Exactly the keys the credential store writes.
        let body = serde_json::json!({
            "result": {
                "payload": b"token",
                "record_version": 4,
                "account_id": "acct-live",
                "email": "person@example.test",
                "org_name": "Example Org"
            }
        });

        let credential = decode_get_response(&serde_json::to_vec(&body).unwrap()).unwrap();

        assert_eq!(
            credential.account_id.as_deref(),
            Some("acct-live"),
            "the identity field did not join: entries would collapse to one unlabeled row"
        );
        // Not vacuous: a decode that dropped every optional field would still
        // satisfy an assertion written only about absence.
        assert_eq!(credential.email.as_deref(), Some("person@example.test"));
        assert_eq!(credential.org_name.as_deref(), Some("Example Org"));
        assert_eq!(credential.record_version, 4);

        // Without an account id, and with padded values: email and org name
        // still decode, trimmed.
        let body = serde_json::json!({
            "result": {
                "payload": b"vault-token",
                "record_version": 10,
                "email": "  user@example.com ",
                "org_name": "  Example Org  "
            }
        });
        let credential = decode_get_response(&serde_json::to_vec(&body).unwrap()).unwrap();
        assert_eq!(credential.email.as_deref(), Some("user@example.com"));
        assert_eq!(credential.org_name.as_deref(), Some("Example Org"));
    }

    /// An empty credential is refused, and says so in its own words.
    ///
    /// Refusing it at all is the load-bearing part: an empty payload converts
    /// cleanly into an empty bearer, the request goes out unauthenticated, and
    /// the 401 that comes back reads as a dead session.
    ///
    /// The class it is refused under matters separately, because it is what
    /// someone investigating acts on. An absent credential is closed by logging
    /// in; an empty one means something wrote a value that should never have
    /// been writable, and the record is the evidence. Reporting it as a
    /// malformed reply would also mislead -- this reply parsed correctly.
    #[test]
    fn a_success_reply_with_an_empty_payload_is_refused_as_an_empty_credential() {
        // Well-formed in every other respect: the reply parses, carries a record
        // version, and resolves an account. Only the credential bytes are absent.
        let body = serde_json::json!({
            "result": {
                "payload": Vec::<u8>::new(),
                "record_version": 11,
                "account_id": "acct-11"
            }
        });
        let decoded = decode_get_response(&serde_json::to_vec(&body).unwrap());
        assert!(
            matches!(decoded, Err(VaultGetError::EmptyPayload)),
            "an empty payload must be refused as an empty credential, not served \
             as a bearer nor reported as a malformed reply"
        );

        // Non-vacuity: the identical reply with one byte of payload decodes, so
        // the rejection above is the emptiness and not the rest of the shape.
        let body = serde_json::json!({
            "result": {
                "payload": b"t",
                "record_version": 11,
                "account_id": "acct-11"
            }
        });
        assert!(decode_get_response(&serde_json::to_vec(&body).unwrap()).is_ok());
    }

    #[tokio::test]
    async fn eight_out_of_order_responses_keep_their_correlations() {
        let state = Arc::new(ClientState::new(PathBuf::from("unused")));
        let mut receivers = Vec::new();
        let mut guards = Vec::new();
        for corr in 1..=8 {
            let key = (19, corr);
            let (sender, receiver) = oneshot::channel();
            state.pending.lock().unwrap().insert(
                key,
                Pending {
                    connection_generation: 5,
                    sender,
                },
            );
            receivers.push((corr, receiver));
            guards.push(PendingGuard {
                state: Arc::clone(&state),
                key,
                connection_generation: 5,
                active: true,
            });
        }

        for corr in (1..=8).rev() {
            let frame = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                7,
                19,
                corr,
                corr.to_string().into_bytes(),
            )
            .unwrap();
            state.dispatch(5, frame, 0);
        }

        for (corr, receiver) in receivers {
            let frame = receiver.await.unwrap().unwrap().frame;
            assert_eq!(frame.header.corr, corr);
            assert_eq!(frame.body, corr.to_string().as_bytes());
        }
        assert!(state.pending.lock().unwrap().is_empty());
        drop(guards);
    }

    #[test]
    fn cancelled_waiter_drop_guard_deregisters_pending_entry() {
        let state = Arc::new(ClientState::new(PathBuf::from("unused")));
        let (sender, _receiver) = oneshot::channel();
        state.pending.lock().unwrap().insert(
            (7, 11),
            Pending {
                connection_generation: 3,
                sender,
            },
        );
        {
            let _guard = PendingGuard {
                state: Arc::clone(&state),
                key: (7, 11),
                connection_generation: 3,
                active: true,
            };
        }
        assert!(state.pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn route_gone_reopens_on_the_live_connection() {
        let state = Arc::new(ClientState::new(PathBuf::from("unused")));
        let (writer, mut outgoing) = mpsc::channel(4);
        let connection = Arc::new(LiveConnection {
            generation: 3,
            writer,
            given_up: CancellationToken::new(),
            rejudging: AtomicBool::new(false),
            recognised_route: AtomicU64::new(0),
        });
        *state.connection.lock().await = ConnectionState::Ready(Arc::clone(&connection));
        let old_lease = RouteLease {
            route: Route {
                channel: 7,
                epoch: 20,
            },
            connection_generation: 3,
            route_generation: 5,
        };
        *state.route.lock().await = RouteState::Ready(old_lease);
        state.invalidate_route(old_lease).await;

        let responder_state = Arc::clone(&state);
        tokio::spawn(async move {
            let request = outgoing.recv().await.unwrap();
            let response = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Passive, false),
                0,
                0,
                request.header.corr,
                serde_json::to_vec(&serde_json::json!({
                    "route_channel": 8,
                    "route_epoch": 21
                }))
                .unwrap(),
            )
            .unwrap();
            responder_state.dispatch(3, response, 0);
        });

        let replacement = state.route(&connection).await.unwrap();
        assert_eq!(replacement.route.channel, 8);
        assert_eq!(replacement.route.epoch, 21);
        assert!(matches!(
            &*state.connection.lock().await,
            ConnectionState::Ready(current) if current.generation == 3
        ));
    }

    #[tokio::test]
    async fn connect_storm_is_single_flight_and_enters_cooldown() {
        let state = Arc::new(ClientState::new(PathBuf::from("missing-connection-file")));
        let mut calls = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let state = Arc::clone(&state);
            calls.spawn(async move { state.connection().await });
        }
        while let Some(result) = calls.join_next().await {
            assert!(result.unwrap().is_err());
        }
        assert_eq!(state.next_connection_generation.load(Ordering::Relaxed), 2);
        assert!(matches!(
            &*state.connection.lock().await,
            ConnectionState::Empty {
                retry_after: Some(_)
            }
        ));
    }

    #[tokio::test]
    async fn late_connection_invalidation_does_not_evict_replacement() {
        let state = Arc::new(ClientState::new(PathBuf::from("unused")));
        let (writer, _reader) = mpsc::channel(1);
        *state.connection.lock().await = ConnectionState::Ready(Arc::new(LiveConnection {
            generation: 2,
            writer,
            given_up: CancellationToken::new(),
            rejudging: AtomicBool::new(false),
            recognised_route: AtomicU64::new(0),
        }));
        state.invalidate_connection(1).await;
        assert!(matches!(
            &*state.connection.lock().await,
            ConnectionState::Ready(connection) if connection.generation == 2
        ));
    }

    #[tokio::test]
    async fn late_route_invalidation_does_not_evict_replacement() {
        let state = Arc::new(ClientState::new(PathBuf::from("unused")));
        let replacement = RouteLease {
            route: Route {
                channel: 8,
                epoch: 21,
            },
            connection_generation: 4,
            route_generation: 9,
        };
        *state.route.lock().await = RouteState::Ready(replacement);
        state
            .invalidate_route(RouteLease {
                route: Route {
                    channel: 7,
                    epoch: 20,
                },
                connection_generation: 4,
                route_generation: 8,
            })
            .await;
        assert!(matches!(
            *state.route.lock().await,
            RouteState::Ready(lease) if lease == replacement
        ));
    }

    #[test]
    fn protocol_error_text_and_capability_never_enter_fixed_error() {
        let secret = "ckh_must_not_leak";
        let body = serde_json::to_vec(&serde_json::json!({
            "code": "bad_request",
            "message": format!("bad capability {secret}"),
            "class": "future_unknown"
        }))
        .unwrap();
        let error = classify_error_frame(&body, &AtomicU64::new(0));
        assert!(!format!("{error:?}").contains(secret));
    }

    /// A daemon with no credential module is a host without a vault, not an
    /// outage.
    ///
    /// Every fresh install answers the credential route with `unknown_module`.
    /// Classified as transient, enumeration would wait forever for a vault that
    /// does not exist and keep every local lane dark. `unknown_channel` is a
    /// different claim -- a channel the daemon forgot -- and must stay a
    /// retryable route condition.
    #[test]
    fn an_absent_credential_module_is_unavailable_and_an_unknown_channel_is_not() {
        use subc_protocol::error_codes as codes;
        for code in [codes::UNKNOWN_MODULE, codes::MODULE_REMOVED] {
            assert_eq!(
                classify(code),
                ClientFailure::ModuleAbsent,
                "{code} must name an absent module"
            );
            assert_eq!(
                classify(code).vault_error(),
                VaultGetError::Unavailable,
                "{code} must reach enumeration as `Unavailable`"
            );
        }
        assert_eq!(
            classify("unknown_channel").vault_error(),
            VaultGetError::Transient,
            "a forgotten channel says nothing about whether the module exists"
        );
        // And through the canonical error body a daemon actually sends, an
        // unknown channel is a failure of the route only.
        let body = serde_json::to_vec(&subc_protocol::ErrorBody::new(
            "unknown_channel",
            "unknown channel 7",
        ))
        .unwrap();
        assert_eq!(
            classify_error_frame(&body, &AtomicU64::new(0)),
            ClientFailure::RouteGone
        );
    }

    /// An absent credential module is asked about exactly once per call.
    ///
    /// The stub answers the first `route.open` with `unknown_module` and then
    /// counts every further frame for a while. A retry inside `call` would
    /// open the route a second time; the refresher already asks again next
    /// turn, so retrying here only doubles the traffic to a daemon that has
    /// already given its answer.
    #[tokio::test]
    async fn an_absent_credential_module_is_not_retried_inside_one_call() {
        let (listener, path, key, daemon_id, _dir) = loopback_listener("module-absent").await;
        let frames_after_refusal = Arc::new(AtomicU64::new(0));
        let server_frames = Arc::clone(&frames_after_refusal);
        let server = tokio::spawn(async move {
            let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
            let open = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(open.header.channel, 0, "the first frame must be route.open");
            let refusal = Frame::build(
                FrameType::Error,
                Flags::new(false, Priority::Passive, false),
                0,
                0,
                open.header.corr,
                serde_json::to_vec(&subc_protocol::ErrorBody::new(
                    subc_protocol::error_codes::UNKNOWN_MODULE,
                    "no such module",
                ))
                .unwrap(),
            )
            .unwrap();
            write_frame(&mut stream, &refusal).await.unwrap();
            // Any further frame within the window is a retry.
            while let Ok(Ok(Some(_))) =
                tokio::time::timeout(Duration::from_millis(300), read_frame(&mut stream)).await
            {
                server_frames.fetch_add(1, Ordering::Relaxed);
            }
        });
        let client = VaultClient::with_timeout(&path, Duration::from_secs(2));

        let result = CredentialSource::list_scoped(&client).await;

        assert_eq!(result.unwrap_err(), VaultGetError::Unavailable);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("stub server did not finish")
            .unwrap();
        assert_eq!(
            frames_after_refusal.load(Ordering::Relaxed),
            0,
            "an absent module was asked again inside the same call"
        );
    }

    #[test]
    fn connection_path_is_not_formatted_with_capability_data() {
        let client = VaultClient::new(std::path::Path::new("/tmp/subc-connection.json"));
        assert!(!format!("{client:?}").contains("subc-connection.json"));
    }
}

#[cfg(test)]
mod drop_counter_tests {
    use super::*;

    fn state() -> ClientState {
        ClientState::new(PathBuf::from("/nonexistent/connection.json"))
    }

    fn frame(epoch: u32, corr: u64) -> Frame {
        Frame::build(
            FrameType::Response,
            Flags::new(false, Priority::Passive, false),
            0,
            epoch,
            corr,
            Vec::new(),
        )
        .expect("frame")
    }

    /// A reply nobody is waiting for is counted, not silently discarded.
    ///
    /// The drop itself is correct. What it must not be is invisible: a
    /// discarded reply and a peer that sent nothing both present as a call that
    /// waits and then times out, and those two states send an investigation to
    /// opposite components. A non-zero count says the frame did arrive here.
    #[test]
    fn an_unmatched_terminal_frame_is_counted() {
        let state = state();
        assert_eq!(state.unmatched_terminal_drops(), 0);

        state.dispatch(1, frame(7, 42), 0);

        assert_eq!(
            state.unmatched_terminal_drops(),
            1,
            "a frame with no waiting caller must be counted"
        );
        assert_eq!(
            state.stale_generation_drops(),
            0,
            "and must not be attributed to the other class"
        );
    }

    /// A reply for a caller from a previous connection counts separately.
    ///
    /// Kept apart from the unmatched class because they mean different things:
    /// this one says a reconnect raced a reply in flight, which is expected
    /// during a daemon restart, while an unmatched terminal in a quiet period is
    /// not expected at all. One combined number would let a burst of the
    /// ordinary kind hide the other.
    #[test]
    fn a_frame_for_an_older_connection_is_counted_as_stale() {
        let state = state();
        let (sender, _receiver) = oneshot::channel();
        state.pending.lock().unwrap().insert(
            (7, 42),
            Pending {
                connection_generation: 1,
                sender,
            },
        );

        // Same key, but the reader loop is now on a newer connection.
        state.dispatch(2, frame(7, 42), 0);

        assert_eq!(state.stale_generation_drops(), 1);
        assert_eq!(state.unmatched_terminal_drops(), 0);
        assert!(
            state.pending.lock().unwrap().contains_key(&(7, 42)),
            "a stale frame must not consume the current caller's entry"
        );
    }

    /// A matched frame is delivered and counts nothing.
    ///
    /// The control: without it, a dispatch that counted every frame as a drop
    /// would satisfy both tests above.
    #[test]
    fn a_matched_frame_is_delivered_and_not_counted() {
        let state = state();
        let (sender, receiver) = oneshot::channel();
        state.pending.lock().unwrap().insert(
            (7, 42),
            Pending {
                connection_generation: 1,
                sender,
            },
        );

        state.dispatch(1, frame(7, 42), 0);

        assert!(receiver.blocking_recv().is_ok(), "caller must receive it");
        assert_eq!(state.unmatched_terminal_drops(), 0);
        assert_eq!(state.stale_generation_drops(), 0);
    }

    /// The producer's own serialised reply decodes through the REAL decoder.
    ///
    /// `credential_list_scoped_golden.json` is a byte copy of the reply the vault's
    /// own test serialises from its real `ListScopedResult` -- provenance in the
    /// sibling `.PROVENANCE` file. It is the only fixture here the producer
    /// stands behind; everything else is a hand copy.
    ///
    /// Decoding it, rather than asserting on its keys, is the point. The vault
    /// owner reproduced this crate's `type`/`kind` outage on their own side: a
    /// test checking what the fixture HOLDS stayed green on a decoder reading the
    /// wrong key, and only driving the decoder caught it.
    #[test]
    fn the_producers_own_golden_reply_decodes() {
        let decoded = decode_list_scoped_response(include_bytes!(
            "../tests/fixtures/credential_list_scoped_golden.json"
        ))
        .expect("the producer's golden reply must decode through the real decoder");
        assert_eq!(decoded.grants, 2);
        assert_eq!(decoded.grant_tuples.len(), 2);
        assert_eq!(decoded.credentials.len(), 5);
        let row = |id: &str| {
            decoded
                .credentials
                .iter()
                .find(|row| row.id == id)
                .unwrap_or_else(|| panic!("golden carries {id}"))
        };

        // `oauth` and `apikey` are what the producer's catalog function returns
        // for these ids. An earlier golden carried a hand-typed `subscription`,
        // which this vault never emits -- and this very assertion then "proved"
        // the decoder read the producer's key by matching a value the producer
        // cannot send. The values below come out of the producer's own code.
        let full = row("oauth:anthropic");
        assert_eq!(full.kind, "oauth", "read from the wire key `type`");
        assert_eq!(full.record_version, 232);
        assert_eq!(full.state, "active");
        assert_eq!(full.org_name.as_deref(), Some("Example Org"));
        assert!(full.account_id.is_some() && full.email.is_some());

        // The row carrying NO optional field: absent identity must stay absent
        // rather than decode as an empty string.
        let bare = row("apikey:openrouter");
        assert_eq!(bare.kind, "apikey");
        assert!(bare.account_id.is_none() && bare.email.is_none() && bare.org_name.is_none());

        assert_eq!(
            decoded.view, "IwusRgF84sqN4878AwhqRl7XAHzhBMJibYwwWIlMGDo=",
            "the view is the producer's digest, carried verbatim"
        );
    }

    /// The vault's own recordings of one key on two computers, through the real
    /// decoder: the shared reference and the record's incarnation arrive as sent,
    /// and an absent reference stays absent.
    #[test]
    fn the_vaults_same_key_recordings_decode() {
        let recorded: Value =
            serde_json::from_slice(include_bytes!("../tests/fixtures/same_key/samples.json"))
                .unwrap();
        let mut listings = std::collections::HashMap::new();
        for case in recorded["cases"].as_array().unwrap() {
            let Some(sent) = case["reply"]["result"]["credentials"].as_array() else {
                continue; // a watch notice
            };
            let body = serde_json::to_vec(&case["reply"]).unwrap();
            let rows = snapshot_from_wire(decode_list_scoped_response(&body).unwrap()).rows;
            assert_eq!(rows.len(), sent.len());
            for (row, sent) in rows.iter().zip(sent) {
                assert_eq!(row.same_key.as_deref(), sent["same_key"].as_str());
                assert_eq!(row.incarnation.as_deref(), sent["incarnation"].as_str());
            }
            let name = (
                case["case"].as_str().unwrap(),
                case["computer"].as_str().unwrap(),
            );
            let shared = rows
                .into_iter()
                .find(|row| row.credential_id == "apikey:sample-shared");
            listings.insert(name, shared);
        }
        let row = |case, computer| listings[&(case, computer)].clone().unwrap();
        assert_eq!(
            row("shared_static_owner", "a").same_key,
            row("shared_static_other_computer", "b").same_key
        );
        // A replaced key can start again below the version that was read.
        let (before, after) = (
            row("owner_bumps_version", "a"),
            row("owner_replaces_item", "a"),
        );
        assert!(after.record_version < before.record_version);
        assert_ne!(before.incarnation, after.incarnation);
        assert_ne!(before.same_key, after.same_key);
    }

    /// Every key the hand-written fixture puts on a row exists in the producer's.
    ///
    /// THE TEST THAT WOULD HAVE CAUGHT THE OUTAGE. The hand fixture spelled `kind`
    /// where the producer sends `type`, the e2e stub copied the hand fixture, and
    /// every test agreed with every other test while none agreed with the vault.
    /// Any hand-written reply kept in this crate may only use keys the producer
    /// actually emits.
    ///
    /// Subset, not equality: the producer omits optional identity fields when they
    /// are absent (`skip_serializing_if`), so a hand row may legitimately carry
    /// fewer keys. It may never carry one the producer lacks.
    #[test]
    fn the_hand_fixture_uses_only_keys_the_producer_emits() {
        fn row_keys(body: &[u8]) -> std::collections::BTreeSet<String> {
            let value: Value = serde_json::from_slice(body).unwrap();
            value["result"]["credentials"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|row| row.as_object().unwrap().keys().cloned())
                .collect()
        }
        // No hand-named keys: the golden carries one row with every optional field
        // present and one with none, and the producer builds both from exhaustive
        // struct literals -- so a field added on their side is a compile error
        // there until the golden states it, and reaches this check untouched.
        let producer = row_keys(include_bytes!(
            "../tests/fixtures/credential_list_scoped_golden.json"
        ));
        let hand = row_keys(include_bytes!(
            "../tests/fixtures/credential_list_scoped_success.json"
        ));
        let invented: Vec<_> = hand.difference(&producer).collect();
        assert!(
            invented.is_empty(),
            "the hand fixture uses keys the producer never sends: {invented:?}"
        );
    }

    /// A HAND-WRITTEN fixture. The producer's golden now covers everything it was
    /// kept for, so it survives only as a second sample, fenced by
    /// `the_hand_fixture_uses_only_keys_the_producer_emits`. It used to claim it
    /// reproduced the vault's published reply; it did not -- it spelled the type
    /// field `kind` and its `view` is an invented `sha256:` string, where the
    /// producer emits base64. Its keys are now checked against the golden by
    /// `the_hand_fixture_uses_only_keys_the_producer_emits`.
    #[test]
    fn a_scoped_listing_decodes_the_shape_the_vault_publishes() {
        let decoded = decode_list_scoped_response(include_bytes!(
            "../tests/fixtures/credential_list_scoped_success.json"
        ))
        .expect("the published shape decodes");
        assert_eq!(decoded.grants, 1, "grants is a count, not a list");
        assert_eq!(decoded.grant_tuples.len(), 1, "the tuples are the array");
        assert_eq!(decoded.credentials.len(), 2);
        assert_eq!(decoded.view, "sha256:0ea9b2a358d9f259");

        let rows: Vec<ScopedRow> = decoded
            .credentials
            .clone()
            .into_iter()
            .map(scoped_row_from_wire)
            .collect();
        assert_eq!(rows[0].credential_id, "oauth:anthropic:umutaday");
        assert_eq!(rows[0].credential_type, "oauth");
        assert_eq!(rows[0].record_version, 1);
        assert_eq!(rows[0].state, "active");
        assert_eq!(rows[1].credential_id, "apikey:deepseek");
        assert_eq!(rows[1].credential_type, "apikey");

        let apikey = &decoded.credentials[1];
        assert_eq!(apikey.id, "apikey:deepseek");
        assert!(apikey.account_id.is_none(), "absent identity stays absent");
        assert!(apikey.email.is_none());

        let oauth = &decoded.credentials[0];
        assert_eq!(oauth.account_id.as_deref(), Some("acct-1"));
        assert_eq!(oauth.record_version, 1);
    }

    /// The vault's optional `person_id` reaches the scoped rows and the served
    /// credential; absent, or not a provider identity id, it is "not known".
    #[test]
    fn a_chatgpt_person_id_survives_the_listing_and_the_served_credential() {
        let mut listing: Value = serde_json::from_slice(include_bytes!(
            "../tests/fixtures/credential_list_scoped_success.json"
        ))
        .unwrap();
        let rows = listing["result"]["credentials"].as_array_mut().unwrap();
        rows[0]["person_id"] = serde_json::json!("person-synthetic-first");
        rows[1]["person_id"] = serde_json::json!("not a person id");
        let snapshot = snapshot_from_wire(
            decode_list_scoped_response(&serde_json::to_vec(&listing).unwrap()).unwrap(),
        );
        assert_eq!(
            snapshot.rows[0].person_id.as_deref(),
            Some("person-synthetic-first")
        );
        assert_eq!(snapshot.rows[1].person_id, None);

        let served = |person: Value| {
            let mut body = serde_json::json!({
                "result": {"payload": b"token", "record_version": 4, "account_id": "acct-live"}
            });
            if !person.is_null() {
                body["result"]["person_id"] = person;
            }
            decode_get_response(&serde_json::to_vec(&body).unwrap())
                .unwrap()
                .person_id
                .clone()
        };
        assert_eq!(
            served(serde_json::json!("person-synthetic-first")).as_deref(),
            Some("person-synthetic-first")
        );
        assert_eq!(served(Value::Null), None);
        assert_eq!(served(serde_json::json!("")), None);
    }

    /// Every way a `list_scoped` body can be unreadable names itself.
    ///
    /// The point is DISCRIMINATION, not coverage: six causes rendered as the
    /// single word `FailClosed`, and an evening was spent asking the credential
    /// owner a question their audit structurally could not answer while the
    /// discriminator sat in this frame the whole time.
    ///
    /// The absent-`view` arm is the one with a live suspect behind it. Success is
    /// detected by that key alone, and the producer documents it as a digest over
    /// visible rows -- so a reply omitting it when nothing moved reads as neither
    /// success nor refusal and a good inventory is discarded.
    #[test]
    fn an_unreadable_scoped_body_names_which_way_it_was_unreadable() {
        let reasons = [
            (&b""[..], "no body at all"),
            (&b"not json at all"[..], "not JSON"),
            (&br#"{"oops":1}"#[..], "no `result` object"),
            (
                &br#"{"result":{"credentials":[],"grants":1}}"#[..],
                "neither `view` nor `error`",
            ),
            (
                &br#"{"result":{"view":"v","credentials":[]}}"#[..],
                "`grants` absent",
            ),
            (
                &br#"{"result":{"view":"v","grants":1}}"#[..],
                "`credentials` absent",
            ),
            // THE LIVE SUSPECT. A refusal is a SUCCESS FRAME carrying
            // `result.error`, and only a class outside the three this client knows
            // maps to FailClosed -- `permanent`, `transient` and `auth_required`
            // each become a verdict of their own. So the body that produces this
            // symptom is a well-formed refusal wearing a class nobody here has
            // heard of, and calling that "a schema problem" would send a reader to
            // the wrong repository entirely.
            (
                &br#"{"result":{"error":{"class":"invalid_request","code":"invalid_params"}}}"#[..],
                "class=\"invalid_request\" code=Some(\"invalid_params\")",
            ),
        ];
        let mut seen: Vec<String> = Vec::new();
        for (body, expected) in reasons {
            let reason = describe_list_scoped_failure(body);
            assert!(
                reason.contains(expected),
                "a body that is {expected} should say so, said: {reason}"
            );
            assert!(
                decode_list_scoped_inner(body).is_err(),
                "the describer must only ever explain a body the decoder rejects"
            );
            seen.push(reason);
        }

        // THE LOAD-BEARING HALF. Six distinct strings, not six calls that happen
        // to pass: collapse any two arms into one message and this fails, which
        // is exactly the defect being fixed rather than a restatement of it.
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(
            unique.len(),
            seen.len(),
            "two causes share a rendering, which is the whole defect: {seen:#?}"
        );
    }

    /// A recognised refusal is a verdict and is NOT logged as an unreadable
    /// body; an unknown class is. Logging the first printed "class=permanent is a
    /// class outside [permanent, ...]", a sentence that contradicts itself, on
    /// every refused listing -- including the ordinary one a standalone probe gets.
    #[test]
    fn only_an_unreadable_listing_is_logged_as_unreadable() {
        let refused_not_found = br#"{"result":{"error":{"class":"permanent","code":"not_found"}}}"#;
        let decoded = decode_list_scoped_inner(refused_not_found);
        assert_eq!(decoded, Err(VaultGetError::NotFound));
        assert!(!list_scoped_reply_was_unreadable(&decoded));

        for class in ["permanent", "transient", "auth_required"] {
            let body = format!(r#"{{"result":{{"error":{{"class":"{class}"}}}}}}"#);
            let decoded = decode_list_scoped_inner(body.as_bytes());
            assert!(
                !list_scoped_reply_was_unreadable(&decoded),
                "{class} is a verdict, not an unreadable body: {decoded:?}"
            );
        }

        let unknown = br#"{"result":{"error":{"class":"invalid_request"}}}"#;
        assert!(list_scoped_reply_was_unreadable(&decode_list_scoped_inner(
            unknown
        )));
        assert!(list_scoped_reply_was_unreadable(&decode_list_scoped_inner(
            b"not json"
        )));
    }

    #[test]
    fn a_scoped_listing_missing_grants_is_rejected() {
        assert_eq!(
            decode_list_scoped_response(include_bytes!(
                "../tests/fixtures/credential_list_scoped_missing_grants.json"
            )),
            Err(VaultGetError::FailClosed)
        );
    }

    #[test]
    fn a_scoped_listing_missing_credentials_is_rejected() {
        assert_eq!(
            decode_list_scoped_response(include_bytes!(
                "../tests/fixtures/credential_list_scoped_missing_credentials.json"
            )),
            Err(VaultGetError::FailClosed)
        );
    }

    #[test]
    fn a_scoped_listing_with_explicit_empty_credentials_decodes() {
        let decoded = decode_list_scoped_response(include_bytes!(
            "../tests/fixtures/credential_list_scoped_empty.json"
        ))
        .expect("explicit empty credentials with a grant is authoritative");
        assert_eq!(decoded.grants, 1);
        assert!(decoded.credentials.is_empty());
    }

    /// An additive field on the vault's side must not take every lane dark.
    ///
    /// The opposite failure to the one above and just as expensive: a decoder that
    /// refuses unknown fields turns any future vault release into a total outage
    /// here. Permissive in SHAPE, strict in MEANING.
    #[test]
    fn a_scoped_listing_ignores_a_field_added_later() {
        let body = br#"{ "result": {
            "credentials": [],
            "grants": 0,
            "grant_tuples": [],
            "view": "v1",
            "something_added_next_quarter": {"nested": true}
        } }"#;
        let decoded = decode_list_scoped_response(body).expect("unknown fields are ignored");
        assert_eq!(decoded.grants, 0);
        assert!(decoded.credentials.is_empty());
    }
}
