#![forbid(unsafe_code)]
// The health metrics object is one `json!` literal with more members than the
// macro's default expansion depth allows.
#![recursion_limit = "256"]

//! The ai-provider-quota subc module.
//!
//! Lifecycle (mirrors the canonical module handshake):
//!   1. read `--subc <connection-file>`, HMAC-authenticate as a client to subc;
//!   2. send `HELLO { manifest }` registering a ManagementSurface that exposes
//!      the `usage.get` query, await `HELLO_ACK`;
//!   3. serve channel-0 control (`route.bind` → ack, `PING` → `PONG`) and
//!      route-channel data requests (`usage.get` → `ProviderUsage[]`).
//!
//! The module is machine-global: it reads each provider's own on-disk session
//! (`~/.codex/auth.json`, ...) regardless of the relayed bind identity, so it
//! declares an empty identity scope and `bind-no-project/v1`: it reads no
//! project from the bind.

// From the library target rather than `mod`, so the binary and any example use
// ONE compiled copy. Declaring `mod` here as well would build the same source
// twice and let the two drift while both continue to compile.
use quota_module::usage_watch::{UsageWatches, USAGE_WATCH_OP};
use quota_module::{bus, ids, registration::ClaimMinter, reset_notice, vault_client};

use ids::DEFAULT_MODULE_ID;
use saved_reset_request::REQUEST_SAVED_RESET_OP;

use std::{
    error::Error,
    ffi::OsString,
    fmt,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

use quota_core::{
    causes::{unix_millis, UsageCause},
    config::{ConfigReloader, ConfigSource, LiveQuotaConfig, QuotaConfig, UserFileCheck},
    credential_source::CredentialSource,
    Registry, LOG_TAG,
};
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use subc_os::registration_channel::{take_registration_channel, RegistrationChannel};
use subc_protocol::{
    config::{CONFIG_GATE_CAPABILITY, CONFIG_REVIEW_OP},
    manifest::{
        CapabilityDeclarations, Concurrency, ConsumerRole, ManagementOperation,
        ManagementOperationKind, ModuleManifest, ProviderRole, SelfSignalDeclaration,
        SelfSignalEffect, SelfSignalKind, SignalAnchor, SignalCadence, TrustTier,
    },
    session::{
        Causes, HealthAnswer, HealthReport, HealthStatus, ModuleControlRequest,
        ModuleControlResponse, MODULE_CONTROL_OP_HEALTH_CHECK,
    },
    ErrorBody, Flags, Frame, FrameType, ModuleHelloAckBody, ModuleHelloBody, Priority,
    PROTOCOL_VERSION, SUBC_MODULE_ID_ENV,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter},
    net::TcpStream,
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;
use vault_client::{VaultClient, DECLARED_CATEGORIES};

const USAGE_GET_OP: &str = "usage.get";
const USE_SAVED_RESET_OP: &str = "usage.use_saved_reset";

/// Recently observed quota drops, as a cursor-paged ring.
///
/// A SECOND OPERATION rather than a field on `usage.get`, because a drop is an
/// EVENT and that response is a statement of current state. Folding events into
/// it would make one poll answer two questions with different retention rules --
/// and a consumer polling for state would silently consume events it had no
/// cursor for.
const USAGE_DROPS_OP: &str = "usage.drops";
const HELLO_CORR: u64 = 1;
const EGRESS_BUFFER: usize = 64;

mod doctor;
mod managed_settings;
mod saved_reset_request;
mod settings_file;
#[cfg(test)]
mod settings_tests;
#[cfg(test)]
mod usage_watch_tests;

/// How often the config file is checked for an edit. Each check reads the small
/// file; it is parsed again only when its bytes changed.
/// Five seconds is well inside one refresher turn (60 s), so an operator who
/// sets `codex.auto_use_resets` to 0 stops every redemption decided after the
/// next check; a tick already past its decision is not recalled.
const CONFIG_RELOAD_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// Answer informational flags before reading settings or registering.
///
/// This binary is normally SPAWNED BY THE DAEMON with a connection file, so
/// every other path here assumes supervision. But an installer has to identify
/// what it just placed on disk before any daemon exists to spawn it, and a human
/// who runs it directly deserves better than an error about a flag they have
/// never heard of.
///
/// Handled ahead of `ModuleConfig::from_env` deliberately: that call requires
/// `--subc` and fails without it, so asking this binary its version used to
/// print `--subc <connection-file> is required` and exit 1 -- a true statement
/// about a question nobody asked, and indistinguishable from a broken install to
/// the script that asked.
fn answer_informational_flag(args: &[OsString]) -> Option<String> {
    for arg in args {
        match arg.to_str() {
            Some("--version" | "-V") => {
                return Some(format!("{} {}", BINARY_NAME, env!("CARGO_PKG_VERSION")))
            }
            // Deploy tools read `provenance.build_git_sha` from it, to know
            // which commit a program file was built from before it runs.
            Some("--manifest") => {
                return Some(
                    serde_json::to_string(&manifest(DEFAULT_MODULE_ID, None))
                        .expect("the manifest serializes for registration too"),
                )
            }
            Some("--causes") => {
                return Some(
                    quota_core::causes::list()
                        .to_json()
                        .trim_end_matches('\n')
                        .to_owned(),
                );
            }
            Some("--help" | "-h") => {
                return Some(format!(
                    "{name} {version}\n\n\
                     Quota and balance readings for AI provider accounts, served to the\n\
                     subc daemon as module `{module}`.\n\n\
                     USAGE:\n    \
                       {name} --subc <connection-file>\n    \
                       {name} doctor --help\n\n\
                     This binary is normally started BY the daemon, which supplies the\n\
                     connection file and the module id. Doctor runs without the daemon.\n\n\
                     FLAGS:\n    \
                       -V, --version    print the version and exit\n    \
                       -h, --help       print this message and exit\n    \
                       --manifest       print the module manifest as JSON and exit\n    \
                       --causes         print the cause list as JSON and exit\n\n\
                     ENVIRONMENT:\n    \
                       SUBC_MODULE_ID   module id to register under (default: {module})\n\
                       CK_QUOTA_STATE_DIR  redemption journal directory",
                    name = BINARY_NAME,
                    version = env!("CARGO_PKG_VERSION"),
                    module = DEFAULT_MODULE_ID,
                ))
            }
            _ => {}
        }
    }
    None
}

/// The installed file name, which is NOT the crate name.
///
/// The package is `quota-module` and the binary is `ck-insula`; an installer and
/// a human both know the second. Taken from the target rather than restated, so
/// a rename cannot leave this reporting the old name.
const BINARY_NAME: &str = env!("CARGO_BIN_NAME");

fn main() -> std::process::ExitCode {
    let process_started_at = chrono::Utc::now();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Some((command, args)) = args.split_first() {
        if command == "doctor" {
            return doctor::run(args);
        }
    }
    if let Some(message) = answer_informational_flag(&args) {
        println!("{message}");
        return std::process::ExitCode::SUCCESS;
    }
    match run_supervised(process_started_at) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:?}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn run_supervised(
    process_started_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), ModuleError> {
    // Adopt both handoffs before the refresher can spawn children. Taking the
    // channel makes it non-inheritable; reading the nonce closes its pipe and
    // caches the result. Informational flags do neither and spawn nothing.
    let registration = take_registration_channel()
        .map_err(|error| ModuleError::Message(format!("registration channel: {error}")))?;
    let launch_nonce = subc_os::launch_nonce().map_err(|error| {
        eprintln!("{LOG_TAG} refusing to start: cannot read the launch nonce: {error}");
        ModuleError::Message(format!("launch nonce: {error}"))
    })?;
    let config = ModuleConfig::from_env(launch_nonce)?;
    run(config, registration, process_started_at).await
}

struct ModuleConfig {
    connection_file_path: PathBuf,
    module_id: String,
    /// From the one `subc_os::launch_nonce()` read at startup. `None` when the
    /// daemon did not launch this process (run by hand).
    launch_nonce: Option<subc_os::LaunchNonce>,
}

impl ModuleConfig {
    fn from_env(launch_nonce: Option<subc_os::LaunchNonce>) -> Result<Self, ModuleError> {
        let connection_file_path = parse_subc_arg(std::env::args_os().skip(1))?;
        let module_id = std::env::var(SUBC_MODULE_ID_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_MODULE_ID.to_string());
        Ok(Self {
            connection_file_path,
            module_id,
            launch_nonce,
        })
    }
}

fn quota_config_path(module_id: &str) -> Option<PathBuf> {
    quota_config_path_from(|key| std::env::var_os(key), cfg!(windows), module_id)
}

/// Resolve the config path over an arbitrary environment.
///
/// The order matches the subc daemon's own `default_config_path`, deliberately:
/// this is a file WE own, and an operator configuring the fleet should find
/// every module's config where the daemon's already is. Third-party credential
/// files are the opposite case and follow the tool that writes them.
///
/// **`HOME` alone is not enough.** It is normally unset for a native Windows
/// process, so reading it directly returns no path there and the config is never
/// loaded. That failure is silent in the worst way available here: an absent
/// config is a legitimate state meaning "no overrides", so banked-reset
/// auto-consume simply stays off while the module reports healthy and the wire
/// carries no field saying the feature was configured and not read.
///
/// The lookup is injected so the Windows arms are exercisable on any host. A
/// branch testable only where it runs is one nobody checks until someone reports
/// that a setting has no effect -- and the report would be about the feature,
/// not about the path.
///
/// **THE WINDOWS ARMS ARE PLATFORM-GATED, and were not until 2026-09-06.** The
/// daemon wraps both in `#[cfg(windows)]`; this copy applied them on every host,
/// so any POSIX environment with `APPDATA` or `USERPROFILE` set -- WSL interop,
/// a Wine prefix, some CI images, an operator who exported one -- resolved a
/// Windows-shaped path while the daemon resolved `$HOME/.config`. Two files, both
/// internally consistent, and the module reads the one nobody edits.
///
/// The symptom is the worst available here and is the reason this is gated rather
/// than documented: an absent config is a LEGITIMATE state meaning "no
/// overrides", so banked-reset auto-consume simply stays off, the module reports
/// healthy, and no wire field says the feature was configured and not read.
///
/// Found by set-difference against `subc-core/src/daemon_config.rs`
/// `default_config_path` -- enumerate the rungs each side consults and diff the
/// sets, rather than reading the two ladders side by side. A missing or ungated
/// rung has nothing at its position to notice, which is where a read-through
/// fails. Re-derived 2026-09-06; the daemon's order was otherwise identical.
///
/// `windows` is a parameter rather than `cfg!` inside, so both platforms' arms
/// stay exercisable from any host. Gating with `cfg` directly would make the
/// Windows path untestable on the machine where it is most likely to be got
/// wrong.
fn quota_config_path_from(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
    windows: bool,
    module_id: &str,
) -> Option<PathBuf> {
    let filename = format!("{module_id}.jsonc");
    if module_id.contains(['/', '\\', ':']) {
        return None;
    }
    let relative_path = std::path::Path::new("cortexkit").join(filename);
    if let Some(config_home) = lookup("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(config_home).join(&relative_path));
    }
    if windows {
        if let Some(app_data) = lookup("APPDATA").filter(|value| !value.is_empty()) {
            return Some(PathBuf::from(app_data).join(&relative_path));
        }
        if let Some(profile) = lookup("USERPROFILE").filter(|value| !value.is_empty()) {
            return Some(
                PathBuf::from(profile)
                    .join("AppData")
                    .join("Roaming")
                    .join(&relative_path),
            );
        }
    }
    lookup("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .map(|home| home.join(".config").join(&relative_path))
}

fn parse_quota_config(contents: &str) -> Result<QuotaConfig, String> {
    let json = subc_jsonc::jsonc_to_json(contents)?;
    serde_json::from_str(&json).map_err(|error| error.to_string())
}

/// The live config handle for the file at `path`, loaded once, and the
/// reloader that keeps it in step afterwards.
///
/// The first check runs here, before any provider exists, so the first
/// refresher turn already decides with what the file says. An absent,
/// unreadable or malformed file leaves the defaults, which disarm resets.
#[cfg(test)]
fn load_quota_config_file(path: &std::path::Path) -> (LiveQuotaConfig, ConfigReloader) {
    let live = LiveQuotaConfig::new(QuotaConfig::default());
    let reloader = start_file_config(path, live.clone());
    (live, reloader)
}

fn start_file_config(path: &std::path::Path, live: LiveQuotaConfig) -> ConfigReloader {
    let mut reloader = ConfigReloader::new(path.to_path_buf(), Box::new(parse_quota_config), live);
    if let Some(line) = reloader.check() {
        eprintln!("{line}");
    }
    reloader
}

async fn start_quota_settings(
    ack: &ModuleHelloAckBody,
    module: &str,
    path: Option<&std::path::Path>,
    writer: &mpsc::Sender<Frame>,
) -> Result<
    (
        LiveQuotaConfig,
        Option<ConfigReloader>,
        Option<managed_settings::Delivery>,
    ),
    ModuleError,
> {
    const NO_PATH: &str = "cannot resolve the quota config path; codex banked resets default OFF";
    if ack
        .subc_capabilities
        .iter()
        .any(|capability| capability == CONFIG_GATE_CAPABILITY)
    {
        let live = LiveQuotaConfig::daemon_managed();
        let Some(user_file) = path.and_then(std::path::Path::to_str) else {
            live.apply_managed(Err(NO_PATH.to_owned()));
            eprintln!("{LOG_TAG} warning: {NO_PATH}");
            return Ok((live, None, None));
        };
        let live = live.with_user_file(user_file_check(PathBuf::from(user_file)));
        let mut delivery =
            managed_settings::Delivery::new(module, live.clone(), ack.negotiated_ver);
        delivery.declare(user_file, writer).await?;
        Ok((live, None, Some(delivery)))
    } else {
        let live = LiveQuotaConfig::new(QuotaConfig::default());
        if path.is_none() {
            eprintln!("{LOG_TAG} warning: {NO_PATH}");
        }
        let reloader = path.map(|path| start_file_config(path, live.clone()));
        Ok((live, reloader, None))
    }
}

/// Whether the daemon can use the file that it takes the settings from.
fn user_file_check(file: PathBuf) -> UserFileCheck {
    Arc::new(move || match doctor::settings_problem(&file) {
        None => Ok(()),
        Some(problem) => Err(format!("the settings file {}", problem.what())),
    })
}

/// Look at the person's settings file every [`CONFIG_RELOAD_INTERVAL`] until
/// `cancel`, so that health and `savedResetUse` say in time that automatic
/// resets are off. Each use looks at the file itself, too.
fn spawn_user_file_check(
    live: LiveQuotaConfig,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(CONFIG_RELOAD_INTERVAL) => {}
            }
            let live = live.clone();
            let _ = tokio::task::spawn_blocking(move || live.check_user_file()).await;
        }
    })
}

/// Check the config file every [`CONFIG_RELOAD_INTERVAL`] until `cancel`.
///
/// The check runs on the blocking pool because it touches the filesystem; the
/// reloader is moved there and back rather than shared, since only this task
/// ever drives it.
fn spawn_config_reloader(
    reloader: Option<ConfigReloader>,
    cancel: CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    let mut reloader = reloader?;
    Some(tokio::spawn(async move {
        let mut interval = tokio::time::interval(CONFIG_RELOAD_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick is immediate, and startup has just checked.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = interval.tick() => {}
            }
            let checked = tokio::task::spawn_blocking(move || {
                let line = reloader.check();
                (reloader, line)
            })
            .await;
            match checked {
                Ok((back, line)) => {
                    reloader = back;
                    if let Some(line) = line {
                        eprintln!("{line}");
                    }
                }
                Err(error) => {
                    // The config in force stays as last applied; only later
                    // edits stop taking effect, so say so where it is noticed.
                    eprintln!(
                        "{LOG_TAG} warning: config reload stopped ({error}); edits to the quota \
                         config now need a restart"
                    );
                    return;
                }
            }
        }
    }))
}

async fn run(
    config: ModuleConfig,
    registration: Option<RegistrationChannel>,
    process_started_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), ModuleError> {
    let path = quota_config_path(&config.module_id);
    if let Some(path) = &path {
        if let Err(error) = settings_file::migrate(path) {
            eprintln!("{LOG_TAG} warning: could not migrate legacy quota settings: {error}");
        }
    }
    let channel_registration = registration.is_some();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut stream = connect_to_subc(&config.connection_file_path, registration, deadline).await?;
    let nonce = config
        .launch_nonce
        .as_ref()
        .map(|nonce| (nonce.value(), nonce.source()));
    let hello = hello_frame(&config.module_id, nonce, channel_registration)?;
    startup_step(deadline, "sending HELLO", async {
        write_frame(&mut stream, &hello)
            .await
            .map_err(|error| ModuleError::Message(error.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|error| ModuleError::Message(error.to_string()))
    })
    .await?;
    let ack = expect_hello_ack(&mut stream, deadline).await?;

    let (mut read_half, write_half) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel::<Frame>(EGRESS_BUFFER);
    let (quota_config, config_reloader, delivery) =
        start_quota_settings(&ack, &config.module_id, path.as_deref(), &tx).await?;
    let claims = channel_registration.then(|| ClaimMinter::new(&tx));

    // Held concretely as well as behind the trait: the health path reads this
    // client's own frame-drop counters, which the CredentialSource trait does
    // not expose because they are a property of THIS transport rather than of
    // credential lookup.
    let vault = Arc::new(
        VaultClient::new_with_claims(config.connection_file_path.clone(), claims.clone())
            .waiting_for_declared_permissions(),
    );
    // Process-lifetime consumption counters. Reset on restart like every other
    // process-lifetime metric here, which is why the AGES matter more than the
    // totals for an operator: a fresh process legitimately shows zero served.

    let credential_source: Arc<dyn CredentialSource> = vault.clone();
    let managed_config = delivery.is_some().then(|| quota_config.clone());
    let registry = Arc::new(Registry::with_defaults(
        quota_config,
        Some(credential_source),
    ));
    let samples = Arc::new(bus::QuotaSamples::new(registry.drop_page(None).await.epoch));
    let writer_samples = Arc::clone(&samples);
    let writer =
        tokio::spawn(async move { drain_writer(write_half, rx, &writer_samples.watches).await });
    let serve = Arc::new(ServeCounters {
        process_started_at,
        samples: Arc::clone(&samples),
        ..Default::default()
    });
    // The background refresher owns all provider fetching: the serving path
    // (usage.get) only ever reads the slot store, so route reads never block on
    // the network. Cancelled when the frame loop ends so the task never leaks.
    let refresher_cancel = registry.request_shutdown_token();
    let reload = spawn_config_reloader(config_reloader, refresher_cancel.clone()).or_else(|| {
        Some(spawn_user_file_check(
            managed_config?,
            refresher_cancel.clone(),
        ))
    });
    let publisher = samples.spawn_with_claims(
        config.connection_file_path.clone(),
        refresher_cancel.clone(),
        claims.clone(),
    );
    let notices = reset_notice::spawn(
        config.connection_file_path.clone(),
        claims.clone(),
        Arc::clone(&registry),
        refresher_cancel.clone(),
    );
    let refresher = {
        let registry = Arc::clone(&registry);
        let cancel = refresher_cancel.clone();
        tokio::spawn(async move {
            registry
                .refresh_loop_observed(cancel, |snapshot| samples.observe(snapshot))
                .await
        })
    };

    let loop_result = module_loop(
        &mut read_half,
        tx.clone(),
        claims.as_ref(),
        Arc::clone(&registry),
        Arc::clone(&vault),
        Arc::clone(&serve),
        delivery,
    )
    .await;
    if let Some(claims) = claims {
        claims.close();
    }
    drop(tx);

    // Stop the refresher and reap it before returning.
    refresher_cancel.cancel();
    let _ = refresher.await;
    let _ = publisher.await;
    let _ = notices.await;
    if let Some(reload) = reload {
        let _ = reload.await;
    }

    let writer_result = writer
        .await
        .map_err(|e| ModuleError::Message(e.to_string()));
    match (loop_result, writer_result) {
        (Err(loop_err), _) => Err(loop_err),
        (Ok(()), Ok(Ok(()))) => Ok(()),
        (Ok(()), Ok(Err(writer_err))) => Err(ModuleError::Message(writer_err.to_string())),
        (Ok(()), Err(join_err)) => Err(join_err),
    }
}

trait ModuleStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ModuleStream for T {}

fn registration_stream(channel: RegistrationChannel) -> std::io::Result<Box<dyn ModuleStream>> {
    #[cfg(unix)]
    {
        let stream = channel.into_unix_stream();
        stream.set_nonblocking(true)?;
        Ok(Box::new(tokio::net::UnixStream::from_std(stream)?))
    }
    #[cfg(windows)]
    {
        Ok(Box::new(channel.into_tokio_pipe_client()?))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = channel;
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

async fn startup_step<T>(
    deadline: tokio::time::Instant,
    stage: &str,
    action: impl std::future::Future<Output = Result<T, ModuleError>>,
) -> Result<T, ModuleError> {
    if tokio::time::Instant::now() >= deadline {
        return Err(ModuleError::Message(format!(
            "startup timed out while {stage}"
        )));
    }
    tokio::time::timeout_at(deadline, action)
        .await
        .map_err(|_| ModuleError::Message(format!("startup timed out while {stage}")))?
}

async fn connect_to_subc(
    connection_file_path: &PathBuf,
    registration: Option<RegistrationChannel>,
    deadline: tokio::time::Instant,
) -> Result<Box<dyn ModuleStream>, ModuleError> {
    let conn = connection_file::read(connection_file_path)
        .map_err(|e| ModuleError::Message(format!("reading connection file: {e}")))?;
    let mut stream: Box<dyn ModuleStream> = if let Some(channel) = registration {
        registration_stream(channel)
            .map_err(|e| ModuleError::Message(format!("adopting registration channel: {e}")))?
    } else {
        let endpoint = conn
            .endpoints
            .first()
            .ok_or_else(|| ModuleError::Message("connection file has no endpoints".into()))?;
        let addr = format!("{}:{}", endpoint.host, endpoint.port);
        Box::new(
            startup_step(deadline, "connecting to subc", async {
                TcpStream::connect(&addr)
                    .await
                    .map_err(|e| ModuleError::Message(format!("connect {addr}: {e}")))
            })
            .await?,
        )
    };
    startup_step(deadline, "authenticating with subc", async {
        authenticate_client(&mut stream, &conn, std::time::Duration::from_secs(2))
            .await
            .map_err(|e| ModuleError::Message(format!("authenticate: {e}")))
    })
    .await?;
    Ok(stream)
}

async fn module_loop<R>(
    read_half: &mut R,
    writer: mpsc::Sender<Frame>,
    claims: Option<&ClaimMinter>,
    registry: Arc<Registry>,
    vault: Arc<VaultClient>,
    serve: Arc<ServeCounters>,
    mut delivery: Option<managed_settings::Delivery>,
) -> Result<(), ModuleError>
where
    R: AsyncRead + Unpin,
{
    let result = async {
        loop {
            // A timeout must not cancel an in-progress read: its header or
            // some of its body may already have been consumed from the stream.
            let frame = {
                let read = std::pin::pin!(read_frame(read_half));
                let mut read = read;
                loop {
                    if let Some(deadline) = delivery
                        .as_ref()
                        .and_then(managed_settings::Delivery::deadline)
                    {
                        tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until(deadline) => {
                                if let Some(delivery) = &mut delivery {
                                    delivery.expire(&writer).await?;
                                }
                            }
                            frame = &mut read => break frame,
                        }
                    } else {
                        break read.await;
                    }
                }
            };
            let Some(frame) = frame.map_err(|e| ModuleError::Message(e.to_string()))? else {
                return Ok(()); // clean EOF: subc closed the connection.
            };
            if let Some(delivery) = &mut delivery {
                if delivery.handle(&frame, &writer).await? {
                    continue;
                }
            }
            if let Some(claims) = claims {
                if frame.header.channel == 0
                    && frame.header.epoch == 0
                    && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
                {
                    claims.dispatch(frame);
                    continue;
                }
            }
            if !handle_frame(frame, &writer, &registry, &vault, &serve).await? {
                return Ok(());
            }
        }
    }
    .await;
    serve.samples.watches.shutdown();
    result
}

async fn drain_writer<W>(
    write_half: W,
    mut rx: mpsc::Receiver<Frame>,
    watches: &UsageWatches,
) -> Result<(), ModuleError>
where
    W: AsyncWrite + Unpin,
{
    let mut writer = BufWriter::new(write_half);
    loop {
        let frame = tokio::select! {
            // Ordinary replies have priority over lossy notices. Watch queues
            // never occupy the bounded reply channel or await its capacity.
            biased;
            frame = rx.recv() => match frame {
                Some(frame) => frame,
                None => {
                    while let Some(frame) = watches.try_next() {
                        write_frame(&mut writer, &frame).await
                            .map_err(|e| ModuleError::Message(e.to_string()))?;
                    }
                    break;
                }
            },
            frame = watches.next() => frame,
        };
        write_frame(&mut writer, &frame)
            .await
            .map_err(|e| ModuleError::Message(e.to_string()))?;
        writer
            .flush()
            .await
            .map_err(|e| ModuleError::Message(e.to_string()))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| ModuleError::Message(e.to_string()))?;
    Ok(())
}

fn hello_frame(
    module_id: &str,
    nonce: Option<(&str, subc_os::LaunchNonceSource)>,
    channel_registration: bool,
) -> Result<Frame, ModuleError> {
    let body = serde_json::to_vec(&ModuleHelloBody {
        manifest: manifest(module_id, nonce.as_ref().map(|(_, source)| *source)),
        protocol_ver: PROTOCOL_VERSION,
        // Advertise health.check so the daemon actively probes us (capability-
        // gated: unadvertised = health "unknown", never probed). We answer L2
        // through the same frame path and report L3 domain health from the sweep.
        control_ops: Some(vec![
            MODULE_CONTROL_OP_HEALTH_CHECK.to_string(),
            CONFIG_REVIEW_OP.to_string(),
        ]),
        // The adopted channel already binds this spawn. Only a legacy HELLO
        // uses the nonce read from the daemon's handoff.
        launch_nonce: if channel_registration {
            None
        } else {
            nonce.map(|(value, _)| value.to_string())
        },
        module_capabilities: None,
        resume_token: None,
    })
    .map_err(ModuleError::Json)?;
    // Channel-0 control frame: epoch is always 0.
    Frame::build(FrameType::Hello, control_flags(), 0, 0, HELLO_CORR, body)
        .map_err(|e| ModuleError::Message(e.to_string()))
}

async fn expect_hello_ack<R>(
    reader: &mut R,
    deadline: tokio::time::Instant,
) -> Result<ModuleHelloAckBody, ModuleError>
where
    R: AsyncRead + Unpin,
{
    let frame = startup_step(deadline, "waiting for HELLO_ACK", async {
        read_frame(reader)
            .await
            .map_err(|e| ModuleError::Message(e.to_string()))?
            .ok_or_else(|| ModuleError::Message("connection closed before HELLO_ACK".into()))
    })
    .await?;
    match frame.header.ty {
        FrameType::HelloAck => serde_json::from_slice(&frame.body).map_err(ModuleError::Json),
        FrameType::Error => {
            let body =
                serde_json::from_slice::<ErrorBody>(&frame.body).map_err(ModuleError::Json)?;
            Err(ModuleError::Message(format!(
                "subc rejected HELLO: {} — {}",
                body.code, body.message
            )))
        }
        ty => Err(ModuleError::Message(format!(
            "unexpected frame {ty:?} awaiting HELLO_ACK"
        ))),
    }
}

/// Returns `Ok(false)` to stop the loop (graceful goodbye / EOF).
/// Counts of route requests this process answered and refused.
///
/// EVERY OTHER HEALTH METRIC THIS MODULE PUBLISHES IS PRODUCER-SIDE -- am I
/// fetching, am I fresh, is the refresher ticking. None of them answers whether
/// anything is READING. If every consumer on a host stopped dialling an hour ago
/// (route died, client wedged, their delivery plane starved), health would read
/// exactly as it does when all is well: ok, serving, blackout false. Perfectly
/// healthy and talking to nobody.
///
/// The queue-backed answer does not transfer here. A push surface can count rows
/// owed and undelivered; `usage.get` is PULL, so there is no owed row and no
/// undelivered anything -- the only evidence a consumer exists is that it asked.
///
/// SPLIT SERVED FROM REFUSED because `last_served_age` alone cannot separate
/// nobody-asked from asked-and-failed: a consumer whose every request is refused
/// (bad body, unknown method, unframeable reply) never advances a served
/// watermark, and looks identical to silence. With both, the three states an
/// operator triages -- quiet, consuming, failing-to-consume -- are each one read.
///
/// DELIBERATELY NOT AN ALARM. A host with nobody polling is a legitimate
/// configuration, so a "no consumers" degraded state would fire on every quiet
/// host and train the surface into noise. These are numbers for a reader who has
/// context this module cannot have; the producer reports, the reader judges.
/// The four header fields every route reply must echo, carried as one value.
///
/// They are not four independent arguments -- they are the identity of the
/// request being answered, and the daemon drops a reply that gets any of them
/// wrong as belonging to a stale binding. Bundling them means a new reply site
/// cannot pass three of four, and keeps the error helper under the argument
/// count where a reader stops tracking positional meaning.
#[derive(Debug, Clone, Copy)]
struct RouteReply {
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
}

#[derive(Debug, Default)]
struct ServeCounters {
    /// The refresher has no tick to date its stall from when it never started.
    process_started_at: chrono::DateTime<chrono::Utc>,
    /// Only daemon-attested route principals grant write access. Scope owners
    /// and client-supplied bind identities are not the calling module.
    observation_writers: Mutex<
        std::collections::HashMap<(u16, u32), quota_core::call_observations::ObservationWriter>,
    >,
    phone_reset_writers: Mutex<std::collections::HashSet<(u16, u32)>>,
    /// The only routes that may ask for a saved reset because work would stop.
    routing_routes: saved_reset_request::RoutingRoutes,
    samples: Arc<bus::QuotaSamples>,
    served: AtomicU64,
    refused: AtomicU64,
    /// Monotonic instant of the last answered request, for an age at read time.
    /// Ages are computed live rather than stored, so a stalled reporter cannot
    /// publish a frozen "seconds ago" that keeps looking recent.
    last_served: Mutex<Option<Instant>>,
    last_refused: Mutex<Option<Instant>>,
}

impl ServeCounters {
    fn record_served(&self) {
        self.served.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut slot) = self.last_served.lock() {
            *slot = Some(Instant::now());
        }
    }

    fn record_refused(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut slot) = self.last_refused.lock() {
            *slot = Some(Instant::now());
        }
    }

    fn age_secs(slot: &Mutex<Option<Instant>>) -> Option<u64> {
        slot.lock()
            .ok()
            .and_then(|guard| *guard)
            .map(|at| at.elapsed().as_secs())
    }
}

async fn handle_frame(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    registry: &Arc<Registry>,
    vault: &Arc<VaultClient>,
    serve: &Arc<ServeCounters>,
) -> Result<bool, ModuleError> {
    match frame.header.ty {
        FrameType::Ping if frame.header.channel == 0 => {
            let pong = Frame::build_with_version(
                frame.header.ver,
                FrameType::Pong,
                frame.header.flags,
                0,
                0,
                frame.header.corr,
                Vec::new(),
            )
            .map_err(|e| ModuleError::Message(e.to_string()))?;
            send(writer, pong).await?;
            Ok(true)
        }
        FrameType::Goodbye if frame.header.channel == 0 => Ok(false),
        FrameType::Goodbye => {
            serve
                .phone_reset_writers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&(frame.header.channel, frame.header.epoch));
            serve
                .observation_writers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&(frame.header.channel, frame.header.epoch));
            serve
                .routing_routes
                .close(frame.header.channel, frame.header.epoch);
            serve.samples.watches.close_route(&frame);
            Ok(true)
        }
        FrameType::Cancel => {
            serve.samples.watches.cancel(&frame);
            Ok(true)
        }
        FrameType::Request if frame.header.channel == 0 => {
            handle_control_request(frame, writer, registry, vault, serve).await?;
            Ok(true)
        }
        FrameType::Request => {
            let request = RouteRequest::read(frame);
            // Register watches in receive order: spawning registration would let
            // an immediately following CANCEL run before the watch exists.
            if request
                .body
                .as_ref()
                .is_ok_and(|body| body.method == USAGE_WATCH_OP)
            {
                handle_usage_request(request, writer, registry, serve).await?;
                return Ok(true);
            }
            // Data-plane request on a route channel. Spawn so a slow fetch never
            // head-of-line-blocks another route (ManagementSurface concurrency).
            let writer = writer.clone();
            let registry = Arc::clone(registry);
            let serve = Arc::clone(serve);
            tokio::spawn(async move {
                let _ = handle_usage_request(request, &writer, &registry, &serve).await;
            });
            Ok(true)
        }
        _ => Ok(true),
    }
}

async fn handle_control_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    registry: &Arc<Registry>,
    vault: &VaultClient,
    serve: &ServeCounters,
) -> Result<(), ModuleError> {
    // A body this module cannot decode is answered, not escalated. Returning an
    // error here propagates to the frame loop, which treats it as fatal and ends
    // the connection -- so one unrecognised control body would take the module
    // down, losing every provider's usage until the supervisor restarts it.
    //
    // This is reachable without anything being broken: the daemon may add a
    // control op, or a field to an existing one, and a module built against the
    // older definition cannot decode it. The daemon handles an error reply
    // gracefully -- it releases the route reservation and relays the message to
    // the consumer -- so answering leaves the module serving while the mismatch
    // is visible in the reply.
    let request = match serde_json::from_slice::<ModuleControlRequest>(&frame.body) {
        Ok(request) => request,
        Err(error) => {
            return send_control_error(
                writer,
                frame.header.ver,
                frame.header.corr,
                "invalid_control_body",
                &format!("control body not decodable: {error}"),
            )
            .await;
        }
    };
    let body = match request {
        ModuleControlRequest::RouteBind {
            route_channel,
            epoch,
            principal,
            identity,
            scope,
            ..
        } => {
            // The daemon's operator-app stamp rides beside the bind's own keys, so
            // it is read from the same body. An unreadable stamp grants nothing.
            let operator_app =
                serde_json::from_slice::<subc_protocol::peer::RouteBindPeer>(&frame.body)
                    .ok()
                    .and_then(|peer| peer.operator_app);
            let phone_allowed =
                saved_reset_caller_allowed(principal.as_ref(), Some(identity.harness.as_str()))
                    || operator_app_admission(operator_app.as_ref(), scope.is_some());
            let mut phones = serve
                .phone_reset_writers
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            phones.retain(|(channel, _)| *channel != route_channel);
            if phone_allowed {
                phones.insert((route_channel, epoch));
            }
            let observation_writer = match principal.as_ref() {
                Some(subc_protocol::Principal::Reserved { module_id }) => {
                    match module_id.as_str() {
                        "broca" => Some(quota_core::call_observations::ObservationWriter::Broca),
                        "claustrum" => {
                            Some(quota_core::call_observations::ObservationWriter::Claustrum)
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            let mut writers = serve
                .observation_writers
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            writers.retain(|(channel, _), _| *channel != route_channel);
            if let Some(observation_writer) = observation_writer {
                writers.insert((route_channel, epoch), observation_writer);
            }
            serve.routing_routes.bind(
                route_channel,
                epoch,
                saved_reset_request::is_routing(principal.as_ref()),
            );
            serde_json::to_vec(&ModuleControlResponse::RouteBindAck {})
        }
        ModuleControlRequest::HealthCheck {} => {
            // L3 domain health from the last usage sweep — cheap, no fetch. Only
            // a poisoned serving cache (a panicked serving task) is `failing`;
            // otherwise `ok`, because a provider degrading on a box without its
            // creds is this prober's normal state, carried as detail not status.
            serde_json::to_vec(&health_report(
                &registry.health(),
                vault,
                serve,
                &registry.call_observation_metrics(),
                registry.live_config(),
            ))
        }
    }
    .map_err(ModuleError::Json)?;
    // Channel-0 control reply: epoch is always 0.
    let response = Frame::build_with_version(
        frame.header.ver,
        FrameType::Response,
        control_flags(),
        0,
        0,
        frame.header.corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, response).await
}

/// Cap on request-supplied text echoed back in an error reply.
///
/// Generous next to any real method name, so a caller that mistyped one still
/// sees it in full. The bound exists for the case where the value is not a
/// method name at all.
const MAX_ECHOED_METHOD_BYTES: usize = 256;

/// Reply to a channel-0 control request with a canonical subc error.
///
/// `code` uses the daemon's own control vocabulary so the message is legible to
/// it and to whatever consumer the failure is relayed to.
async fn send_control_error(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    corr: u64,
    code: &str,
    message: &str,
) -> Result<(), ModuleError> {
    let body = serde_json::to_vec(&ErrorBody::new(code, message)).map_err(ModuleError::Json)?;
    // Channel-0 control reply: channel and epoch are always 0.
    let frame = Frame::build_with_version(ver, FrameType::Error, control_flags(), 0, 0, corr, body)
        .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, frame).await
}

/// The git commit this binary was built from, stamped by `build.rs`. Falls back
/// to "unknown" when the build could not resolve a repository.
const BUILD_COMMIT: &str = env!("CK_QUOTA_BUILD_COMMIT");

/// Map the core health snapshot onto the subc health-report wire shape. Status
/// ladder: `failing` when the slot store is poisoned (a serving/refresher task
/// panicked); `degraded` when the refresher loop is stalled (wedged/dead — its
/// last-known windows still serve, only freshness decays) or the vault gives
/// this module no permission at all, is locked or doesn't answer; otherwise `ok` with
/// per-provider staleness carried as opaque `detail`/`metrics`, because a
/// provider lacking local creds is this prober's normal resting state.
fn health_report(
    snapshot: &quota_core::health::HealthSnapshot,
    vault: &VaultClient,
    serve: &ServeCounters,
    call_metrics: &quota_core::call_observations::CallObservationMetrics,
    live_config: Option<&LiveQuotaConfig>,
) -> HealthAnswer {
    let status = if snapshot.is_failing() {
        HealthStatus::Failing
    } else if snapshot.is_degraded() {
        HealthStatus::Degraded
    } else {
        HealthStatus::Ok
    };
    let quota_config_status = live_config.map(LiveQuotaConfig::status);
    let held_back = quota_config_status
        .as_ref()
        .and_then(|status| status.held_back_by_user_file.as_deref());
    let detail = if snapshot.cache_poisoned {
        Some("slot store mutex poisoned: a serving/refresher task panicked".to_string())
    } else if snapshot.refresher_stalled {
        Some(match snapshot.last_tick_age {
            Some(age) => format!("refresher stalled: last tick {}s ago", age.as_secs()),
            None => "refresher never ticked since startup".to_string(),
        })
    } else if snapshot.vault_denies_access() {
        Some(format!(
            "The Credential Vault doesn't let Usage Limits read any sign-in, so limits are \
             missing. {} providers are read without it.",
            snapshot.serving()
        ))
    } else if snapshot.vault_locked() {
        Some(
            "The Credential Vault is locked, so limits are missing or old. Run `ck auth unlock`."
                .to_string(),
        )
    } else if snapshot.vault_silent {
        Some("The Credential Vault doesn't answer, so limits are missing.".to_string())
    } else if let Some(problem) = held_back {
        Some(format!(
            "No saved reset is used by itself, because {problem}. `ck doctor` names the file."
        ))
    } else if !snapshot.degraded.is_empty() || snapshot.serving() < snapshot.providers_total {
        // Serving first, then the number an operator should act on, then the
        // ones that are merely not set up here. Leading with degraded made the
        // line read as an alarm on every host, because most adapters have no
        // credential on any given machine.
        //
        // The cookie count is narrower still -- only browser logins that went
        // stale, excluding never having logged in -- so it keeps its own clause
        // rather than being rendered in parallel with the others.
        Some(format!(
            "{} serving, {} degraded, {} unconfigured of {}; {} of {} cookie logins stale",
            snapshot.serving(),
            snapshot.degraded.len(),
            snapshot.unconfigured.len(),
            snapshot.providers_total,
            snapshot.cookie_logins_stale.len(),
            snapshot.cookie_cohort_total,
        ))
    } else {
        None
    };
    let mut metrics = json!({
        // The commit this binary was built from. The module is supervised and
        // long-lived, so the repository's HEAD says nothing about what is actually
        // serving — a fix can be merged and green while an older binary still runs.
        // Reporting it here makes "is the deployed build current?" answerable from
        // the RUNNING process, which a file's modification time cannot establish.
        "buildCommit": BUILD_COMMIT,
        // CONSUMPTION, not production. Every other field here answers "am I
        // producing correctly"; these four answer "is anyone reading", which
        // nothing else on this surface could. A host whose consumers all stopped
        // dialling an hour ago reports identically to a healthy one on every
        // other metric -- serving, fresh, blackout false, refresher ticking.
        //
        // NOT ALARMED, and that is deliberate. A host with nobody polling is a
        // legitimate configuration, so degrading on it would fire everywhere and
        // train the surface into noise. These are for a reader who has context
        // the producer cannot: the module reports, the operator judges.
        //
        // Served and refused are SEPARATE because an age alone cannot tell
        // nobody-asked from asked-and-failed -- a consumer whose every request is
        // refused never advances the served watermark and looks like silence.
        // With both, quiet / consuming / failing-to-consume are each one read.
        //
        // Ages are computed at read time from a stored instant rather than
        // stored as numbers, so a stalled reporter cannot publish a frozen
        // "seconds ago" that keeps looking recent.
        "usageRequestsServed": serve.served.load(Ordering::Relaxed),
        // Something on this computer or its network opens encrypted connections and
        // signs them again: a provider was reached only through the computer's own
        // certificate list. Says whether a connection fault can have that cause.
        "connectionsInspected": quota_core::http::connections_are_inspected(),
        "usageRequestsRefused": serve.refused.load(Ordering::Relaxed),
        "lastServedAgeSecs": ServeCounters::age_secs(&serve.last_served),
        "lastRefusedAgeSecs": ServeCounters::age_secs(&serve.last_refused),
        "providersTotal": snapshot.providers_total,
        "fresh": snapshot.fresh,
        "stale": snapshot.stale,
        // Monotonic count of stale-serving EPISODES since process start, beside
        // the instantaneous `stale` gauge above. A slot entering stale-serving
        // from any other status is one episode; a slot that stays stale across
        // many refresh turns is still one. This is the trace a transient failure
        // that resolves between two polls would otherwise leave nowhere: `stale`
        // returns to zero while this stays at one. NOT part of the conservation
        // identity -- it counts events over time, not members of a population.
        "staleEpisodes": snapshot.stale_episodes,
        // How those episodes were distributed. The total above says how many;
        // this says how they were spread, and only the pair separates one
        // marginal upstream from an environmental wobble -- seventeen episodes
        // over ten lanes and seventeen on one lane want opposite responses.
        //
        // Replaced a set of NAMES, which saturated: every serving lane flaps
        // eventually, so after enough uptime it listed all of them and stopped
        // discriminating. Counts keep working at any uptime.
        //
        // Membership is since boot, so a provider here is usually healthy now.
        // Not part of the conservation identity.
        "staleEpisodesByProvider": snapshot.stale_episodes_by_provider,
        // Upstream fetches dispatched per provider since process start. Counted
        // before the result is known, and separate from `usage.observe` readings.
        "fetchAttemptsByProvider": snapshot.fetch_attempts_by_provider,
        // The counters say WHETHER and this says WHY. Flattened into one string
        // rather than nested, because these metrics are read at a glance in a
        // terminal and an operator chasing a climbing count wants the account and
        // the class on the line they are already looking at.
        "lastStaleEpisode": snapshot.last_stale_episode.as_ref().map(|episode| {
            format!(
                "{} {} {} [{}] at {}",
                episode.provider,
                episode.account.as_deref().unwrap_or("<unattributed>"),
                episode.class.unwrap_or("<no class>"),
                // The class categorises, this says what the upstream actually
                // answered. A 429 and a dropped connection are the same class and
                // want opposite responses.
                episode.message.as_deref().unwrap_or("<no message>"),
                // The SAME formatter quota-core uses for every published
                // timestamp, not a second one configured to match. One instant
                // must have one spelling, and two formatters agreeing today is
                // not the same as one formatter.
                quota_core::rfc3339_canonical(episode.at)
            )
        }),
        "staleSlots": snapshot.stale_slots.iter().map(|slot| json!({
            "provider": slot.provider,
            "account": slot.account,
            "class": slot.class,
            "message": slot.message,
            "retryCount": slot.retry_count,
            "failingForSecs": slot.failing_for.as_secs(),
            "nextAttemptInSecs": slot.next_attempt_in.as_secs(),
        })).collect::<Vec<_>>(),
        "staleSlotsTruncated": snapshot.stale_slots_truncated,
        // How many times an account's used percent went DOWN, per provider.
        //
        // NAMED FOR THE OBSERVATION, NOT THE INFERENCE. A window rollover, a
        // redeemed reset credit, a goodwill grant, a plan change and an upstream
        // correction all look identical from here, so calling these "resets"
        // would state a cause nothing measured. The one cause this module could
        // attribute is its own redemptions, and that belongs with a consumable
        // record rather than a counter.
        //
        // Exists to answer a design question before the record asked for on
        // insula#5 gets built: whether a 60-second poll sees these at all.
        "quotaDropsByProvider": snapshot.quota_drops_by_provider,
        // How many of those were seen across a CONTINUOUS poll interval; the
        // rest were inferred across a gap and understate what happened -- a drop
        // plus later consumption reads smaller than it was, and a drop followed
        // by a re-fill reads as nothing. The RATIO is the finding: if most are
        // inferred, a consumable record has to carry that on every row.
        "quotaDropsObservedContinuously": snapshot.quota_drops_observed_continuously,
        // The denominator the drop counts were missing: comparisons that RAN and
        // found nothing. Without it a low drop count reads identically whether
        // the host was quiet or nothing was comparable.
        "callObservationsApplied": call_metrics.applied,
        "callObservationsIgnored": call_metrics.ignored,
        "quotaComparisonsNoDrop": snapshot.quota_comparisons_no_drop,
        // Readings that could not be compared, by reason. A long run of
        // `prior_reading_was_an_error` is a credential problem wearing the shape
        // of a quiet host -- an 84-minute latch produces hundreds of these and is
        // silence in every other measure.
        "quotaNotComparable": snapshot.quota_not_comparable,
        // Providers whose first fetch has not completed. The refresher admits a
        // bounded number of fetch units per turn, so after a start the providers
        // beyond that cap are queued for several turns -- ordinary, not a fault.
        // Published because the conservation identity under-sums without it, and
        // an identity that is briefly false after every restart trains its reader
        // to ignore the imbalance that matters.
        "pending": snapshot.pending,
        // Providers somebody can act on: a credential exists and is failing.
        // Kept apart from `unconfigured` so a consumer can alert on this being
        // non-empty, which is not possible when the two are one number.
        "degraded": snapshot.degraded,
        // Providers with no credential source on this host -- the expected state
        // for most adapters on most machines. Published by name rather than
        // omitted so the conservation identity still accounts for them.
        "unconfigured": snapshot.unconfigured,
        // Registered providers that resolved no credential handle, so they appear
        // in none of the counts above. Reported by name so the buckets can be
        // reconciled against providersTotal rather than silently under-summing.
        "withoutHandles": snapshot.without_handles,
        // Frames this module's own vault client read off the wire and discarded.
        //
        // Both classes are correct to drop -- a reply whose caller has gone, and
        // one arriving for a caller from a previous connection -- but a silent
        // drop and a peer that never answered produce the same observable, a
        // call that waits and times out. Those two have opposite
        // investigations, so the counts are published rather than logged: a
        // non-zero value says the frames reached this process.
        //
        // Ordinary in small numbers around a daemon restart. A rising
        // `vaultUnmatchedDrops` while nothing is restarting is the one worth
        // asking about, because it means replies are arriving that no caller is
        // waiting for.
        "vaultUnmatchedDrops": vault.unmatched_terminal_drops(),
        "vaultListWatch": vault.vault_list_watch(),
        "vaultListReads": vault.vault_list_reads(),
        "vaultStaleGenerationDrops": vault.stale_generation_drops(),
        // Vault connections this process has established. 1 means the first is
        // still in use; each increment is a reconnect after a transport failure.
        // There is no idle timeout or maximum lifetime, so a healthy connection
        // is held for the life of the process.
        //
        // Diagnostic rather than a health signal. It exists because an incident
        // was not narrowable without it: a re-sealed vault record kept being
        // published with its pre-re-seal verdict until a restart, and a restart
        // is the one event in such a timeline that establishes a NEW connection.
        // "Did the connection change?" previously required reading the source.
        "vaultConnectionsEstablished": vault.connections_established(),
        // Auth failures this process has reported to the vault, each of which
        // LATCHES the credential record: the vault marks it needs_reauth, and
        // nothing clears that but a human logging in.
        //
        // PUBLISHED BECAUSE IT IS THE ONLY OUTBOUND EFFECT HERE THAT IS NOT A READ,
        // and it had no counter while four transport diagnostics did. When an
        // account is found dark the first question is whether this module latched
        // it or the credential died on its own -- and the report is
        // fire-and-forget, so nothing else in the process records it either. A ZERO
        // is the load-bearing reading: it rules this module out.
        "vaultAuthFailuresReported": quota_core::credential_source::auth_failures_reported(),
        // Route opens refused because the credential module was still warming,
        // each of which the client retried on the next tick rather than treating
        // as a dead credential.
        //
        // PUBLISHED BECAUSE THE RETRY IS SILENT ON SUCCESS. The lane recovers and
        // leaves no trace, so "the retry worked" and "that code path has never
        // executed" are the same observable from outside, and they send a reader
        // in opposite directions. An issue filer watched five daemon restarts
        // trying to witness this from the outside and could not separate a clean
        // miss from a silent hit.
        //
        // Rising during a daemon restart is the mechanism working. Rising while
        // nothing is restarting is the reading worth asking about. Flat zero
        // across a restart says the race did not occur -- not that the retry
        // failed, which is the distinction the silence used to erase.
        "vaultRouteWarmingRetries": vault.route_warming_retries(),
        "cookieCohortTotal": snapshot.cookie_cohort_total,
        "cookieLoginsStale": snapshot.cookie_logins_stale,
        // Providers holding a credential that reaches no account while their
        // other accounts serve. Published because nothing else on this surface
        // can express it: the provider is genuinely healthy, so it counts as
        // fresh and every other number here reads normal. It is the state a
        // handle enters when its credential is deleted and the handle is left
        // configured, and it does not clear on its own.
        "handlesWithoutAccount": snapshot.handles_without_account,
        // The installed scoped inventory is the authority the refresher used for
        // this process. External checkers read it back here because their direct
        // daemon connection has no reserved principal and cannot enumerate the
        // grant itself.
        "scopedCredentialIds": snapshot.scoped_credential_ids,
        // A failed list retains the preceding inventory. Publishing both the
        // failure and that inventory's age prevents a retained set from looking
        // like a current authoritative enumeration.
        "vaultEnumerationFailure": snapshot.vault_enumeration_failure,
        "retainedVaultSnapshotAgeSecs": snapshot
            .retained_vault_snapshot_age
            .map(|d| d.as_secs()),
        // A refused credential-to-provider mapping can make a provider family
        // unverifiable before any usage row exposes the problem, so the lane
        // checker receives this warning alongside the inventory it evaluates.
        "vaultMappingWarning": snapshot.vault_mapping_warning,
        // `awaiting` means the vault is wired and has not answered an
        // enumeration yet, so every vault-aware provider is held back as
        // unfinished (listed in `withoutHandles`) instead of falling back to a
        // local lane. It normally lasts one turn; a host that stays here is
        // diagnosable only from this field, because its counts look exactly
        // like a host that holds no credentials.
        "vaultHandleState": snapshot
            .vault_handle_state
            .map(quota_core::vault_handles::VaultHandleState::as_str),
        "lastTickAgeSecs": snapshot.last_tick_age.map(|d| d.as_secs()),
        "refresherStalled": snapshot.refresher_stalled,
        // How long since ANY fetch last succeeded, and whether that has gone on
        // long enough to call the module degraded.
        //
        // `refresherStalled` watches the loop; these watch whether the loop
        // accomplishes anything, which is a different claim and was the one
        // nobody checked. On 2026-08-19 this module served 10-hour-old windows
        // with `lastTickAgeSecs` at 1 and every number here reading normal.
        //
        // Null when nothing has ever succeeded, which is the ordinary state of a
        // host holding credentials for none of these services.
        "lastFetchSuccessAgeSecs": snapshot.last_fetch_success_age.map(|d| d.as_secs()),
        "fetchBlackout": snapshot.fetch_blackout,
    });
    metrics.as_object_mut().unwrap().extend(
        json!({
            "callObservationsByWriter": call_metrics.by_writer,
            "callObservationsVouchedPrincipals": call_metrics.vouched_principals,
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    // The quota config in force NOW, which with live reload can differ from
    // what the file or daemon said when this process started. `loadedAt` is
    // the last usable apply; `lastError` is cleared by the next usable apply.
    // `null` for a registry with no config handle. Inserted after the literal
    // above only because that literal is at `json!`'s recursion limit.
    let quota_config = quota_config_status.as_ref().map(|status| {
        json!({
            "codexAutoUseResetsSecs": status.config.codex.auto_use_resets,
            "codexRedeemOnAccountWallMinResetSecs": status.config.codex.account_wall_min_reset_secs(),
            "codexResetsArmed": status.config.codex.is_enabled(),
            "claudeAutoUseResetsSecs": status.config.claude.auto_use_resets,
            "claudeResetsArmed": status.config.claude.is_enabled(),
            "source": match status.source {
                ConfigSource::Daemon => "daemon",
                ConfigSource::File => "file",
            },
            "loadedAt": status.loaded_at.map(quota_core::rfc3339_canonical),
            "lastError": status.last_error,
        })
    });
    metrics
        .as_object_mut()
        .unwrap()
        .insert("quotaConfig".to_string(), json!(quota_config));
    metrics
        .as_object_mut()
        .unwrap()
        .extend(serve.samples.metrics().as_object().unwrap().clone());
    let mut causes = Vec::new();
    if snapshot.cache_poisoned {
        causes.push(UsageCause::FailedInside.entry());
    }
    if snapshot.refresher_stalled {
        let since = snapshot
            .last_tick_wall_time
            .unwrap_or(serve.process_started_at);
        causes.push(
            UsageCause::ReadingsStopped {
                since: unix_millis(since).unwrap_or_default(),
            }
            .entry(),
        );
    }
    // Permission and lock verdicts take precedence over no usable answer.
    if snapshot.vault_denies_access() {
        causes.push(UsageCause::VaultNoAccess.entry());
    } else if snapshot.vault_locked() {
        causes.push(UsageCause::VaultLocked.entry());
    } else if snapshot.vault_silent {
        causes.push(UsageCause::VaultSilent.entry());
    }
    if held_back.is_some() {
        causes.push(UsageCause::ResetsHeldBack.entry());
    }
    HealthAnswer::new(HealthReport {
        status,
        detail,
        metrics: Some(metrics),
        summary: None,
    })
    .with_causes(Causes::new(causes).ok())
}

/// A request on a route channel. Its body is decoded once, here: which method,
/// and the parameters as text. Each operation decodes its own parameters, after
/// its caller is admitted.
struct RouteRequest {
    frame: Frame,
    body: serde_json::Result<UsageRequest>,
}

impl RouteRequest {
    fn read(frame: Frame) -> Self {
        Self {
            body: serde_json::from_slice(&frame.body),
            frame,
        }
    }
}

/// A request body: `{ "method": "usage.get", "params": { ... } }`.
#[derive(Deserialize)]
struct UsageRequest {
    method: String,
    #[serde(default = "no_params")]
    params: Box<RawValue>,
}

fn no_params() -> Box<RawValue> {
    RawValue::from_string("{}".into()).expect("an empty object is JSON")
}

impl UsageRequest {
    /// The parameters of one operation. Members that it doesn't know are ignored.
    fn params<T: serde::de::DeserializeOwned>(&self) -> serde_json::Result<T> {
        serde_json::from_str(self.params.get())
    }
}

#[derive(Deserialize)]
struct UsageGetParams {
    provider: Option<String>,
}

#[derive(Deserialize)]
struct UsageDropsParams {
    /// A sequence from a previous drop page. Absent means "everything retained".
    since: Option<u64>,
}

/// `usage.watch` takes none, but still refuses `params` that are no object.
#[derive(Deserialize)]
struct UsageWatchParams {}

#[derive(Deserialize)]
struct UsageObserveParams {
    #[serde(default)]
    observations: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct EventsGetParams {
    event_key: Option<String>,
    event_name: Option<String>,
}

#[derive(Deserialize)]
struct UseSavedResetParams {
    provider: Option<String>,
    account: Option<String>,
    request_id: Option<String>,
    /// On claude: which kind of saved reset to spend.
    kind: Option<String>,
    /// On codex: which person's seat to spend, for a workspace published one
    /// row per person.
    person_id: Option<String>,
}

async fn handle_usage_request(
    RouteRequest { frame, body }: RouteRequest,
    writer: &mpsc::Sender<Frame>,
    registry: &Arc<Registry>,
    serve: &Arc<ServeCounters>,
) -> Result<(), ModuleError> {
    let channel = frame.header.channel;
    // The route's binding epoch must be echoed on every reply, or the daemon
    // drops the frame as belonging to a stale binding of this channel slot.
    let epoch = frame.header.epoch;
    let corr = frame.header.corr;
    let ver = frame.header.ver;
    let reply = RouteReply {
        ver,
        channel,
        epoch,
        corr,
    };

    // Any call from AI Model Routing shows that it is running. From then on
    // insula uses a reset for waiting work only when routing asks for one.
    let routing = serve.routing_routes.contains(channel, epoch);
    if routing {
        registry.note_routing_call();
    }
    let request = match body {
        Ok(request) => request,
        Err(error) => return send_undecodable(writer, serve, reply, error).await,
    };
    if request.method == REQUEST_SAVED_RESET_OP {
        return saved_reset_request::answer(&request, routing, writer, registry, serve, reply)
            .await;
    }

    if request.method == USE_SAVED_RESET_OP {
        // Only the phone (daemon-attested reserved:callosum with a fed-phone:
        // harness) or a daemon-attested operator app (see `operator_app_admission`)
        // may spend. Check permission for this bound channel and epoch before
        // decoding mutation parameters.
        let admitted = serve
            .phone_reset_writers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&(channel, epoch));
        if !admitted {
            return send_route_error_body(
                writer,
                serve,
                reply,
                // Wording pinned by the published phone vectors (quota-phone-v2.1,
                // error-forbidden.json); the desktop admission is in the contract.
                reset_error_with_cause(
                    "forbidden",
                    "usage.use_saved_reset requires reserved:callosum with fed-phone: harness",
                    quota_core::causes::UsageCause::NotFromHere,
                ),
            )
            .await;
        }
        let params: UseSavedResetParams = match request.params() {
            Ok(params) => params,
            Err(error) => return send_undecodable(writer, serve, reply, error).await,
        };
        let Some(request_id) = params.request_id.filter(|id| valid_reset_request_id(id)) else {
            return send_route_error(
                writer,
                serve,
                reply,
                "invalid_request",
                "request_id must be 8-128 ASCII letters, digits or hyphens",
            )
            .await;
        };
        let (Some(provider), Some(account)) = (params.provider, params.account) else {
            return send_route_error(
                writer,
                serve,
                reply,
                "invalid_request",
                "provider and account are required",
            )
            .await;
        };
        // Claude has several kinds of saved reset, so a Claude spend must name
        // one, and its request ids are shorter than the general rule allows.
        // Codex has one kind and ignores `kind`.
        let kind = params.kind;
        if provider == quota_core::anthropic::PROVIDER_NAME {
            if !kind
                .as_deref()
                .is_some_and(|kind| quota_core::claude_resets::known_kind(kind).is_some())
            {
                let message = format!(
                    "kind is required for claude and must be one of {}",
                    quota_core::claude_resets::KINDS.join(", ")
                );
                if kind.is_none() {
                    return send_route_error_body(
                        writer,
                        serve,
                        reply,
                        reset_error_with_cause(
                            "invalid_request",
                            &message,
                            quota_core::causes::UsageCause::KindNeeded,
                        ),
                    )
                    .await;
                }
                return send_route_error(writer, serve, reply, "invalid_request", &message).await;
            }
            if !quota_core::claude_resets::valid_request_id(&request_id) {
                return send_route_error(
                    writer,
                    serve,
                    reply,
                    "invalid_request",
                    "a claude request_id must be at most 64 characters",
                )
                .await;
            }
        }
        // A Codex workspace published one row per person names the seat;
        // Claude accounts have no seats and ignore it.
        let person_id = params
            .person_id
            .filter(|_| provider == quota_core::codex::PROVIDER_NAME);
        return match registry
            .use_saved_reset(
                &provider,
                &account,
                person_id.as_deref(),
                &request_id,
                kind.as_deref(),
            )
            .await
        {
            Ok((outcome, redeemed_at, no_reset_left)) => {
                let mut body = saved_reset_reply(
                    outcome,
                    &request_id,
                    &quota_core::rfc3339_canonical(redeemed_at),
                    person_id.as_deref(),
                );
                if no_reset_left || outcome == quota_core::codex_resets::ConsumeOutcome::NoCredit {
                    body["result"]["causes"] =
                        json!(quota_core::causes::UsageCause::NoResetLeft { provider }
                            .to_wire(Some(quota_core::causes::Started::from("no"))));
                }
                let response = Frame::build_with_version(
                    ver,
                    FrameType::Response,
                    Flags::new(false, Priority::Interactive, false),
                    channel,
                    epoch,
                    corr,
                    serde_json::to_vec(&body).map_err(ModuleError::Json)?,
                )
                .map_err(|e| ModuleError::Message(e.to_string()))?;
                serve.record_served();
                send(writer, response).await
            }
            Err(error) => {
                send_route_error_body(
                    writer,
                    serve,
                    reply,
                    saved_reset_error_body(error, &provider),
                )
                .await
            }
        };
    }

    if request.method == "usage.observe" {
        // Refuse writers before decoding their rows, so even malformed observations
        // from an untrusted route cannot enter the row decoder.
        let observation_writer = serve
            .observation_writers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(channel, epoch))
            .copied();
        let Some(observation_writer) = observation_writer else {
            registry.record_forbidden_observation();
            return send_route_error(
                writer,
                serve,
                reply,
                "forbidden",
                "usage.observe requires reserved:broca or reserved:claustrum (vouched)",
            )
            .await;
        };
        let params: UsageObserveParams = match request.params() {
            Ok(params) => params,
            Err(error) => return send_undecodable(writer, serve, reply, error).await,
        };
        let result = registry.observe_calls(observation_writer, params.observations);
        // Reuse the poll observer: it owns both quota samples and watch notices.
        if result.accepted > 0 {
            serve
                .samples
                .observe(registry.usage_snapshot(None).await)
                .await;
        }
        let response = Frame::build_with_version(
            ver,
            FrameType::Response,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            corr,
            serde_json::to_vec(&json!({"result":result})).map_err(ModuleError::Json)?,
        )
        .map_err(|e| ModuleError::Message(e.to_string()))?;
        return send(writer, response).await;
    }

    if request.method == USAGE_WATCH_OP {
        if let Err(error) = request.params::<UsageWatchParams>() {
            return send_undecodable(writer, serve, reply, error).await;
        }
        return match serve.samples.watches.subscribe(&frame) {
            Ok(()) => Ok(()),
            Err((code, message)) => send_route_error(writer, serve, reply, code, message).await,
        };
    }

    if request.method == bus::EVENTS_GET {
        let params: EventsGetParams = match request.params() {
            Ok(params) => params,
            Err(error) => return send_undecodable(writer, serve, reply, error).await,
        };
        let body = serve.samples.events_get(
            params.event_key.as_deref().unwrap_or(""),
            params.event_name.as_deref().unwrap_or(""),
        );
        let response = Frame::build_with_version(
            ver,
            FrameType::Response,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            corr,
            serde_json::to_vec(&body).map_err(|e| ModuleError::Message(e.to_string()))?,
        )
        .map_err(|e| ModuleError::Message(e.to_string()))?;
        return send(writer, response).await;
    }

    if request.method == USAGE_DROPS_OP {
        let params: UsageDropsParams = match request.params() {
            Ok(params) => params,
            Err(error) => return send_undecodable(writer, serve, reply, error).await,
        };
        let page = registry.drop_page(params.since).await;
        let body = match serde_json::to_vec(&page) {
            Ok(body) => body,
            Err(error) => {
                return send_route_error(
                    writer,
                    serve,
                    reply,
                    "internal_error",
                    &format!("drop page not serializable: {error}"),
                )
                .await;
            }
        };
        let response = match Frame::build_with_version(
            ver,
            FrameType::Response,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            corr,
            body,
        ) {
            Ok(response) => response,
            Err(error) => {
                return send_route_error(
                    writer,
                    serve,
                    reply,
                    "internal_error",
                    &format!("drop page could not be framed: {error}"),
                )
                .await;
            }
        };
        return send(writer, response).await;
    }

    if request.method != USAGE_GET_OP {
        // The method name is echoed so the caller can see what was rejected, but
        // it comes from the request and nothing upstream bounds it. An error
        // reply large enough to exceed the frame limit cannot be built, and the
        // caller would be left with no reply at all -- turning a clear rejection
        // into a silent timeout, which is the outcome this surface promises
        // cannot happen.
        let echoed = quota_core::text::truncate_for_wire(&request.method, MAX_ECHOED_METHOD_BYTES);
        return send_route_error(
            writer,
            serve,
            reply,
            "unknown_method",
            &format!("unknown method '{echoed}', expected '{USAGE_GET_OP}', '{USAGE_WATCH_OP}', '{USAGE_DROPS_OP}', '{USE_SAVED_RESET_OP}', '{REQUEST_SAVED_RESET_OP}', 'usage.observe' or 'events_get'"),
        )
        .await;
    }

    let params: UsageGetParams = match request.params() {
        Ok(params) => params,
        Err(error) => return send_undecodable(writer, serve, reply, error).await,
    };
    let snapshot = registry.usage_snapshot(params.provider.as_deref()).await;

    // A reply that cannot be built must still be a reply. Both steps below can
    // fail on data rather than on programmer error -- the body is assembled from
    // upstream-derived strings, and the frame layer caps a body at 64 MiB -- and
    // returning the error here would leave the consumer with no response frame
    // at all, since the caller discards it to keep the loop alive. It would then
    // wait out its own timeout with nothing saying why, which is the one
    // outcome this surface promises cannot happen: every poll either answers or
    // names its failure.
    // `result` keeps its shape and meaning; `completeProviders` is a sibling key
    // beside it. Every consumer reads this envelope as an untyped value and
    // takes `result` out of it, so a new key is invisible until one chooses to
    // read it -- which is why this is additive rather than a second operation.
    // A second operation would have left the original serving path alive and
    // correct-looking forever, and that path is exactly the one that cannot say
    // whether an account is missing or gone.
    //
    // Shaped by the snapshot itself so a consumer's reference envelope and the
    // one served here cannot differ.
    let body = match serde_json::to_vec(&snapshot.to_envelope()) {
        Ok(body) => body,
        Err(error) => {
            return send_route_error(
                writer,
                serve,
                reply,
                "internal_error",
                &format!("usage response could not be serialized: {error}"),
            )
            .await;
        }
    };
    let response = match Frame::build_with_version(
        ver,
        FrameType::Response,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        body,
    ) {
        Ok(response) => response,
        Err(error) => {
            return send_route_error(
                writer,
                serve,
                reply,
                "internal_error",
                &format!("usage response could not be framed: {error}"),
            )
            .await;
        }
    };
    serve.record_served();
    send(writer, response).await
}

/// Answer a route request with an error frame, and count it as a refusal.
///
/// The counting lives HERE rather than at the six call sites because a return
/// site is easy to add without remembering the counter, and a refusal that is
/// not counted reads on the health surface as a request nobody made -- exactly
/// the confusion the counters exist to remove. Verified at the time of writing
/// that every caller is inside `handle_usage_request`, so this counts route
/// refusals only; a control-plane caller added later would need its own counter
/// rather than borrowing this one.
async fn send_route_error(
    writer: &mpsc::Sender<Frame>,
    serve: &Arc<ServeCounters>,
    reply: RouteReply,
    code: &str,
    message: &str,
) -> Result<(), ModuleError> {
    send_route_error_body(
        writer,
        serve,
        reply,
        serde_json::to_value(ErrorBody::new(code, message)).map_err(ModuleError::Json)?,
    )
    .await
}

async fn send_undecodable(
    writer: &mpsc::Sender<Frame>,
    serve: &Arc<ServeCounters>,
    reply: RouteReply,
    error: serde_json::Error,
) -> Result<(), ModuleError> {
    let message = format!("usage request body not decodable: {error}");
    send_route_error(writer, serve, reply, "invalid_request", &message).await
}

fn saved_reset_caller_allowed(
    principal: Option<&subc_protocol::Principal>,
    harness: Option<&str>,
) -> bool {
    matches!(principal, Some(subc_protocol::Principal::Reserved { module_id }) if module_id == "callosum")
        && harness.is_some_and(|harness| harness.starts_with("fed-phone:"))
}

/// Whether a route is an operator app (the desktop app) the daemon itself
/// recognised: an `operator_app` stamp on the bind, with no scope stamp.
///
/// It admits only `usage.use_saved_reset`, which spends real credit. Nothing a
/// caller sends can stand in for the stamp: a `direct` principal and a
/// harness name are both chosen by whatever process opened the route, so any
/// program running as the user could claim to be the desktop app.
/// The daemon sends the stamp only to a module declaring `operator-app/v1`,
/// and only for a connection it recognised from its compiled app table. Until
/// a daemon release turns that on, no route carries it and the desktop app
/// cannot spend: refusing is the safe direction for an operation that spends
/// money, so there is deliberately no fallback to the old rule. The 30-minute
/// per-account spend bound in the redemption journal applies to every caller.
fn operator_app_admission(
    operator_app: Option<&subc_protocol::peer::OperatorApp>,
    scoped: bool,
) -> bool {
    operator_app.is_some() && !scoped
}

fn valid_reset_request_id(id: &str) -> bool {
    (8..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn saved_reset_reply(
    outcome: quota_core::codex_resets::ConsumeOutcome,
    request_id: &str,
    redeemed_at: &str,
    person_id: Option<&str>,
) -> serde_json::Value {
    // Wrapped in `result` like every other route reply (`usage.get`,
    // `usage.observe`): clients unwrap `result` before decoding, and a bare
    // body reads as a lost reply even though the reset was spent.
    let mut result = json!({"outcome": outcome.as_code(), "request_id": request_id,
        "redeemed_at": redeemed_at});
    // Echoed only when the request named a person, so a reply to a request
    // without one keeps its bytes.
    if let Some(person_id) = person_id {
        result["person_id"] = json!(person_id);
    }
    json!({ "result": result })
}

fn saved_reset_error_body(
    error: quota_core::codex_resets::SavedResetError,
    provider: &str,
) -> serde_json::Value {
    use quota_core::codex_resets::SavedResetError::*;
    let claude = provider == quota_core::anthropic::PROVIDER_NAME;
    let refused = if claude {
        "Anthropic refused the saved reset"
    } else {
        "OpenAI refused the saved reset"
    };
    let (code, message) = match &error {
        UnsupportedProvider => (
            "unsupported_provider",
            "saved resets are supported only for codex and claude".to_string(),
        ),
        UnknownAccount => (
            "unknown_account",
            if claude {
                "no Claude credential matches this account"
            } else {
                "no Codex credential matches this account"
            }
            .to_string(),
        ),
        PersonRequired => (
            "person_required",
            "this account has one row per person; name the person_id".to_string(),
        ),
        RecentlyReset(_) | RecentlySpent(_) => (
            "recently_reset",
            "account has a reservation within 30 minutes".to_string(),
        ),
        ProviderCooldown(_) => (
            "recently_reset",
            "Anthropic reports this account's saved resets are cooling down".to_string(),
        ),
        ProviderRefused(_) | UndecidedRefusal(_) | ProviderDeclined { .. } => {
            ("provider_refused", refused.to_string())
        }
        ProviderUnavailable(_)
        | UnavailableRefusal(_)
        | ResetAnswerMissing(_)
        | ResetNotRecorded(_) => (
            "provider_unavailable",
            "saved reset is temporarily unavailable; retry the same request_id".to_string(),
        ),
        // The apps know this code: they keep the request's id and offer it again.
        LocalSourceUnavailable => (
            "provider_unavailable",
            "could not read local Codex config.toml; no request was sent".to_string(),
        ),
        InvalidRequest(message) => ("invalid_request", message.clone()),
    };
    // Structured details ride in subc's own `ErrorBody.detail` field, so any
    // reader decoding the fleet's error type (callosum's relay to the phone)
    // keeps them. A hand-added member of another name would be dropped.
    let cause = saved_reset_error_cause(&error, provider);
    let mut detail = match error {
        RecentlyReset(at) | RecentlySpent(at) => {
            Some(json!({"last_reset_at": quota_core::rfc3339_canonical(at)}))
        }
        ProviderCooldown(Some(until)) => {
            Some(json!({"cooldown_until": quota_core::rfc3339_canonical(until)}))
        }
        ProviderRefused(excerpt) | UndecidedRefusal(excerpt) => Some(json!({"excerpt": excerpt})),
        ProviderDeclined { result, reason } => Some(json!({"result": result, "reason": reason})),
        _ => None,
    };
    if let Some((cause, started)) = cause {
        detail.get_or_insert_with(|| json!({}))["causes"] = json!(cause.to_wire(Some(started)));
    }
    let mut body = ErrorBody::new(code, &message);
    if let Some(detail) = detail {
        body = body.with_detail(detail);
    }
    serde_json::to_value(body).expect("error bodies serialize")
}

fn reset_error_with_cause(
    code: &str,
    message: &str,
    cause: quota_core::causes::UsageCause,
) -> serde_json::Value {
    let body = ErrorBody::new(code, message).with_detail(json!({
        "causes": cause.to_wire(Some(quota_core::causes::Started::from("no"))),
    }));
    serde_json::to_value(body).expect("error bodies serialize")
}

/// What a provider said in words, from an already scrubbed excerpt of its
/// refusal. A code, a page or a body that isn't a message says nothing to a
/// person, so it isn't quoted.
fn provider_words(excerpt: &str) -> Option<String> {
    let excerpt = excerpt.trim();
    let said = if excerpt.starts_with(['{', '[']) {
        let body: serde_json::Value = serde_json::from_str(excerpt).ok()?;
        ["/error/message", "/message", "/detail", "/error"]
            .iter()
            .find_map(|at| body.pointer(at)?.as_str())?
            .to_owned()
    } else if excerpt.starts_with('<') {
        return None;
    } else {
        excerpt.to_owned()
    };
    let words: Vec<_> = said.split_whitespace().collect();
    let said: String = words
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    (words.len() > 1).then_some(said)
}

fn saved_reset_error_cause(
    error: &quota_core::codex_resets::SavedResetError,
    provider_id: &str,
) -> Option<(quota_core::causes::UsageCause, quota_core::causes::Started)> {
    use quota_core::{
        causes::{Program, Started, UsageCause},
        codex_resets::SavedResetError::*,
    };
    let provider = provider_id.to_owned();
    let (cause, started) = match error {
        UnknownAccount => (UsageCause::AccountGone, Started::NO),
        PersonRequired => (UsageCause::PersonNeeded, Started::NO),
        RecentlySpent(at) => (
            UsageCause::ResetUsedRecently {
                provider,
                until: at
                    .checked_add_signed(chrono::Duration::seconds(
                        quota_core::codex_resets::SPEND_BOUND_SECS,
                    ))
                    .and_then(quota_core::causes::unix_millis),
            },
            Started::NO,
        ),
        ProviderCooldown(until) => (
            UsageCause::ResetUsedRecently {
                provider,
                until: until.and_then(quota_core::causes::unix_millis),
            },
            Started::NO,
        ),
        ProviderRefused(excerpt) => (
            UsageCause::ResetRefused {
                provider,
                said: provider_words(excerpt),
            },
            Started::NO,
        ),
        // Claude's word for a plan that has no saved resets.
        ProviderDeclined {
            reason: Some(reason),
            ..
        } if reason == "tier" => (UsageCause::ResetNotOnPlan { provider }, Started::NO),
        // Another reason is a word for programs, not something said.
        ProviderDeclined { .. } | UnavailableRefusal(_) => (
            UsageCause::ResetRefused {
                provider,
                said: None,
            },
            Started::NO,
        ),
        UndecidedRefusal(_) | ResetAnswerMissing(_) => (
            UsageCause::ResetAnswerMissing { provider },
            Started::UNKNOWN,
        ),
        ResetNotRecorded(_) => (UsageCause::ResetNotRecorded { provider }, Started::YES),
        LocalSourceUnavailable => (
            UsageCause::LocalFileUnreadable {
                program: Program::Codex,
            },
            Started::NO,
        ),
        ProviderUnavailable(_) | RecentlyReset(_) | InvalidRequest(_) | UnsupportedProvider => {
            return None
        }
    };
    Some((cause, Started::from(started)))
}

async fn send_route_error_body(
    writer: &mpsc::Sender<Frame>,
    serve: &Arc<ServeCounters>,
    reply: RouteReply,
    body: serde_json::Value,
) -> Result<(), ModuleError> {
    serve.record_refused();
    let body = serde_json::to_vec(&body).map_err(ModuleError::Json)?;
    let frame = Frame::build_with_version(
        reply.ver,
        FrameType::Error,
        Flags::new(false, Priority::Interactive, false),
        reply.channel,
        reply.epoch,
        reply.corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, frame).await
}

async fn send(writer: &mpsc::Sender<Frame>, frame: Frame) -> Result<(), ModuleError> {
    writer
        .send(frame)
        .await
        .map_err(|_| ModuleError::Message("egress channel closed".into()))
}

fn control_flags() -> Flags {
    Flags::new(false, Priority::Passive, false)
}

/// The module's capability manifest: a ManagementSurface exposing `usage.get`.
///
/// Machine-global, so `identity_scope` is empty and the identity binding
/// requires nothing. Storage is declared `owns_schema: false` — the module keeps
/// only an in-memory TTL cache and owns no persistent schema (the manifest enum
/// has no none/ephemeral storage kind yet, so this is the honest expression).
/// The manifest's provenance, naming WHY a commit is absent when it can.
///
/// SEPARATE FROM `health.metrics.buildCommit`, and the separation is the whole
/// point. That stamp is HEAD and is documented as answering "is this build
/// missing commits" -- a build from a dirty tree carries the clean sha verbatim,
/// which is fine for a skew check and wrong here. `ManifestProvenance` is read as
/// an identity claim, so a sha that resolves to bytes which are not the running
/// bytes is a precise-looking wrong answer, and the contract's own rule is that
/// absence beats that at being believed.
///
/// THE ABSENCE NOW CARRIES ITS CAUSE. subc-protocol 0.21.0 added
/// `build_git_sha_absence_reason`, and this build had already distinguished the
/// causes internally -- `build.rs` has said since insula#12 that "it was dirty"
/// and "we could not look" are different facts -- while the wire had one channel,
/// so all of them arrived as the same silence.
///
/// THE RESIDUAL CASE IS DELIBERATELY UNSTATED, which is why this is a match
/// rather than one call. `build_provenance_from_source` defaults an absent sha to
/// `NeverDerived`, true of a build path that never derives one and FALSE of this
/// one: insula derives a sha on every build and occasionally cannot. Borrowing
/// the nearest variant would publish a confident wrong reason, which on an
/// identity surface is worse than publishing none -- so that case takes the older
/// constructor, which leaves the reason genuinely absent.
///
/// The attest-only-when-clean rule is NOT re-applied here. subc-protocol owns it
/// (`attestable_commit`); this passes what git said plus how to read it. Applying
/// it on both sides would be two producers of one decision, free to disagree in a
/// way nothing observes, since both answers are well-formed.
fn build_provenance(
) -> Result<subc_protocol::manifest::ManifestProvenance, subc_protocol::manifest::ProvenanceFormError>
{
    let lock = build_lock_digest();
    match git_sha_source(
        env!("CK_QUOTA_PROVENANCE_SOURCE"),
        env!("CK_QUOTA_PROVENANCE_HEAD"),
    ) {
        Some(source) => {
            subc_protocol::manifest::build_provenance_from_source(source, lock.as_deref(), None)
        }
        None => subc_protocol::manifest::build_provenance(None, lock.as_deref(), None),
    }
}

/// Map the build's classification onto the wire vocabulary.
///
/// SPLIT OUT SO IT CAN BE DRIVEN. `build_provenance` reads its inputs with
/// `env!`, which is fixed at compile time, so a test of that function can only
/// ever exercise the one classification this build happened to have. A test
/// written against the library call instead proves subc-protocol works and says
/// nothing about whether THIS module classifies correctly -- mutating the dirty
/// arm to `None` reddened nothing until this split existed.
///
/// `None` means "state no reason". Reached by "undeterminable" and by any value a
/// future `build.rs` adds: an unrecognised classification must not be forced into
/// the nearest variant, because every variant here asserts something specific
/// about the build machine.
fn git_sha_source<'a>(
    classification: &str,
    head: &'a str,
) -> Option<subc_protocol::manifest::BuildGitShaSource<'a>> {
    use subc_protocol::manifest::{BuildGitShaSource, GitTreeState};
    match classification {
        "clean" => Some(BuildGitShaSource::Git {
            revision: head,
            tree_state: GitTreeState::Clean,
        }),
        "dirty" => Some(BuildGitShaSource::Git {
            revision: head,
            tree_state: GitTreeState::Dirty,
        }),
        "no_git_dir" => Some(BuildGitShaSource::NoGitDir),
        _ => None,
    }
}

/// A digest of the resolved lockfile, hashed at build time.
///
/// NOT gated on tree cleanliness, unlike the sha. This is a change-detector
/// rather than an identity claim: it answers "are these two builds the same
/// dependency set", which stays true on a dirty tree where a commit does not.
/// That is what lets a development build still be told apart from another one
/// without claiming to be a commit it is not.
fn build_lock_digest() -> Option<String> {
    let raw = env!("CK_QUOTA_LOCK_DIGEST");
    (!raw.is_empty()).then(|| raw.to_string())
}

/// Map the accessor's answer onto the protocol's vocabulary for provenance.
///
/// Two enums because subc-os does not depend on subc-protocol. The subc-os enum
/// is `#[non_exhaustive]`, so a source added there is passed through by its own
/// wire name rather than forced into `fd` or `env`, which would each be a claim
/// about how this process was launched.
fn launch_nonce_source_wire(
    source: subc_os::LaunchNonceSource,
) -> subc_protocol::manifest::LaunchNonceSource {
    use subc_protocol::manifest::LaunchNonceSource as Wire;
    match source {
        subc_os::LaunchNonceSource::Fd => Wire::Fd,
        subc_os::LaunchNonceSource::Env => Wire::Env,
        other => Wire::from_wire_name(other.as_str()),
    }
}

/// `launch_nonce_source` is where this process read its launch nonce from, or
/// `None` when it has none; it is published in the manifest provenance.
/// The plain name the apps show for this module.
const DISPLAY_NAME: &str = "Usage Limits";

/// The project's name, capitalised like the other modules' names on the Settings page.
const MODULE_NAME: &str = "Insula";

/// Lucide icon name for the apps (a gauge, for usage against a limit).
const ICON: &str = "gauge";

fn manifest(
    module_id: &str,
    launch_nonce_source: Option<subc_os::LaunchNonceSource>,
) -> ModuleManifest {
    // Built through the builder rather than as a literal: `ModuleManifest` is
    // `#[non_exhaustive]` upstream, so a field added there becomes a compile
    // error here instead of a silent default. That is the point of the shape,
    // and the reason not to route around it.
    //
    // EVERY OPTIONAL IS PASSED EXPLICITLY, including the ones that are None.
    // The builder permits omitting them, and omitting `capabilities` would read
    // as "not reached yet" when it is a decision with a paragraph behind it. A
    // deliberate None and an unwritten one are identical on the wire and
    // opposite facts about the author.
    ModuleManifest::builder(module_id.to_string(), env!("CARGO_PKG_VERSION").to_string())
        .protocol_ver(PROTOCOL_VERSION)
        // BINDINGS OMITTED, TRUST TIER KEPT -- two decisions, and they were made as
        // one until 2026-09-06, which was the error.
        //
        // Until subc-protocol 0.19.0 both were REQUIRED positional arguments, so
        // this module had to state a storage binding whether or not it had storage.
        // It declared `StorageKind::Sqlite` with `scope: Project`. That was FALSE:
        // insula owns exactly one file, `redemptions.json`, written by temp-file
        // and rename, and reads Cursor's SQLite app store READ-ONLY as somebody
        // else's database. There has never been a SQLite database of ours to bind.
        // `StorageKind` has one variant, so under the old signature there was no
        // honest value available. Now that the field is optional, ABSENT is the
        // true answer and it is stated by omission.
        //
        // TRUST TIER IS DIFFERENT AND I DROPPED IT BY ASSOCIATION. `FirstParty` is
        // TRUE of this module -- it ships in the CortexKit fleet, from this
        // organisation, built by its release workflow. Both fields moved out of the
        // signature in the same upstream change, so they arrived at my editor
        // together and left together; the argument that justified dropping one (no
        // honest value exists) never applied to the other (an honest value exists
        // and it was already there).
        //
        // Restored, and the general shape is worth naming: WHEN A REFACTOR MOVES
        // SEVERAL THINGS AT ONCE, THE REFACTOR'S GROUPING IS NOT AN ARGUMENT ABOUT
        // THEIR CONTENT. Deciding them as a batch imports the upstream's reason for
        // grouping them, which was signature ergonomics rather than truth.
        //
        // Neither field is evaluated by the daemon on any production path
        // (documented at their setters, and the only `trust_tier` reads in
        // subc-core are test fixtures). That is exactly why a wrong value survives
        // here indefinitely -- no consumer branches on it, so no consumer notices --
        // and why the fix is to make each one true rather than to make both absent.
        .trust_tier(Some(TrustTier::FirstParty))
        // Insula runs no plugins or other people's programs. This has to be said:
        // the daemon never marks a module that leaves it out as one of its own.
        .hosts_third_party_code(false)
        // The name people see in the apps and `ck` listings, from the fleet's
        // agreed list of plain module names; the module id stays `insula`.
        .display_name(Some(DISPLAY_NAME.to_string()))
        .expect("the constant display name passes the protocol's validator")
        // The project's own name, shown under the plain name on the Settings page.
        .module_name(Some(MODULE_NAME.to_string()))
        .expect("the constant module name passes the protocol's validator")
        // The Lucide icon the apps draw beside the name on the Settings page.
        .icon(ICON)
        .expect("the constant icon name passes the protocol's validator")
    .provides(
        vec![ProviderRole::ManagementSurface {
            operations: vec![
                ManagementOperation {
                name: USAGE_GET_OP.to_string(),
                kind: ManagementOperationKind::Query,
                // One sentence, because this is discovery metadata a human reads
                // in a catalog listing rather than something a caller branches
                // on. It names the two properties that decide whether a consumer
                // can use this op at all: the read never blocks on a network
                // sweep, and the array it returns may be partial.
                description: Some(
                    "Cache-only read of per-account provider quota; never blocks on a fetch, so the array may be partial."
                        .to_string(),
                ),
                },
                ManagementOperation {
                    name: USAGE_WATCH_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Lossy quota-change notices on a held-open subscription; re-read usage.get on a notice or sequence gap.".to_string()),
                },
                ManagementOperation {
                    name: USAGE_DROPS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some(
                        "Recently observed decreases in an account's used percent, as a cursor-paged in-memory ring."
                            .to_string(),
                    ),
                },
                ManagementOperation {
                    name: "usage.observe".to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Accept Claude and Codex reply readings from reserved:broca and reserved:claustrum (vouched).".to_string()),
                },
                ManagementOperation {
                    name: USE_SAVED_RESET_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Redeem a Codex saved reset idempotently from an attested callosum phone route.".to_string()),
                },
                ManagementOperation {
                    name: REQUEST_SAVED_RESET_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Asked by reserved:striatum when work would stop: use one saved reset of the listed accounts, if insula's own rule allows it.".to_string()),
                },
                ManagementOperation {
                    name: bus::EVENTS_GET.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Fetch a retained quota sample body by event key and verify its digest.".to_string()),
                },
            ],
            config_schema: json!({ "type": "object" }),
            observability: Vec::new(),
            identity_scope: Vec::new(),
            // Cache reads are spawned on arrival (see handle_frame), so responses
            // may complete out of order even within one channel. Watches retain
            // only correlation-local state; they do not serialize route reads.
            // Declared from that behaviour rather than from
            // preference: claiming stricter ordering than the loop provides would
            // be a promise this module does not keep.
            concurrency: Concurrency::StatelessParallel,
        }]
    )
    // The daemon learns which operations are subscriptions only from this map.
    // Without it, a caller that subscribes to `usage.watch` through the daemon
    // (the iPhone app, via callosum) is refused as "not exposed", while a direct
    // connection's unflagged request still works because insula itself treats
    // the method as a subscription.
    .operation_delivery(std::collections::BTreeMap::from([(
        USAGE_WATCH_OP.to_string(),
        subc_protocol::manifest::OperationDelivery::WATCH,
    )]))
    // THIS MODULE DIALS ANOTHER, AND SAID OTHERWISE UNTIL 2026-09-06. Every vault
    // lane here opens a route to the credential vault and calls `credential.get`
    // (crates/quota-module/src/vault_client.rs), so an empty `consumes` was a
    // false claim of independence -- and unlike the storage binding, this one had
    // an honest value available the whole time.
    //
    // It survived for the reason the other two did: nothing evaluates it. The
    // daemon reads `consumes` on no production path, so an empty vector cost
    // nothing and produced no symptom. Found by taking a peer's manifest
    // correction ONE FIELD DOWN rather than treating my own two fixes as the end
    // of the class.
    //
    // `ServiceClient` rather than `ToolClient`: the vault is a service this module
    // calls for credentials, not a tool surface exposed to a model. The one fleet
    // precedent (astrocyte, naming broca and fusiform) uses the same variant for
    // the same relationship.
    //
    // Named by MODULE ID rather than by capability, and the id lives in ids.rs
    // where the dialling code reads it -- so a rename cannot leave this declaration
    // pointing at a module that no longer exists, which is exactly what the
    // ai-provider-quota -> insula flip did to three other call sites.
    .consumes(vec![ConsumerRole::ServiceClient {
        of: vec![
            ids::CREDENTIALS_MODULE_ID.to_string(),
            "ckbus".to_string(),
            ids::NOTICES_MODULE_ID.to_string(),
        ],
    }])
    .self_signals(Some(vec![
    // What this module does to the surfaces it reports on, so an analyst
    // measuring provider quota can subtract our own contribution.
    //
    // THE SECOND ENTRY IS WHY THIS FIELD HAS THE SHAPE IT DOES. The kinds
    // first proposed were all observers, and an observer's contribution can
    // be subtracted after the fact once its cadence is known. A MUTATOR has
    // already rewritten the surface's history for every later reader,
    // including ones who never heard of this module: a used-percent falling
    // to zero because we SPENT a banked credit is indistinguishable on the
    // wire from the provider resetting the window, and no consumer can undo
    // a credit we consumed.
        SelfSignalDeclaration {
            name: "provider_refresh".to_string(),
            kind: SelfSignalKind::Poller,
            effect: SelfSignalEffect::Observe,
            // Fixed interval, so a periodicity check finds it unaided.
            // Declared anyway, because "findable in principle" and "found by
            // the person who needed it" are different things.
            anchored_to: SignalAnchor::FixedInterval,
            cadence: Some(SignalCadence::Literal {
                interval_ms: quota_core::refresh::BASE_INTERVAL.as_millis() as u64,
            }),
            domain: Some("provider-usage".to_string()),
            note: Some(
                "Reads every configured provider's usage endpoint. It consumes no \
                 token quota and changes no quota state upstream, but each read \
                 spends the polled endpoint's own rate-limit budget, which some \
                 providers (Anthropic) enforce per account and share with every \
                 other client polling the same account."
                    .to_string(),
            ),
        },
        SelfSignalDeclaration {
            name: "vault_refresh_on_read".to_string(),
            kind: SelfSignalKind::Other("mutation".to_string()),
            // A mutation of ANOTHER module's state: the vault refreshes a
            // credential when a read asks for more remaining lifetime than it
            // has, and every insula read asks for the same floor. The refresh
            // mints a new record version and calls the provider's token
            // endpoint, and where refresh tokens are single-use it rotates them.
            effect: SelfSignalEffect::Mutate,
            anchored_to: SignalAnchor::Event {
                event: format!(
                    "a vault credential read with under {} s of lifetime left",
                    quota_core::credential_source::VAULT_READ_MIN_TTL_MS / 1000
                ),
            },
            cadence: Some(SignalCadence::Derived {
                source: format!(
                    "one read per credential every {} s (refresher base interval), \
                     each asking for at least {} s of lifetime: so roughly one \
                     refresh per token lifetime, in its last {} s",
                    quota_core::refresh::BASE_INTERVAL.as_secs(),
                    quota_core::credential_source::VAULT_READ_MIN_TTL_MS / 1000,
                    quota_core::credential_source::VAULT_READ_MIN_TTL_MS / 1000
                ),
            }),
            domain: Some("credential-vault".to_string()),
            note: Some(
                "insula's vault reads trigger the refresh of each refreshable \
                 credential it holds. Anyone measuring the vault's refresh cadence \
                 should subtract this series; the read principal is \
                 reserved:insula."
                    .to_string(),
            ),
        },
        SelfSignalDeclaration {
            name: "vault_auth_failure_report".to_string(),
            kind: SelfSignalKind::Other("mutation".to_string()),
            effect: SelfSignalEffect::Mutate,
            anchored_to: SignalAnchor::Event {
                event: "a provider answering HTTP 401 to a bearer the vault served"
                    .to_string(),
            },
            cadence: None,
            domain: Some("credential-vault".to_string()),
            note: Some(
                "Reports the 401 to the vault (credential.report_auth_failure), which \
                 marks the record stale and can lead to a refresh or needs_reauth. \
                 Only 401s are reported, never 403s, and never for cookie \
                 credentials. The count is published in health as \
                 vaultAuthFailuresReported."
                    .to_string(),
            ),
        },
        SelfSignalDeclaration {
            name: "codex_banked_reset_consume".to_string(),
            kind: SelfSignalKind::Other("mutation".to_string()),
            effect: SelfSignalEffect::Mutate,
            // EVENT-ANCHORED, which is what makes it inseparable by
            // measurement: it fires at the window's own boundary -- near a
            // credit's expiry, or at the rate-limit wall -- so it reproduces
            // the surface's grid exactly. A periodicity check cannot find
            // it, because it has no period of its own.
            anchored_to: SignalAnchor::Event {
                event: "codex quota window at the rate-limit wall, or a banked credit \
                        near expiry"
                    .to_string(),
            },
            // Config-resolved rather than constant: the arming threshold is
            // codex.auto_use_resets in quota settings, which apply while
            // the module runs, so the effective value is the last one the
            // reloader applied (health reports it under `quotaConfig`). Naming the
            // source rather than a number keeps the declaration from
            // claiming a cadence it cannot know.
            cadence: Some(SignalCadence::Derived {
                source: "codex.saved_resets in quota settings, or \
                         codex.auto_use_resets while that is absent, applied live; \
                         health.check quotaConfig reports the value in force"
                    .to_string(),
            }),
            domain: Some("provider-usage".to_string()),
            note: Some(
                "Spends a banked OpenAI reset credit, which ZEROES the account's used \
                 percent upstream. Off unless codex.saved_resets or the older \
                 auto_use_resets asks for it. While auto_use_resets is \
                 engaged, the entry publishes usedPercent 0 beside the real figure in \
                 rawUsedPercent -- that pair is the per-observation discriminator, and \
                 it is on the wire whether or not this declaration is read."
                    .to_string(),
            ),
        },
        SelfSignalDeclaration {
            name: "claude_saved_reset_consume".to_string(),
            kind: SelfSignalKind::Other("mutation".to_string()),
            effect: SelfSignalEffect::Mutate,
            anchored_to: SignalAnchor::Event {
                event: "a Claude saved reset that ends soon, or every Claude account at \
                        its limit"
                    .to_string(),
            },
            cadence: Some(SignalCadence::Derived {
                source: "claude.saved_resets in quota settings, or \
                         claude.auto_use_resets while that is absent, applied live; \
                         health.check quotaConfig reports the value in force"
                    .to_string(),
            }),
            domain: Some("provider-usage".to_string()),
            note: Some(
                "Spends a saved Claude reset, which lowers the account's used percent \
                 upstream before the window's own reset time. Off unless \
                 claude.saved_resets or the older claude.auto_use_resets asks for \
                 it. Nothing on the reading marks it: \
                 usedPercent is Claude's own figure, and savedResets drops by one."
                    .to_string(),
            ),
        },
    ]))
    // Built through `build_provenance` rather than as a struct literal, and that
    // is the difference between declaring these facts and declaring them in a
    // form anyone can join on. The literal still compiles, so nothing forced
    // this -- it would simply keep publishing a 12-hex sha beside other modules'
    // 40-hex ones, which can never compare equal and read as permanent drift
    // rather than as a format difference. Reported against this module as
    // iceteaSA #87.
    //
    // ON A FORM ERROR THE WHOLE BLOCK IS OMITTED, not defaulted and not fatal: a
    // build that cannot state a conforming fact should say nothing, exactly as a
    // build that could not establish the fact at all does.
    //
    // `build_git_sha` is NOT `health.metrics.buildCommit`, and an earlier version
    // reused it. That stamp is HEAD, so a dirty build carries a clean sha --
    // correct for the skew check it serves and wrong for an identity claim.
    // Reported on insula#12.
    //
    // `store_schema_version` is None as an ABSENT FACT rather than an unfilled
    // blank: this module owns no persistent store. `wire_crate_version` is filled
    // by the constructor from the linked crate, so it is no longer ours to pass.
    //
    // `launch_nonce_source` says how the running process got its launch nonce:
    // `fd` from the daemon's pipe, `env` from the environment copy that is being
    // retired, absent when there is none. It is what shows a census that this
    // module has moved to the pipe, so it must follow the actual read.
    .provenance(build_provenance().ok().map(|provenance| {
        provenance.with_launch_nonce_source(launch_nonce_source.map(launch_nonce_source_wire))
    }))
    .capabilities(Some(CapabilityDeclarations {
        // `bind-no-project/v1`: insula reads no project field from `route.bind`.
        // Every op answers machine-wide quota keyed on accounts, and admission
        // reads the attested principal and the scope's agent, never a folder.
        // Declaring it tells the daemon to stop filling a project in for us.
        //
        // The daemon VALIDATES this block before accepting a HELLO, so an
        // inaccurate entry is a module that does not come up. The tempting
        // `requires` on the credential vault stays out: this module degrades
        // rather than fails without it (local lanes keep fetching, and the vault
        // client retries a refused route indefinitely by design), and an
        // unsatisfied requirement's effect on admission is unverified.
        //
        // `operator-app/v1` asks the daemon to stamp a route opened by a
        // recognised operator app; it's the only proof `usage.use_saved_reset`
        // accepts from the desktop app (see `operator_app_admission`).
        provides: vec![
            subc_protocol::scope::BIND_NO_PROJECT_CAPABILITY.to_string(),
            subc_protocol::peer::OPERATOR_APP_CAPABILITY.to_string(),
            "doctor/v1".to_string(),
        ],
        requires: Vec::new(),
        must_never_reach: Vec::new(),
    }))
    .provider_declarations(Some(provider_declarations()))
    .build()
}

/// What insula asks of two other modules. The daemon passes it on for a
/// first-party module, so a new installation works without a permission or a
/// settings line that somebody has to add by hand.
///
/// - The vault: `read` on model logins and keys, on browser sign-ins, and on
///   voice and media keys (`media-provider`). `read`
///   also covers listing, watching and reporting a dead one. An
///   `apikey:openai-session` key is in none of those categories and keeps its own grant
///   (see docs/credentials.md).
/// - Connected Devices: paired phones and apps may read the usage, and phones
///   may use a saved reset. `usage.use_saved_reset` checks its caller again and
///   refuses a paired app, so that one isn't offered to it. The titles and
///   descriptions stand where a person switches off what a device may do; the
///   longest it shows are 60 and 120 characters.
fn provider_declarations() -> subc_protocol::provider_declarations::ProviderDeclarations {
    let operation = |name: &str, audience: &[&str], title: &str, description: &str| {
        serde_json::json!({
            "surface": "management", "name": name, "audience": audience,
            "title": title, "description": description,
        })
    };
    [
        (
            ids::CREDENTIALS_MODULE_ID,
            serde_json::json!({"v": 1, "grants": DECLARED_CATEGORIES
                .map(|category| serde_json::json!({"category": category, "operation": "read"}))}),
        ),
        (
            "callosum",
            serde_json::json!({"version": 1, "phone_operations": [
                operation(
                    USAGE_GET_OP,
                    &["app", "phone"],
                    "See usage limits",
                    "Read how much of each AI plan is used, and the credit that is left.",
                ),
                operation(
                    USAGE_WATCH_OP,
                    &["app", "phone"],
                    "Follow usage limits",
                    "Hear at once when a usage limit changes.",
                ),
                operation(
                    USE_SAVED_RESET_OP,
                    &["phone"],
                    "Use a saved reset",
                    "Use one of an account's saved resets. This can't be undone.",
                ),
            ]}),
        ),
    ]
    .into_iter()
    .map(|(module, declaration)| match declaration {
        serde_json::Value::Object(declaration) => (module.to_string(), declaration),
        _ => unreachable!("each declaration above is an object"),
    })
    .collect()
}

fn parse_subc_arg(args: impl IntoIterator<Item = OsString>) -> Result<PathBuf, ModuleError> {
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--subc" {
            let value = args
                .next()
                .ok_or_else(|| ModuleError::Message("--subc requires a value".into()))?;
            return Ok(PathBuf::from(value));
        }
        if let Some(raw) = arg.to_str().and_then(|a| a.strip_prefix("--subc=")) {
            if raw.is_empty() {
                return Err(ModuleError::Message("--subc= requires a value".into()));
            }
            return Ok(PathBuf::from(raw));
        }
        // Ignore unknown args (e.g. --connection-file) for forward-compat with
        // supervised launch conventions.
    }
    Err(ModuleError::Message(
        "--subc <connection-file> is required".into(),
    ))
}

#[derive(Debug)]
enum ModuleError {
    Message(String),
    Json(serde_json::Error),
}

impl fmt::Display for ModuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(m) => write!(f, "{m}"),
            Self::Json(e) => write!(f, "json: {e}"),
        }
    }
}

impl Error for ModuleError {}

#[cfg(test)]
mod health_cause_tests;

#[cfg(test)]
mod tests {
    #[test]
    fn only_words_of_a_provider_are_quoted() {
        for (excerpt, said) in [
            ("No reset is left.", Some("No reset is left.")),
            (" Two\n lines ", Some("Two lines")),
            (
                r#"{"error":{"message":"Not on this plan"}}"#,
                Some("Not on this plan"),
            ),
            (
                r#"{"detail":"Try again tomorrow"}"#,
                Some("Try again tomorrow"),
            ),
            (r#"{"detail":{"code":"no_credit"}}"#, None),
            (r#"{"error":"no_credit"}"#, None),
            (r#"{"message":"cut off in the mid"#, None),
            ("<html><body>Forbidden here</body>", None),
            ("tier", None),
            ("", None),
        ] {
            assert_eq!(provider_words(excerpt).as_deref(), said, "{excerpt}");
        }
    }

    #[test]
    fn registration_hello_echoes_launch_nonce_only_on_the_legacy_stream() {
        let nonce = Some(("fixture-nonce", subc_os::LaunchNonceSource::Fd));
        let channel = hello_frame(DEFAULT_MODULE_ID, nonce, true).unwrap();
        assert_eq!(channel.header.ty, FrameType::Hello);
        let channel_body: serde_json::Value = serde_json::from_slice(&channel.body).unwrap();
        assert!(channel_body.get("launch_nonce").is_none());

        let legacy = hello_frame(DEFAULT_MODULE_ID, nonce, false).unwrap();
        assert_eq!(legacy.header.ty, FrameType::Hello);
        let legacy_body: serde_json::Value = serde_json::from_slice(&legacy.body).unwrap();
        assert_eq!(legacy_body["launch_nonce"], "fixture-nonce");
    }

    /// The stderr tag names this module, not a binary it used to be called.
    ///
    /// NOT BECAUSE A TOOL SELECTS ON IT. `ck module logs` attributes by the pipe a
    /// line arrived on rather than by what the line says, which is the design that
    /// makes a tag unable to lie. This fence exists for the human who greps the
    /// legacy shared file by hand: a tag naming something the module is no longer
    /// called sends them looking for output that is there under another name.
    ///
    /// That is exactly what happened here -- 27 of 29 emission sites said
    /// `[ck-quota]` for weeks after the rename, and nothing failed, because a log
    /// tag has no reader that can disagree with it. The id is the one string that
    /// cannot drift silently, since the daemon registers under it.
    #[test]
    fn log_tag_matches_the_daemon_module_id() {
        let expected = format!("[{DEFAULT_MODULE_ID}]");
        assert_eq!(
            LOG_TAG, expected,
            "the stderr tag must name this module, or a hand grep of the shared log \
             finds output under a name nobody would think to search for"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_greeting_uses_only_the_time_left_after_connecting() {
        use std::time::Duration;
        use tokio::time::{sleep, Instant};

        let deadline = Instant::now() + Duration::from_secs(30);
        startup_step(deadline, "connecting to subc", async {
            sleep(Duration::from_secs(7)).await;
            Ok(())
        })
        .await
        .unwrap();
        let (mut client, _silent_peer) = tokio::io::duplex(64);
        let answer = tokio::time::timeout_at(
            deadline + Duration::from_secs(2),
            expect_hello_ack(&mut client, deadline),
        )
        .await
        .expect("the module must time out its greeting");
        let Err(error) = answer else {
            panic!("a silent peer acknowledged HELLO");
        };
        assert!(
            Instant::now() >= deadline && Instant::now() <= deadline + Duration::from_millis(1)
        );
        assert_eq!(
            error.to_string(),
            "startup timed out while waiting for HELLO_ACK"
        );
    }

    /// Without these a new installation reads no sign-in at all, and its phone
    /// is refused. Every name must be one the module really serves.
    #[test]
    fn manifest_asks_for_the_sign_ins_and_offers_its_phone_operations() {
        let wire = serde_json::to_value(manifest(DEFAULT_MODULE_ID, None)).unwrap();
        let asked = &wire["provider_declarations"];
        assert_eq!(
            asked["claustrum"],
            serde_json::json!({"v": 1, "grants": [
                {"category": "llm-provider", "operation": "read"},
                {"category": "browser-session", "operation": "read"},
                {"category": "media-provider", "operation": "read"},
            ]})
        );
        assert_eq!(asked["callosum"]["version"], 1);
        let offered = asked["callosum"]["phone_operations"].as_array().unwrap();
        let audiences: Vec<_> = offered
            .iter()
            .map(|o| (o["name"].as_str().unwrap(), o["audience"].to_string()))
            .collect();
        let both = r#"["app","phone"]"#.to_string();
        assert_eq!(
            audiences,
            [
                ("usage.get", both.clone()),
                ("usage.watch", both),
                ("usage.use_saved_reset", r#"["phone"]"#.to_string()),
            ]
        );
        let served = wire["provides"][0]["operations"].as_array().unwrap();
        for operation in offered {
            assert!(
                served.iter().any(|s| s["name"] == operation["name"]),
                "{operation} is not served"
            );
            for (text, most) in [("title", 60), ("description", 120)] {
                let length = operation[text].as_str().unwrap().chars().count();
                assert!((1..=most).contains(&length), "{operation}: {text}");
            }
        }
    }

    #[test]
    fn manifest_says_that_insula_runs_no_third_party_code() {
        let wire = serde_json::to_value(manifest(DEFAULT_MODULE_ID, None)).unwrap();
        assert_eq!(wire["hosts_third_party_code"], false);
    }

    #[test]
    fn the_manifest_flag_prints_the_registered_manifest() {
        let printed = answer_informational_flag(&["--manifest".into()]).unwrap();
        let printed: serde_json::Value = serde_json::from_str(&printed).unwrap();
        let registered = serde_json::to_value(manifest(DEFAULT_MODULE_ID, None)).unwrap();
        assert_eq!(printed, registered);
        assert!(printed.get("provenance").is_some(), "{printed}");
    }

    /// The manifest states provenance, and states ONLY what it can source.
    ///
    /// Both halves are load-bearing and the second is the one that rots: a later
    /// edit that "fills in" a field with a plausible constant would pass a test
    /// that only checked presence, and would put a manufactured fact on the wire
    /// under a field whose entire purpose is that its contents were measured.
    ///
    /// THE SHA ASSERTION IS CONDITIONAL BY NECESSITY, not by laziness. Whether a
    /// commit may be claimed is a fact about the tree this test is compiled in,
    /// so a test demanding a sha would fail every development build and a test
    /// demanding absence would fail every release build. What is invariant is the
    /// RULE, so that is what is pinned.
    /// The manifest carries both self-signals, and the mutator is declared as
    /// one.
    ///
    /// WRITTEN BECAUSE NOTHING ELSE WOULD NOTICE A SILENT DROP. This field is
    /// discarded by the deployed daemon (its ModuleManifest predates the
    /// field, so serde drops it at HELLO and registration still succeeds), so
    /// a regression here is invisible from the wire, invisible from health,
    /// and invisible from `catalog.list`. That already made a migration risky:
    /// moving these fields onto the upstream builder is exactly the kind of
    /// mechanical edit where an optional can be dropped without a compiler
    /// complaint, since every setter is optional by construction.
    ///
    /// The MUTATOR entry is the one worth pinning by name. An observer's
    /// contribution can be subtracted after the fact; a mutator has already
    /// rewritten the surface's history for every later reader. Losing that
    /// declaration would leave this module spending banked credits while
    /// telling the fleet it only observes.
    /// The daemon admits a subscription to an operation only when the manifest
    /// marks it as a watch. Without the mark, the iPhone app's `usage.watch`
    /// through callosum is refused as not exposed. The plain reads must stay
    /// unary, or the daemon would treat them as streams.
    #[test]
    fn manifest_marks_only_usage_watch_as_a_watch() {
        let manifest = manifest(DEFAULT_MODULE_ID, None);
        assert!(
            manifest.is_watch_operation(USAGE_WATCH_OP),
            "usage.watch must be declared a watch, or daemon-routed subscribers are refused"
        );
        for unary in [
            USAGE_GET_OP,
            USAGE_DROPS_OP,
            "usage.observe",
            USE_SAVED_RESET_OP,
        ] {
            assert!(
                !manifest.is_watch_operation(unary),
                "{unary} must stay unary"
            );
        }
    }

    /// The apps show this name instead of the module id.
    #[test]
    fn manifest_declares_the_apps_display_name() {
        let manifest = manifest(DEFAULT_MODULE_ID, None);
        assert_eq!(manifest.display_name.as_deref(), Some("Usage Limits"));
        assert_eq!(manifest.module_name.as_deref(), Some("Insula"));
        assert_eq!(manifest.icon.as_deref(), Some("gauge"));
    }

    #[test]
    fn manifest_declares_every_self_signal_including_the_mutators() {
        let m = manifest("insula", None);
        let signals = m
            .self_signals
            .expect("manifest must declare self-signals, not stay silent");

        let names: Vec<&str> = signals.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "provider_refresh",
                "vault_refresh_on_read",
                "vault_auth_failure_report",
                "codex_banked_reset_consume",
                "claude_saved_reset_consume",
            ],
            "every signal must survive: the observer and the four mutators"
        );

        let mutators: Vec<&str> = signals
            .iter()
            .filter(|s| matches!(s.effect, SelfSignalEffect::Mutate))
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(
            mutators,
            vec![
                "vault_refresh_on_read",
                "vault_auth_failure_report",
                "codex_banked_reset_consume",
                "claude_saved_reset_consume",
            ],
            "each mutator must be declared as one; downgrading any to an observer \
                 tells the fleet its effect can be subtracted after the fact"
        );
    }

    /// The declared refresh window is the floor the providers actually pass.
    ///
    /// The declaration and every provider's vault read both use
    /// `VAULT_READ_MIN_TTL_MS`, so this pins the declaration to that constant
    /// rather than to a literal: a change to the floor moves the declared window
    /// with it, and a declaration hand-edited to a different number fails here.
    #[test]
    fn the_vault_refresh_declaration_names_the_real_read_floor() {
        let m = manifest("insula", None);
        let signals = m.self_signals.expect("self-signals declared");
        let refresh = signals
            .iter()
            .find(|s| s.name == "vault_refresh_on_read")
            .expect("vault_refresh_on_read declared");
        let floor_secs = quota_core::credential_source::VAULT_READ_MIN_TTL_MS / 1000;
        match &refresh.anchored_to {
            SignalAnchor::Event { event } => {
                assert!(event.contains(&format!("under {floor_secs} s")), "{event}")
            }
            other => panic!("expected an event anchor, got {other:?}"),
        }
    }

    /// The trust tier survives a migration, and the storage binding stays absent.
    ///
    /// BOTH HALVES ARE HERE BECAUSE THE MIGRATION THAT PROMPTED THEM GOT ONE OF
    /// EACH WRONG. subc-protocol 0.19.0 moved `trust_tier` and `bindings` off the
    /// builder's positional signature and onto optional setters; at 3af16ad I
    /// dropped both, and only one of those drops was correct.
    ///
    /// `FirstParty` is TRUE of this module and had been declared since the walking
    /// skeleton in June. It went out because it left the signature in the same
    /// upstream change as the binding, so a refactor's grouping stood in for an
    /// argument about content. Restored at 1452f38.
    ///
    /// The storage binding is the opposite: this module owns one JSON file written
    /// by temp-file-and-rename and reads Cursor's SQLite app store READ-ONLY, so there
    /// is no database of ours to bind. `StorageKind` has a single variant, so the
    /// old required field forced a false claim for months.
    ///
    /// NEITHER FIELD IS READ BY THE DAEMON on any production path, which is why
    /// nothing failed in either direction and why a test is the only thing that
    /// can notice. Asserting absence as well as presence is the load-bearing part:
    /// a future author restoring "consistency" by declaring a binding would be
    /// reintroducing the false claim, and without the second assertion the suite
    /// would agree with them.
    #[test]
    fn manifest_states_a_true_trust_tier_and_no_storage_it_does_not_own() {
        let m = manifest("insula", None);

        assert_eq!(
            m.trust_tier,
            Some(TrustTier::FirstParty),
            "this module ships in the CortexKit fleet from its own release workflow, \
             so FirstParty is a true claim and dropping it understates the manifest"
        );

        assert!(
            m.bindings.is_none(),
            "insula owns no SQLite database -- one JSON journal, and Cursor's app \
             store read-only -- so any storage binding here is a fabricated claim"
        );
    }

    /// The vault dependency is declared, and names the module the code dials.
    ///
    /// Empty until 2026-09-06, which was a claim of independence this module has
    /// never been able to make: every vault lane opens a route to the credential
    /// vault and calls `credential.get`. Unlike the storage binding -- where the
    /// enum offered no honest value -- an accurate declaration was available the
    /// whole time and simply was not written.
    ///
    /// THE ASSERTION READS THE SAME CONSTANT THE DIALLING CODE READS. Comparing
    /// against a literal "claustrum" would pass while the manifest pointed at a
    /// module nobody dials, which is precisely what the ai-provider-quota ->
    /// insula rename did to three call sites that each held their own copy of an
    /// id. Reading `ids::CREDENTIALS_MODULE_ID` makes the test a check on
    /// AGREEMENT rather than on a remembered spelling.
    #[test]
    fn manifest_declares_the_credential_vault_it_actually_dials() {
        let m = manifest("insula", None);

        let named: Vec<&str> = m
            .consumes
            .iter()
            .flat_map(|role| match role {
                ConsumerRole::ServiceClient { of } | ConsumerRole::ToolClient { of } => {
                    of.iter().map(String::as_str).collect::<Vec<_>>()
                }
                ConsumerRole::LlmClient { .. } => Vec::new(),
            })
            .collect();

        assert_eq!(
            named,
            vec![ids::CREDENTIALS_MODULE_ID, "ckbus", "prefrontal"],
            "this module calls credential.get on the vault, so an empty or \
             differently-named consumes is a false claim about what it depends on"
        );
    }

    /// Everything the manifest advertises is something the router will answer.
    ///
    /// I CLOSED THIS CLASS ONCE ON A HALF-TRUE REASON. Having fenced trust_tier,
    /// bindings and consumes, I declared the remaining manifest fields safe
    /// because they are either derived from the build or "exercised by the e2e".
    /// `provides` is exercised only in ONE DIRECTION: the round-trip calls
    /// `usage.get` and `usage.drops`, so an operation MISSING from the manifest
    /// would fail loudly, while an operation ADVERTISED and not routed fails
    /// nothing at all. Renaming the declared `usage.drops` to a method the
    /// dispatcher has never heard of left the whole suite green.
    ///
    /// The consequence lands on a consumer rather than here. `provides` is what
    /// `catalog.list` shows, so an over-declaration invites a call this module
    /// answers with `unknown method` -- a contract failure the caller cannot
    /// distinguish from a bug on their own side, and one no test of mine notices
    /// because nothing of mine makes that call.
    ///
    /// Both sides are read from the same two constants, so a SPELLING cannot
    /// drift. What this pins is the SET: exactly the operations the frame loop
    /// dispatches on, no more.
    #[test]
    fn every_advertised_operation_is_one_the_router_answers() {
        let m = manifest("insula", None);

        let advertised: Vec<&str> = m
            .provides
            .iter()
            .flat_map(|role| match role {
                ProviderRole::ManagementSurface { operations, .. } => operations
                    .iter()
                    .map(|op| op.name.as_str())
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect();

        // The dispatcher's own accept set, as `handle_usage_request` branches on
        // it. Kept as a literal list rather than derived, because deriving it from
        // the same constants the manifest uses would make the two sides agree by
        // construction and assert nothing.
        assert_eq!(
            advertised,
            vec![
                "usage.get",
                "usage.watch",
                "usage.drops",
                "usage.observe",
                "usage.use_saved_reset",
                "usage.request_saved_reset",
                "events_get"
            ],
            "the manifest advertises what catalog.list shows a consumer; an \
             operation listed here and not dispatched answers `unknown method` \
             to a caller who read the catalog and did nothing wrong"
        );
    }

    /// insula reads no project from `route.bind`, and says so. Without the
    /// declaration, openers that move to protocol 0.34 wait on insula before
    /// sending project-free routes, and the daemon keeps filling a placeholder.
    /// `operator-app/v1` is the only way the desktop app can prove itself to
    /// `usage.use_saved_reset`. The block is validated at HELLO, so it must hold
    /// exactly these entries.
    #[test]
    fn the_manifest_declares_it_reads_no_bind_project() {
        let m = manifest("insula", None);
        assert_eq!(
            m.capabilities,
            Some(CapabilityDeclarations {
                provides: vec![
                    "bind-no-project/v1".to_string(),
                    "operator-app/v1".to_string(),
                    "doctor/v1".to_string(),
                ],
                requires: Vec::new(),
                must_never_reach: Vec::new(),
            })
        );
    }

    /// Every classification this build can emit maps to the right statement.
    ///
    /// Drives THIS MODULE's mapping rather than the library's behaviour. The first
    /// version of the test below asserted `build_provenance_from_source` directly,
    /// which proves subc-protocol works and nothing about whether insula reaches it
    /// correctly -- mutating the dirty arm away reddened nothing.
    ///
    /// The unrecognised arm is the load-bearing one. `build_provenance_from_source`
    /// defaults an absent sha to `NeverDerived`, so routing an unknown
    /// classification into it would publish "this build path never derives a sha"
    /// about a build that derives one on every run and merely could not this time.
    /// Returning None keeps that case on the older constructor, which states
    /// nothing.
    #[test]
    fn every_build_classification_maps_to_what_it_actually_means() {
        use subc_protocol::manifest::{BuildGitShaSource, GitTreeState};
        let sha = "0123456789abcdef0123456789abcdef01234567";

        assert!(
            matches!(
                git_sha_source("clean", sha),
                Some(BuildGitShaSource::Git {
                    tree_state: GitTreeState::Clean,
                    revision,
                }) if revision == sha
            ),
            "a clean tree attests its commit"
        );
        assert!(
            matches!(
                git_sha_source("dirty", sha),
                Some(BuildGitShaSource::Git {
                    tree_state: GitTreeState::Dirty,
                    ..
                })
            ),
            "a dirty tree must reach the library as Dirty, so the DECLINE is the \
             library's and carries its reason"
        );
        assert!(
            matches!(
                git_sha_source("no_git_dir", sha),
                Some(BuildGitShaSource::NoGitDir)
            ),
            "no repository is a statable fact, not a failure"
        );

        // We looked and could not tell. No variant means this, so none is claimed.
        assert!(
            git_sha_source("undeterminable", sha).is_none(),
            "an undeterminable tree must not borrow a variant that asserts a cause"
        );
        assert!(
            git_sha_source("something_a_future_build_emits", sha).is_none(),
            "and neither must a classification this binary has never heard of"
        );
    }

    /// A dirty tree names its reason rather than going silent.
    ///
    /// The absence used to be one empty string for three different causes, and the
    /// wire could not tell "the build declined because the tree was dirty" from
    /// "the build could not look". A reader of a bare absence has no way to know
    /// which, and they lead to different actions: one is a build hygiene issue,
    /// the other is a broken build environment.
    ///
    /// Both arms asserted. The clean arm is the load-bearing one -- a
    /// classification that named a reason even when a sha WAS attested would be
    /// stating a contradiction, and the library refuses that combination rather
    /// than publishing both.
    #[test]
    fn a_declined_sha_names_why_it_was_declined() {
        use subc_protocol::manifest::{
            build_provenance_from_source, BuildGitShaAbsenceReason, BuildGitShaSource, GitTreeState,
        };
        let sha = "0123456789abcdef0123456789abcdef01234567";

        let dirty = build_provenance_from_source(
            BuildGitShaSource::Git {
                revision: sha,
                tree_state: GitTreeState::Dirty,
            },
            None,
            None,
        )
        .expect("a dirty tree is a valid provenance");
        assert_eq!(dirty.build_git_sha, None, "a dirty tree attests no commit");
        assert_eq!(
            dirty.build_git_sha_absence_reason,
            Some(BuildGitShaAbsenceReason::DeclinedDirty),
            "and it must say WHY, not merely go quiet"
        );

        let clean = build_provenance_from_source(
            BuildGitShaSource::Git {
                revision: sha,
                tree_state: GitTreeState::Clean,
            },
            None,
            None,
        )
        .expect("a clean tree is a valid provenance");
        assert_eq!(clean.build_git_sha.as_deref(), Some(sha));
        assert_eq!(
            clean.build_git_sha_absence_reason, None,
            "a stated commit must not also carry a reason for its absence"
        );
    }

    #[test]
    fn manifest_provenance_states_what_it_can_source_and_nothing_else() {
        let m = manifest("insula", None);
        let p = m.provenance.expect("manifest must state provenance");

        match p.build_git_sha.as_deref() {
            Some(sha) => {
                assert!(
                    !env!("CK_QUOTA_PROVENANCE_SHA").is_empty(),
                    "a sha was declared from an empty stamp -- a sentinel escaped as a value"
                );
                assert!(
                    sha.len() >= 7 && sha.chars().all(|c| c.is_ascii_hexdigit()),
                    "build_git_sha must be a hex commit, got {sha:?}"
                );
            }
            None => assert!(
                env!("CK_QUOTA_PROVENANCE_SHA").is_empty(),
                "the build emitted a provenance sha and the manifest dropped it"
            ),
        }

        // The defect this test exists to fence: build_git_sha was once
        // health.metrics.buildCommit, which is HEAD and therefore carries a clean
        // sha out of a dirty tree. The two answer different questions and must be
        // free to disagree; reusing one for both read as obviously correct.
        assert!(
            p.build_git_sha.is_none() || !env!("CK_QUOTA_PROVENANCE_SHA").is_empty(),
            "provenance must come from its own stamp, not the health one"
        );

        // Unconditional, because a lockfile digest is a change-detector rather
        // than an identity claim and stays true on a dirty tree.
        let digest = p
            .build_lock_digest
            .expect("build_lock_digest is hashed at build time from Cargo.lock");
        // 64 lowercase hex, the form subc-protocol validates. Asserted here as
        // well as upstream because the constructor OMITS a non-conforming value
        // rather than failing: a build that regressed to a shorter digest would
        // publish no digest at all, and "absent" is a legitimate state that no
        // consumer can distinguish from "never stamped".
        assert!(
            digest.len() == 64
                && digest
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()),
            "build_lock_digest must be 64 lowercase hex, got {digest:?}"
        );

        // THE REFERENT IS THE FLEET'S WIRE CRATE. Asserted by identity against the
        // linked constant, not by shape: a semver-shaped check passes just as
        // happily on our own provider-usage version, which is what this field
        // previously carried and what a census gate would have misread.
        //
        // Still asserted although `build_provenance` now fills this itself. The
        // value moved upstream; the CLAIM this module publishes did not, and a
        // test that stops checking a published field because someone else
        // computes it is trusting a dependency to keep meaning what it meant.
        let wire = p
            .wire_crate_version
            .expect("wire_crate_version is the linked subc-protocol version");
        assert_eq!(
            wire,
            subc_protocol::SUBC_PROTOCOL_CRATE_VERSION,
            "must declare the SUBC-PROTOCOL version this binary links, not our own \
             envelope crate -- the two are in different numbering spaces"
        );

        // An absent fact, not an unfilled blank -- see the comment at the call site.
        assert!(
            p.store_schema_version.is_none(),
            "this module owns no persistent store, so it has no schema version to state"
        );
    }

    /// The provenance names where the launch nonce was read from, and nothing when
    /// there was none.
    ///
    /// A census reads this field to tell a module that has moved to the daemon's
    /// pipe from one still on the environment copy, and the environment copy is
    /// going away. Declaring nothing while a nonce exists would list this module
    /// as not having moved; declaring a source while none exists would claim a
    /// supervised launch that did not happen. Checked on the serialized manifest
    /// as well, because the census reads the wire spelling (`"fd"`), not the enum.
    #[test]
    fn manifest_provenance_declares_where_the_launch_nonce_came_from() {
        use subc_protocol::manifest::LaunchNonceSource as Wire;
        for (read, expected, wire_name) in [
            (
                Some(subc_os::LaunchNonceSource::Fd),
                Some(Wire::Fd),
                Some("fd"),
            ),
            (
                Some(subc_os::LaunchNonceSource::Env),
                Some(Wire::Env),
                Some("env"),
            ),
            (None, None, None),
        ] {
            let m = manifest("insula", read);
            let serialized = serde_json::to_value(&m).expect("the manifest serializes");
            let p = m.provenance.expect("manifest must state provenance");
            assert_eq!(
                p.launch_nonce_source, expected,
                "a nonce read from {read:?} must be declared as {expected:?}"
            );
            assert_eq!(
                serialized["provenance"]
                    .get("launch_nonce_source")
                    .and_then(|v| v.as_str()),
                wire_name,
                "the wire spelling for a nonce read from {read:?}"
            );
        }
    }

    /// Every health metric this module publishes is explained in the contract.
    ///
    /// The metrics are the operational surface three teams alert on, and
    /// `docs/consumer-contract.md` is where they read what each key means. A key
    /// published with nothing to read is a number an operator has to guess at,
    /// and guessing produces either a false alarm or a missed one.
    ///
    /// Nothing forces the doc to keep up. Two keys were added since it was
    /// written -- `staleEpisodes` and `handlesWithoutAccount` -- and both got
    /// documented because someone remembered, which is not a mechanism. This is.
    ///
    /// ONE DIRECTION ONLY, deliberately. The reverse check -- a documented key
    /// nothing publishes -- cannot be written the way the errorClass fence is,
    /// because these keys are explained in prose across several sections rather
    /// than in one table, so there is no anchor that separates a metric name from
    /// any other backticked field. Checked by hand instead: the three
    /// metric-shaped tokens that are not published (`availableCount`,
    /// `expiresAt`, `soonestExpiresAt`) are all real fields on `SavedResets`, so
    /// the reverse drift is not currently a live risk. Revisit if the doc grows a
    /// metrics table worth scanning.
    #[test]
    fn every_published_health_metric_is_documented() {
        let HealthReport { metrics, .. } = health_report(
            &healthy_snapshot(),
            &test_vault(),
            &ServeCounters::default(),
            &Default::default(),
            None,
        )
        .into_parts()
        .0;
        let metrics = metrics.expect("metrics are always published");
        let keys: Vec<String> = metrics
            .as_object()
            .expect("the metrics payload is an object")
            .keys()
            .cloned()
            .collect();

        let contract = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../docs/consumer-contract.md"),
        )
        .expect("consumer-contract.md must be readable from the crate directory");

        for key in &keys {
            assert!(
                contract.contains(&format!("`{key}`")),
                "health metric `{key}` is published with no explanation in \
                 docs/consumer-contract.md: an operator reads the number and guesses"
            );
        }

        // Not vacuous: a renamed heading or an emptied payload would satisfy the
        // loop above by iterating nothing.
        assert!(
            keys.len() >= 17,
            "expected the full metrics payload, found {} key(s): {keys:?}",
            keys.len()
        );
    }

    /// The config path follows the daemon's own resolution order.
    ///
    /// Each arm is asserted separately because they are tried in sequence, and a
    /// test that only ever supplies one variable cannot tell a correct order
    /// from an accidental one.
    #[test]
    fn the_config_path_resolves_like_the_daemon() {
        let os = std::ffi::OsString::from;

        // XDG wins wherever it is set, on every platform.
        let xdg = quota_config_path_from(
            |key| match key {
                "XDG_CONFIG_HOME" => Some(os("/tmp/xdg")),
                "APPDATA" => Some(os(r"C:\roaming")),
                "HOME" => Some(os("/home/qta")),
                _ => None,
            },
            true,
            DEFAULT_MODULE_ID,
        );
        assert_eq!(xdg, Some(PathBuf::from("/tmp/xdg/cortexkit/insula.jsonc")));

        // Windows without XDG: the roaming directory, not HOME.
        let roaming = quota_config_path_from(
            |key| match key {
                "APPDATA" => Some(os(r"C:\roaming")),
                _ => None,
            },
            true,
            DEFAULT_MODULE_ID,
        )
        .expect("APPDATA must resolve a path");
        assert!(
            roaming
                .to_string_lossy()
                .replace('\\', "/")
                .ends_with("roaming/cortexkit/insula.jsonc"),
            "{roaming:?}"
        );

        // Stripped Windows environment: reconstruct what APPDATA would hold.
        let profile = quota_config_path_from(
            |key| match key {
                "USERPROFILE" => Some(os(r"C:\Users\qta")),
                _ => None,
            },
            true,
            DEFAULT_MODULE_ID,
        )
        .expect("USERPROFILE must resolve a path");
        assert!(
            profile
                .to_string_lossy()
                .replace('\\', "/")
                .ends_with("Users/qta/AppData/Roaming/cortexkit/insula.jsonc"),
            "{profile:?}"
        );

        // Unix stays exactly as it was.
        let unix = quota_config_path_from(
            |key| match key {
                "HOME" => Some(os("/home/qta")),
                _ => None,
            },
            false,
            DEFAULT_MODULE_ID,
        );
        assert_eq!(
            unix,
            Some(PathBuf::from("/home/qta/.config/cortexkit/insula.jsonc"))
        );

        // Nothing set at all: no path rather than a relative one, which would
        // resolve against the working directory of whoever spawned the module.
        assert_eq!(
            quota_config_path_from(|_| None, false, DEFAULT_MODULE_ID),
            None
        );
    }

    /// A POSIX host with a Windows variable set reads the daemon's file.
    ///
    /// THE DIVERGENCE THIS PINS WAS LIVE UNTIL 2026-09-06. The daemon wraps its
    /// `APPDATA` and `USERPROFILE` arms in `#[cfg(windows)]`; this copy applied
    /// them everywhere, so a POSIX environment carrying either -- WSL interop, a
    /// Wine prefix, some CI images, an operator who exported one -- resolved a
    /// Windows-shaped path while the daemon resolved `$HOME/.config`.
    ///
    /// Two files, both internally consistent, and the module reads the one nobody
    /// edits. Nothing fails: an absent config legitimately means "no overrides",
    /// so banked-reset auto-consume stays off and the module reports healthy.
    ///
    /// Found by set-differencing the rungs against the daemon rather than reading
    /// the two ladders side by side -- an ungated rung has nothing at its position
    /// to notice.
    #[test]
    fn a_posix_host_with_appdata_set_still_reads_the_daemons_file() {
        let os = std::ffi::OsString::from;
        let lookup = |key: &str| match key {
            "APPDATA" => Some(os(r"C:\roaming")),
            "USERPROFILE" => Some(os(r"C:\Users\qta")),
            "HOME" => Some(os("/home/qta")),
            _ => None,
        };

        assert_eq!(
            quota_config_path_from(lookup, false, DEFAULT_MODULE_ID),
            Some(PathBuf::from("/home/qta/.config/cortexkit/insula.jsonc")),
            "a POSIX host must ignore Windows variables, or it reads a file the \
             daemon never writes and banked resets stay silently off"
        );
        // The same environment on Windows takes the roaming arm, so this pins the
        // gate rather than the arm's removal.
        assert_eq!(
            quota_config_path_from(lookup, true, DEFAULT_MODULE_ID),
            Some(
                PathBuf::from(r"C:\roaming")
                    .join("cortexkit")
                    .join("insula.jsonc")
            )
        );
    }

    /// A Windows environment must not fall through to the Unix arm.
    ///
    /// The regression this pins is the original defect: reading `HOME` alone,
    /// which is normally unset on Windows, so the config is never found and
    /// banked-reset auto-consume stays off with nothing reporting why.
    #[test]
    fn a_windows_environment_never_returns_a_unix_path() {
        let path = quota_config_path_from(
            |key| match key {
                "APPDATA" => Some(std::ffi::OsString::from(r"C:\roaming")),
                _ => None,
            },
            true,
            DEFAULT_MODULE_ID,
        )
        .expect("a windows environment must resolve a path");

        assert!(
            !path.to_string_lossy().contains("/.config/"),
            "resolved a Unix path on a Windows environment: {path:?}"
        );
    }

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_ID: AtomicUsize = AtomicUsize::new(0);

    /// A vault client that never connects.
    ///
    /// The health path reads only this client's frame-drop counters, which start
    /// at zero and need no connection to be read -- so a client pointed at a
    /// path that does not exist is the right fixture rather than a mock.
    #[tokio::test]
    async fn events_get_and_usage_get_answer_while_bus_is_unavailable() {
        let registry = Arc::new(Registry::new(vec![]));
        let samples = Arc::new(bus::QuotaSamples::new(registry.drop_page(None).await.epoch));
        let cancel = CancellationToken::new();
        let publisher = samples.spawn(
            PathBuf::from("/missing/insula-bus-test.json"),
            cancel.clone(),
        );
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while samples.metrics()["busPublishState"]["state"] != "unavailable" {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("unavailable bus state");
        let serve = Arc::new(ServeCounters {
            samples,
            ..Default::default()
        });
        let (tx, mut rx) = mpsc::channel(4);
        for method in ["events_get", "usage.get"] {
            let frame = Frame::build(
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                5,
                7,
                91,
                serde_json::to_vec(&json!({"method":method,"params":{
                    "event_key":"a".repeat(64), "event_name":"quota_sampled"
                }}))
                .unwrap(),
            )
            .unwrap();
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                handle_usage_request(RouteRequest::read(frame), &tx, &registry, &serve),
            )
            .await
            .expect("serving must not wait for publishing")
            .unwrap();
            let reply = rx.recv().await.unwrap();
            assert_eq!(reply.header.epoch, 7);
            let value: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
            if method == "events_get" {
                assert_eq!(value["error"]["code"], "event_not_found");
            } else {
                assert_eq!(value["result"], json!([]));
            }
        }
        cancel.cancel();
        publisher.await.unwrap();
    }

    pub(super) fn test_vault() -> VaultClient {
        VaultClient::new(std::path::PathBuf::from("/nonexistent/connection.json"))
    }

    /// A snapshot of a module serving normally, to be perturbed one field at a
    /// time by the tests that care about a single fault.
    pub(super) fn healthy_snapshot() -> quota_core::health::HealthSnapshot {
        quota_core::health::HealthSnapshot {
            providers_total: 3,
            fresh: 3,
            stale: 0,
            stale_episodes: 0,
            stale_episodes_by_provider: std::collections::BTreeMap::new(),
            fetch_attempts_by_provider: std::collections::BTreeMap::new(),
            last_stale_episode: None,
            stale_slots: Vec::new(),
            stale_slots_truncated: false,
            quota_drops_by_provider: std::collections::BTreeMap::new(),
            quota_drops_observed_continuously: 0,
            quota_comparisons_no_drop: 0,
            quota_not_comparable: std::collections::BTreeMap::new(),
            pending: 0,
            degraded: Vec::new(),
            unconfigured: Vec::new(),
            without_handles: Vec::new(),
            cookie_cohort_total: 0,
            cookie_logins_stale: Vec::new(),
            handles_without_account: Vec::new(),
            vault_enumeration_failure: None,
            retained_vault_snapshot_age: None,
            vault_mapping_warning: None,
            scoped_credential_ids: Vec::new(),
            vault_handle_state: None,
            vault_silent: false,
            last_tick_age: Some(std::time::Duration::from_secs(5)),
            last_tick_wall_time: chrono::DateTime::from_timestamp_millis(1_800_000_000_123),
            refresher_stalled: false,
            last_fetch_success_age: Some(std::time::Duration::from_secs(5)),
            fetch_blackout: false,
            cache_poisoned: false,
        }
    }

    /// A new installation without the vault's permission showed no limits and
    /// still said `ok`. A vault that is only away is not reported as a refusal.
    #[test]
    fn health_says_when_the_vault_refuses_every_sign_in() {
        let report = |failure: Option<&str>| {
            let mut snapshot = healthy_snapshot();
            snapshot.fresh = 1;
            snapshot.vault_enumeration_failure = failure.map(str::to_string);
            let HealthReport { status, detail, .. } = health_report(
                &snapshot,
                &test_vault(),
                &ServeCounters::default(),
                &Default::default(),
                None,
            )
            .into_parts()
            .0;
            (status, detail.unwrap())
        };
        let (status, detail) = report(Some(quota_core::vault_handles::NOT_GRANTED));
        assert_eq!(status, HealthStatus::Degraded);
        assert!(detail.contains("Credential Vault"), "{detail}");
        for other in [None, Some("Unavailable")] {
            let (status, detail) = report(other);
            assert_eq!(status, HealthStatus::Ok, "{other:?}");
            assert!(!detail.contains("Credential Vault"), "{detail}");
        }
        let (status, detail) = report(Some(quota_core::vault_handles::VAULT_LOCKED));
        assert_eq!(status, HealthStatus::Degraded);
        assert!(detail.contains("`ck auth unlock`"), "{detail}");
        // What was read before it was locked still shows, marked as old.
        assert!(detail.contains("missing or old"), "{detail}");
        let mut starting = healthy_snapshot();
        starting.vault_enumeration_failure =
            Some(quota_core::vault_handles::NOT_GRANTED.to_string());
        starting.vault_handle_state = Some(quota_core::vault_handles::VaultHandleState::Awaiting);
        assert!(!starting.is_degraded(), "every start begins refused");
    }

    #[tokio::test(start_paused = true)]
    async fn stale_slots_health_names_current_failure_and_clears_on_recovery() {
        use quota_core::provider::{
            AccountObservation, CredentialHandle, FetchAttempt, FetchError, UsageProvider,
        };

        struct Lane(std::sync::atomic::AtomicUsize);

        #[async_trait::async_trait]
        impl UsageProvider for Lane {
            fn name(&self) -> &str {
                "test-lane"
            }

            async fn fetch_handle(&self, _handle: &CredentialHandle) -> FetchAttempt {
                let observed = Some(AccountObservation::new(Some("test-account".into()), None));
                match self.0.fetch_add(1, Ordering::Relaxed) {
                    0 | 3 => FetchAttempt::success(observed, "test", Default::default()),
                    1 => FetchAttempt::failure(
                        observed,
                        None,
                        FetchError::Upstream("DNS unavailable".into()),
                    ),
                    2 => FetchAttempt::failure(
                        observed,
                        None,
                        FetchError::Upstream("connection\n refused".into()),
                    ),
                    _ => panic!("unexpected attempt"),
                }
            }
        }

        let registry = Registry::new(vec![Box::new(Lane(Default::default()))]);
        let cancel = CancellationToken::new();
        let metrics = || {
            let HealthReport { metrics, .. } = health_report(
                &registry.health(),
                &test_vault(),
                &ServeCounters::default(),
                &Default::default(),
                None,
            )
            .into_parts()
            .0;
            metrics.expect("health report carries metrics")
        };
        registry.refresh_tick(&cancel).await;
        assert_eq!(metrics()["staleSlots"], json!([]));
        for delay in [60, 60] {
            tokio::time::advance(std::time::Duration::from_secs(delay)).await;
            registry.refresh_tick(&cancel).await;
        }
        tokio::time::advance(std::time::Duration::from_secs(17)).await;
        let failing = metrics();
        assert_eq!(failing["staleSlotsTruncated"], false);
        assert_eq!(
            failing["staleSlots"],
            json!([{
                "provider": "test-lane",
                "account": "test-account",
                "class": "upstream_failed",
                "message": "upstream error: connection refused",
                "retryCount": 2,
                "failingForSecs": 77,
                "nextAttemptInSecs": 103,
            }])
        );
        tokio::time::advance(std::time::Duration::from_secs(103)).await;
        registry.refresh_tick(&cancel).await;
        let recovered = metrics();
        assert_eq!(recovered["staleSlots"], json!([]));
        assert!(!recovered["lastStaleEpisode"].is_null());
    }

    /// The health check must not republish a credential an upstream echoed back.
    ///
    /// Health receives the same refusal text as the usage error. Produce that
    /// text through the HTTP helper instead of injecting a raw server reply.
    #[tokio::test]
    async fn external_audit_stale_episode_health_omits_an_echoed_credential() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let mut snapshot = healthy_snapshot();
        let bearer = "synthetic-echoed-bearer";
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            loop {
                line.clear();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let body = format!(r#"{{"error":"rate limited for {bearer}"}}"#);
            let reply = format!(
                "HTTP/1.1 429 Too Many Requests\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
        });
        let error = quota_core::http::JsonRequest::get(format!("http://{address}"))
            .bearer(bearer)
            .send(&quota_core::http::provider_client())
            .await
            .expect_err("the stub refused the request");
        server.await.unwrap();
        snapshot.last_stale_episode = Some(quota_core::store::StaleEpisode {
            provider: "claude".to_string(),
            account: None,
            class: Some("upstream_failed"),
            message: Some(error.to_string()),
            at: "2026-09-26T03:00:00Z".parse().unwrap(),
        });
        let HealthReport { metrics, .. } = health_report(
            &snapshot,
            &test_vault(),
            &ServeCounters::default(),
            &Default::default(),
            None,
        )
        .into_parts()
        .0;
        let metrics = serde_json::to_string(&metrics).unwrap();
        assert!(
            metrics.contains("lastStaleEpisode"),
            "control: the episode is reported"
        );
        assert!(metrics.contains("HTTP 429") && metrics.contains("rate limited"));
        assert!(
            !metrics.contains(bearer),
            "health metrics republish the echoed credential"
        );
    }

    fn status_of(snapshot: &quota_core::health::HealthSnapshot) -> HealthStatus {
        let HealthReport { status, .. } = health_report(
            snapshot,
            &test_vault(),
            &ServeCounters::default(),
            &Default::default(),
            None,
        )
        .into_parts()
        .0;
        status
    }

    /// The health detail is read by a person deciding whether anything needs
    /// attention, so its two counts must not read as one measurement.
    ///
    /// `degraded` counts every provider that failed for any reason — on a host
    /// with credentials for a handful of providers that is most of them, and
    /// entirely normal. The cookie count is narrower: browser logins that went
    /// stale, deliberately excluding services never logged into. Rendering them
    /// as "N/M degraded (K of C cookie-cohort)" invites reading K as the cookie
    /// providers that are degraded, which is a different and larger number.
    #[test]
    fn the_health_detail_does_not_conflate_its_three_counts() {
        // Modelled on this host: most providers have no credential at all, a few
        // are genuinely failing, most cookie providers were never logged into,
        // and two live logins went stale.
        let snapshot = quota_core::health::HealthSnapshot {
            providers_total: 35,
            fresh: 7,
            degraded: (0..4).map(|index| format!("broken-{index}")).collect(),
            unconfigured: (0..24).map(|index| format!("unused-{index}")).collect(),
            cookie_cohort_total: 9,
            cookie_logins_stale: vec!["opencodego".into(), "qoder".into()],
            ..healthy_snapshot()
        };

        let HealthReport { detail, .. } = health_report(
            &snapshot,
            &test_vault(),
            &ServeCounters::default(),
            &Default::default(),
            None,
        )
        .into_parts()
        .0;
        let detail = detail.expect("a degraded provider produces a detail line");

        // Each count is attached to what it measures.
        assert!(detail.contains("7 serving"), "detail: {detail}");
        assert!(detail.contains("4 degraded"), "detail: {detail}");
        assert!(detail.contains("24 unconfigured of 35"), "detail: {detail}");
        assert!(
            detail.contains("2 of 9 cookie logins stale"),
            "detail: {detail}"
        );

        // Not vacuous in two directions. The phrasing that invited reading the
        // cookie count as a degraded count must not come back -- the two are
        // independent, and a reader who conflates them sees a quarter of the real
        // number. And the operator count must not silently absorb the
        // unconfigured providers again, which is what made this line a permanent
        // alarm: 28 of 35 on a host where four things were actually wrong.
        assert!(
            !detail.contains("cookie-cohort"),
            "the cohort count is being rendered as a degraded count: {detail}"
        );
        assert!(
            !detail.contains("28 degraded") && !detail.contains("28/35"),
            "unconfigured providers are being counted as degraded: {detail}"
        );
    }

    /// The status this module reports is not a label: the daemon branches on
    /// it, and its default action for `failing` is to restart the module. So a
    /// fault reported one step too high restarts a module that is serving, and
    /// one reported too low leaves a faulted module running untouched.
    ///
    /// Each fault is asserted to produce its own status. Asserting only that
    /// some status is produced would pass if any two of them were swapped.
    #[test]
    fn each_fault_reports_the_status_the_daemon_acts_on() {
        assert_eq!(status_of(&healthy_snapshot()), HealthStatus::Ok);

        // A poisoned store means the data path is faulted: a task panicked
        // while holding the lock and nothing will serve again without a
        // restart, which is the one condition worth restarting for.
        let poisoned = quota_core::health::HealthSnapshot {
            cache_poisoned: true,
            ..healthy_snapshot()
        };
        assert_eq!(status_of(&poisoned), HealthStatus::Failing);

        // A stalled refresher still serves its last-known windows -- only
        // freshness decays -- so it must NOT reach the restart action.
        let stalled = quota_core::health::HealthSnapshot {
            refresher_stalled: true,
            ..healthy_snapshot()
        };
        assert_eq!(status_of(&stalled), HealthStatus::Degraded);

        // Both at once takes the higher of the two rather than the later
        // branch: a poisoned store is not made less severe by also being stale.
        let both = quota_core::health::HealthSnapshot {
            cache_poisoned: true,
            refresher_stalled: true,
            ..healthy_snapshot()
        };
        assert_eq!(status_of(&both), HealthStatus::Failing);

        // Every provider degraded is the resting state of a host that has
        // credentials for none of them. It is not a module fault and must not
        // be reported as one, or this module restarts forever on a laptop that
        // is behaving exactly as expected.
        let all_degraded = quota_core::health::HealthSnapshot {
            fresh: 0,
            degraded: vec!["a".into(), "b".into(), "c".into()],
            ..healthy_snapshot()
        };
        assert_eq!(status_of(&all_degraded), HealthStatus::Ok);
    }

    fn temp_config_path(label: &str) -> PathBuf {
        let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "ck-quota-config-{label}-{}-{id}.jsonc",
            std::process::id()
        ))
    }

    /// Every path out of the usage handler sends the consumer a frame.
    ///
    /// The frame loop discards this handler's error to stay alive, so a path
    /// that returns without writing leaves the consumer with no response at
    /// all -- waiting out its own timeout with nothing saying why. This surface
    /// promises every poll either answers or names its failure, and silence is
    /// neither.
    ///
    /// The two request-shaped failures are driven here. The two build failures
    /// (serialization and framing) are backstops: serialization of these types
    /// cannot fail, and framing fails only on a body past the protocol's 64 MiB
    /// cap, so neither is reachable from a unit test. They send an error frame
    /// rather than returning for the same reason these do.
    #[tokio::test]
    async fn every_exit_from_the_usage_handler_answers_the_consumer() {
        for (label, body) in [
            ("undecodable body", b"not json at all".to_vec()),
            (
                "unknown method",
                serde_json::to_vec(&serde_json::json!({
                    "method": "usage.nope",
                    "params": {}
                }))
                .unwrap(),
            ),
        ] {
            let (tx, mut rx) = mpsc::channel::<Frame>(4);
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                9,
                3,
                77,
                body,
            )
            .unwrap();

            let registry = Arc::new(quota_core::Registry::new(Vec::new()));
            let serve = Arc::new(ServeCounters::default());
            let _ = handle_usage_request(RouteRequest::read(frame), &tx, &registry, &serve).await;

            // Every case in this table is a REFUSAL, so the refused counter must
            // advance and the served one must not. Asserted here rather than in a
            // dedicated test because a counter that is merely PUBLISHED, and never
            // driven, passes a key-set fence perfectly while counting nothing --
            // and the whole point of the pair is that an operator can tell
            // failing-to-consume from nobody-asked.
            assert_eq!(
                serve.refused.load(Ordering::Relaxed),
                1,
                "{label}: a refusal must be counted"
            );
            assert_eq!(
                serve.served.load(Ordering::Relaxed),
                0,
                "{label}: a refusal must not count as served"
            );
            assert!(
                ServeCounters::age_secs(&serve.last_refused).is_some(),
                "{label}: a refusal must stamp last_refused"
            );
            assert!(
                ServeCounters::age_secs(&serve.last_served).is_none(),
                "{label}: a refusal must leave last_served unset"
            );

            let reply = rx
                .try_recv()
                .unwrap_or_else(|_| panic!("{label}: the consumer received nothing"));
            assert_eq!(reply.header.ty, FrameType::Error, "{label}");
            // The route identity must be echoed or the daemon drops the frame,
            // leaving the consumer no better off than with silence.
            assert_eq!(reply.header.channel, 9, "{label}");
            assert_eq!(reply.header.epoch, 3, "{label}");
            assert_eq!(reply.header.corr, 77, "{label}");

            // Not vacuous: the failure is named, so this cannot pass on an
            // empty error body.
            let error: ErrorBody = serde_json::from_slice(&reply.body).unwrap();
            assert!(!error.code.is_empty(), "{label}");
            assert!(!error.message.is_empty(), "{label}");
        }
    }

    /// An unknown method is rejected with a reply that stays small.
    ///
    /// The method name is echoed back so the caller can see what was rejected,
    /// and it comes from the request -- nothing upstream bounds it. The reply
    /// must not grow with it: the frame layer caps a body at 64 MiB, and a
    /// request just under that cap would otherwise produce an error reply just
    /// over it. That reply cannot be built, so the caller receives nothing and
    /// waits out its own timeout -- a clear rejection turned into silence.
    ///
    /// Driven here at a size that is fast to run rather than at the cap itself;
    /// the property under test is that the reply size does not follow the
    /// request's, which a bounded echo gives at every size.
    /// A well-formed `usage.get` advances the SERVED counter, not the refused one.
    ///
    /// The refusal arm is covered by the table above, and covering only that arm
    /// would leave the pair half-proved in the direction that matters least: a
    /// module counting every request as refused still tells an operator that
    /// something is happening. A module that counts NOTHING as served, while
    /// consumers are being answered normally, reports permanent silence on a
    /// healthy host -- the exact wrong belief these counters exist to prevent.
    ///
    /// Driven with an empty registry, because the counter is about the REQUEST
    /// being answered rather than about what the answer contains: an empty
    /// provider set is still a served request.
    #[tokio::test]
    async fn a_well_formed_usage_request_counts_as_served() {
        let (tx, mut rx) = mpsc::channel::<Frame>(4);
        let body = serde_json::to_vec(&serde_json::json!({
            "method": USAGE_GET_OP,
            "params": {}
        }))
        .unwrap();
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            9,
            3,
            77,
            body,
        )
        .unwrap();

        let registry = Arc::new(quota_core::Registry::new(Vec::new()));
        let serve = Arc::new(ServeCounters::default());
        handle_usage_request(RouteRequest::read(frame), &tx, &registry, &serve)
            .await
            .expect("a well-formed request is answered");

        let reply = rx.try_recv().expect("the consumer received a reply");
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(
            serve.served.load(Ordering::Relaxed),
            1,
            "an answered request must be counted as served"
        );
        assert_eq!(
            serve.refused.load(Ordering::Relaxed),
            0,
            "an answered request must not be counted as refused"
        );
        assert!(
            ServeCounters::age_secs(&serve.last_served).is_some(),
            "an answered request must stamp last_served"
        );
        assert!(
            ServeCounters::age_secs(&serve.last_refused).is_none(),
            "an answered request must leave last_refused unset"
        );
    }

    #[tokio::test]
    async fn an_oversized_method_name_still_receives_an_error_reply() {
        let (tx, mut rx) = mpsc::channel::<Frame>(4);
        let body = serde_json::to_vec(&serde_json::json!({
            "method": "x".repeat(1024 * 1024),
        }))
        .unwrap();
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            7,
            3,
            61,
            body,
        )
        .unwrap();

        let registry = Arc::new(quota_core::Registry::new(Vec::new()));
        handle_usage_request(
            RouteRequest::read(frame),
            &tx,
            &registry,
            &Arc::new(ServeCounters::default()),
        )
        .await
        .expect("the rejection must be deliverable");

        let reply = rx.try_recv().expect("the caller received nothing");
        assert_eq!(reply.header.ty, FrameType::Error);
        assert_eq!(reply.header.channel, 7);
        assert_eq!(reply.header.epoch, 3);

        let error: ErrorBody = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(error.code, "unknown_method");
        // Not vacuous: the reply still names what was rejected and says the
        // text was cut, so this cannot pass by dropping the echo entirely.
        assert!(error.message.contains("unknown method 'xxx"));
        assert!(error.message.contains("more bytes]"), "{}", error.message);
        assert!(
            reply.body.len() < 4096,
            "reply body {} bytes",
            reply.body.len()
        );
    }

    /// A control body this module cannot decode is answered, not escalated.
    ///
    /// An error returned from the control handler reaches the frame loop, which
    /// treats it as fatal and ends the connection -- so one unrecognised body
    /// would take the module down and lose every provider's usage until the
    /// supervisor restarts it.
    ///
    /// This is reachable without anything being broken: the daemon may add a
    /// control op, or a field to an existing one, and a module built against the
    /// older definition cannot decode it. The daemon handles an error reply
    /// gracefully, so answering keeps the module serving while the mismatch
    /// stays visible.
    #[tokio::test]
    async fn an_undecodable_control_body_is_answered_rather_than_fatal() {
        for (label, body) in [
            ("not json", b"{{{".to_vec()),
            (
                "unknown op from a newer daemon",
                serde_json::to_vec(&serde_json::json!({ "op": "route.rebind" })).unwrap(),
            ),
            (
                "known op missing a required field",
                serde_json::to_vec(&serde_json::json!({ "op": "route.bind" })).unwrap(),
            ),
        ] {
            let (tx, mut rx) = mpsc::channel::<Frame>(4);
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                control_flags(),
                0,
                0,
                51,
                body,
            )
            .unwrap();

            let registry = Arc::new(quota_core::Registry::new(Vec::new()));
            let vault = VaultClient::new(std::path::PathBuf::from("/nonexistent"));
            let result =
                handle_control_request(frame, &tx, &registry, &vault, &ServeCounters::default())
                    .await;

            // The handler must not signal failure upward: that is what the frame
            // loop treats as fatal.
            assert!(result.is_ok(), "{label}: escalated to the frame loop");

            let reply = rx
                .try_recv()
                .unwrap_or_else(|_| panic!("{label}: the daemon received nothing"));
            assert_eq!(reply.header.ty, FrameType::Error, "{label}");
            assert_eq!(reply.header.channel, 0, "{label}");
            assert_eq!(reply.header.corr, 51, "{label}");

            // Not vacuous: the reply names the failure in the daemon's own
            // vocabulary, so this cannot pass on an empty error.
            let error: ErrorBody = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(error.code, "invalid_control_body", "{label}");
            assert!(!error.message.is_empty(), "{label}");
        }
    }

    #[test]
    fn quota_config_accepts_jsonc_and_unknown_fields() {
        let config = parse_quota_config(
            r#"{
                // reset policy, reloaded live
                "codex": { "auto_use_resets": 86400, },
                "future_provider": true,
            }"#,
        )
        .unwrap();
        assert_eq!(config.codex.auto_use_resets, 86_400);
    }

    #[test]
    fn absent_or_malformed_quota_config_defaults_off() {
        let absent = temp_config_path("absent");
        let malformed = temp_config_path("malformed");
        std::fs::write(&malformed, "{ not-jsonc").unwrap();

        assert_eq!(
            load_quota_config_file(&absent).0.status().config,
            QuotaConfig::default()
        );
        assert_eq!(
            load_quota_config_file(&malformed).0.status().config,
            QuotaConfig::default()
        );

        let _ = std::fs::remove_file(malformed);
    }

    /// Health reports the config in force after a reload, not the startup one.
    ///
    /// Through the real JSONC parser and the registry's own handle, so this
    /// fails if the registry keeps a copy, or health reads anything other than
    /// what the providers read.
    #[test]
    fn health_reports_the_live_quota_config_and_when_it_loaded() {
        let path = temp_config_path("health-live");
        std::fs::write(
            &path,
            r#"{ "codex": { "auto_use_resets": 3600, "redeem_on_account_wall_min_reset_secs": 86400 } }"#,
        )
        .unwrap();
        let (live, mut reloader) = load_quota_config_file(&path);
        let registry = Registry::with_defaults(live, None);
        let quota_config = |registry: &Registry| {
            let HealthReport { metrics, .. } = health_report(
                &healthy_snapshot(),
                &test_vault(),
                &ServeCounters::default(),
                &Default::default(),
                registry.live_config(),
            )
            .into_parts()
            .0;
            metrics.unwrap()["quotaConfig"].clone()
        };
        let armed = quota_config(&registry);
        assert_eq!(armed["codexAutoUseResetsSecs"], 3600);
        assert_eq!(armed["codexRedeemOnAccountWallMinResetSecs"], 86400);
        assert_eq!(armed["codexResetsArmed"], true);
        assert!(armed["loadedAt"].is_string(), "{armed}");

        std::fs::write(&path, "{ \"codex\": { \"auto_use_resets\": 3600 } }").unwrap();
        assert!(reloader.check().is_some());
        let unset = quota_config(&registry);
        assert_eq!(unset["codexRedeemOnAccountWallMinResetSecs"], 0);
        assert_eq!(unset["codexResetsArmed"], true);

        // JSONC with a comment, and a different length so the edit is seen
        // whatever the timestamp resolution.
        std::fs::write(&path, "{ // off\n \"codex\": { \"auto_use_resets\": 0 } }").unwrap();
        assert!(reloader.check().is_some());
        let disarmed = quota_config(&registry);
        assert_eq!(disarmed["codexAutoUseResetsSecs"], 0);
        assert_eq!(disarmed["codexRedeemOnAccountWallMinResetSecs"], 0);
        assert_eq!(disarmed["codexResetsArmed"], false);
        assert_eq!(disarmed["lastError"], serde_json::Value::Null);

        let _ = std::fs::remove_file(path);
    }

    /// The daemon still delivers the approved settings, which allow it.
    #[test]
    fn health_says_that_a_broken_settings_file_holds_automatic_resets_back() {
        let path = temp_config_path("health-broken-file");
        let _ = std::fs::remove_file(&path);
        let live = LiveQuotaConfig::daemon_managed().with_user_file(user_file_check(path.clone()));
        let armed = json!({"codex": {"auto_use_resets": 3600}, "muse": {"team_id": "team"}});
        live.apply_managed(Ok(serde_json::from_value(armed).unwrap()));
        let health = || {
            let HealthReport {
                detail, metrics, ..
            } = health_report(
                &healthy_snapshot(),
                &test_vault(),
                &ServeCounters::default(),
                &Default::default(),
                Some(&live),
            )
            .into_parts()
            .0;
            (detail, metrics.unwrap()["quotaConfig"].clone())
        };
        let (detail, config) = health();
        assert_eq!(detail, None, "a missing file is in order");
        assert_eq!(config["codexResetsArmed"], true);

        std::fs::write(&path, r#"{"codex": {"auto_use_resets": 0"#).unwrap();
        live.check_user_file();
        let (detail, config) = health();
        assert_eq!(
            detail.as_deref(),
            Some(
                "No saved reset is used by itself, because the settings file isn't valid JSONC. \
                 `ck doctor` names the file."
            )
        );
        assert_eq!(config["codexResetsArmed"], false);
        assert_eq!(config["codexAutoUseResetsSecs"], 0);
        assert_eq!(config["lastError"], "the settings file isn't valid JSONC");
        assert_eq!(live.muse().team_id.as_deref(), Some("team"));

        // The daemon refuses the value and goes on with the approved ones.
        std::fs::write(&path, r#"{"codex": {"saved_resets": "off"}}"#).unwrap();
        live.check_user_file();
        let (detail, config) = health();
        let detail = detail.unwrap();
        assert!(
            detail.contains("a value that isn't allowed, in codex.saved_resets"),
            "{detail}"
        );
        assert_eq!(config["codexResetsArmed"], false);

        std::fs::write(&path, "{ // any valid file\n}").unwrap();
        live.check_user_file();
        let (detail, config) = health();
        assert_eq!(detail, None);
        assert_eq!(config["codexResetsArmed"], true);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn health_reports_the_live_claude_resets_setting() {
        let path = temp_config_path("health-claude");
        let quota_config = |live: &LiveQuotaConfig| {
            let HealthReport { metrics, .. } = health_report(
                &healthy_snapshot(),
                &test_vault(),
                &ServeCounters::default(),
                &Default::default(),
                Some(live),
            )
            .into_parts()
            .0;
            metrics.unwrap()["quotaConfig"].clone()
        };
        std::fs::write(&path, r#"{ "claude": { "auto_use_resets": 86400 } }"#).unwrap();
        let (live, mut reloader) = load_quota_config_file(&path);
        let armed = quota_config(&live);
        assert_eq!(armed["claudeAutoUseResetsSecs"], 86400);
        assert_eq!(armed["claudeResetsArmed"], true);
        assert_eq!(armed["codexResetsArmed"], false);

        std::fs::write(&path, r#"{ "codex": { "auto_use_resets": 3600 } }"#).unwrap();
        assert!(reloader.check().is_some());
        let off = quota_config(&live);
        assert_eq!(off["claudeAutoUseResetsSecs"], 0);
        assert_eq!(off["claudeResetsArmed"], false);
        assert_eq!(off["codexResetsArmed"], true);
        let _ = std::fs::remove_file(path);
    }

    /// Drive the REAL channel-0 control handler with a `health.check` Request and
    /// assert it answers with a well-formed `HealthCheck` Response carrying the
    /// domain metrics. Exercises the actual arm + registry + mapper, not a mock.
    #[tokio::test]
    async fn health_check_control_request_returns_domain_report() {
        let registry = Arc::new(Registry::with_defaults(QuotaConfig::default(), None));
        let response =
            health_cause_tests::health_check_response(&registry, &ServeCounters::default()).await;

        let body: ModuleControlResponse = serde_json::from_slice(&response).unwrap();
        let ModuleControlResponse::HealthCheck {
            status, metrics, ..
        } = body
        else {
            panic!("expected a HealthCheck response");
        };
        // No refresher tick has run in this fresh registry and it was just
        // created (within the stall horizon), so it is healthy/Ok, not stalled.
        assert_eq!(status, HealthStatus::Ok);
        let metrics = metrics.expect("health report carries metrics");
        let obj = metrics.as_object().expect("metrics is a JSON object");
        // Every published key, not a sample: consumers are told these exist, and
        // a field silently dropped from the payload is invisible to a test that
        // lists only some of them. The equality check is what makes it an
        // enumeration -- a `contains_key` loop over a subset would still pass
        // with a key missing.
        let expected = [
            "connectionsInspected",
            "callObservationsApplied",
            "callObservationsIgnored",
            "callObservationsByWriter",
            "callObservationsVouchedPrincipals",
            "buildCommit",
            "quotaConfig",
            "providersTotal",
            "fresh",
            "stale",
            "staleEpisodesByProvider",
            "fetchAttemptsByProvider",
            "lastStaleEpisode",
            "staleSlots",
            "staleSlotsTruncated",
            "quotaDropsByProvider",
            "quotaDropsObservedContinuously",
            "quotaComparisonsNoDrop",
            "quotaNotComparable",
            "staleEpisodes",
            "pending",
            "degraded",
            "unconfigured",
            "withoutHandles",
            "cookieCohortTotal",
            "cookieLoginsStale",
            "handlesWithoutAccount",
            "scopedCredentialIds",
            "vaultEnumerationFailure",
            "retainedVaultSnapshotAgeSecs",
            "vaultMappingWarning",
            "vaultHandleState",
            "lastTickAgeSecs",
            "fetchBlackout",
            "lastFetchSuccessAgeSecs",
            "refresherStalled",
            "vaultUnmatchedDrops",
            "vaultListWatch",
            "vaultListReads",
            "vaultStaleGenerationDrops",
            "vaultConnectionsEstablished",
            "vaultAuthFailuresReported",
            "vaultRouteWarmingRetries",
            "usageRequestsServed",
            "usageRequestsRefused",
            "lastServedAgeSecs",
            "lastRefusedAgeSecs",
            "busPublishState",
            "quotaSamplesPublished",
            "quotaSamplesDropped",
            "usageWatchers",
            "usageWatchNoticesDropped",
        ];
        let mut published: Vec<&str> = obj.keys().map(String::as_str).collect();
        published.sort_unstable();
        let mut wanted = expected;
        wanted.sort_unstable();
        assert_eq!(
            published, wanted,
            "the published metric keys changed: update docs/consumer-contract.md too"
        );
        // The default registry has the full provider set and a non-empty cookie
        // cohort — a real count, not a placeholder.
        assert!(obj["providersTotal"].as_u64().unwrap() >= 27);
        assert!(obj["cookieCohortTotal"].as_u64().unwrap() >= 7);
        // Fresh registry: never ticked, nothing fetched yet.
        assert_eq!(obj["fresh"].as_u64().unwrap(), 0);
        assert_eq!(obj["scopedCredentialIds"], serde_json::json!([]));
        assert_eq!(obj["vaultEnumerationFailure"], serde_json::Value::Null);
        // Built without a credential source, so there is no vault to wait for.
        assert_eq!(obj["vaultHandleState"], serde_json::json!("no_vault"));
        assert_eq!(obj["refresherStalled"], serde_json::json!(false));
    }

    #[test]
    fn scoped_inventory_health_keeps_rows_failure_and_retained_age_distinct() {
        let snapshot = quota_core::health::HealthSnapshot {
            scoped_credential_ids: vec![
                "cookie:opencode.ai".into(),
                "oauth:anthropic:second".into(),
            ],
            vault_enumeration_failure: Some("vault route unavailable".into()),
            retained_vault_snapshot_age: Some(std::time::Duration::from_secs(73)),
            vault_mapping_warning: Some("cookie family has multiple deposits".into()),
            vault_handle_state: Some(quota_core::vault_handles::VaultHandleState::Awaiting),
            ..healthy_snapshot()
        };

        let HealthReport { metrics, .. } = health_report(
            &snapshot,
            &test_vault(),
            &ServeCounters::default(),
            &Default::default(),
            None,
        )
        .into_parts()
        .0;
        let metrics = metrics.expect("health report carries metrics");

        assert_eq!(
            metrics["scopedCredentialIds"],
            serde_json::json!(["cookie:opencode.ai", "oauth:anthropic:second"])
        );
        assert_eq!(
            metrics["vaultEnumerationFailure"],
            serde_json::json!("vault route unavailable")
        );
        assert_eq!(
            metrics["retainedVaultSnapshotAgeSecs"],
            serde_json::json!(73)
        );
        assert_eq!(
            metrics["vaultMappingWarning"],
            serde_json::json!("cookie family has multiple deposits")
        );
        assert_eq!(metrics["vaultHandleState"], serde_json::json!("awaiting"));
    }

    /// The `route.bind` arm still acks unchanged after threading the registry in.
    #[tokio::test]
    async fn route_bind_control_request_still_acks() {
        let registry = Arc::new(Registry::with_defaults(QuotaConfig::default(), None));
        let (tx, mut rx) = mpsc::channel::<Frame>(4);

        let bind = serde_json::json!({
            "op": "route.bind",
            "route_channel": 7,
            "epoch": 1,
            "target": { "kind": "management_surface", "module_id": DEFAULT_MODULE_ID },
            "identity": { "harness": "test", "session": "s1" }
        });
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            7,
            serde_json::to_vec(&bind).unwrap(),
        )
        .unwrap();

        handle_control_request(
            frame,
            &tx,
            &registry,
            &test_vault(),
            &ServeCounters::default(),
        )
        .await
        .unwrap();

        let response = rx.try_recv().expect("a response frame was sent");
        assert_eq!(response.header.ty, FrameType::Response);
        let body: ModuleControlResponse = serde_json::from_slice(&response.body).unwrap();
        assert!(matches!(body, ModuleControlResponse::RouteBindAck {}));
    }

    #[test]
    fn an_operator_app_stamp_admits_only_an_unscoped_route() {
        let stamp = serde_json::from_value(serde_json::json!({
            "app": "alfonso-desktop",
            "pid": 4242
        }))
        .unwrap();
        assert!(operator_app_admission(Some(&stamp), false));
        assert!(!operator_app_admission(Some(&stamp), true));
    }

    /// A bind whose scope stamp carries a `flow_id` is acked, not refused.
    ///
    /// This module decodes every `route.bind` body, scope stamp included, and
    /// `ScopeAttributes` refuses fields it does not know. A build linked against a
    /// protocol without `flow_id` would fail to decode such a bind, reply
    /// `invalid_control_body`, and refuse the route, so that consumer's
    /// `usage.get` would fail. The stamp is built from the protocol's own types
    /// and serialised, so its shape is the producer's rather than a hand copy.
    #[tokio::test]
    async fn a_bind_whose_scope_carries_a_flow_id_is_acked() {
        use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};
        use subc_protocol::Principal;

        let mut stamp = ScopeStamp::new(
            Principal::Reserved {
                module_id: "prefrontal".to_string(),
            },
            "head-1",
            3,
            ScopeKind::Worker,
        );
        stamp.attributes = ScopeAttributes::new().with_flow_id(Some("flow:7".to_string()));
        stamp.owner_authorized = true;
        let mut bind = serde_json::json!({
            "op": "route.bind",
            "route_channel": 7,
            "epoch": 1,
            "target": { "kind": "management_surface", "module_id": DEFAULT_MODULE_ID },
            "identity": { "harness": "test", "session": "s1" }
        });
        bind["scope"] = serde_json::to_value(&stamp).unwrap();
        assert_eq!(
            bind["scope"]["attributes"]["flow_id"], "flow:7",
            "the fixture must actually carry the field under test"
        );
        assert_route_bind_ack(bind).await;
    }

    // An older decoder rejects unknown fields in the federated scope, which
    // prevents the peer from opening a route even for a read-only quota query.
    #[tokio::test]
    async fn a_bind_with_federated_scope_metadata_is_acked() {
        use subc_protocol::scope::{
            FederatedAttributes, FederatedPeerClass, FederatedProject, RemoteClaim, RootKey,
            RootKeyKind, ScopeAttributes, ScopeKind, ScopeStamp,
        };
        use subc_protocol::{BindIdentity, Principal, RouteTarget};

        let carrier = Principal::Reserved {
            module_id: "carrier".into(),
        };
        let mut federated = FederatedAttributes::new(
            FederatedPeerClass::App,
            "a".repeat(32),
            "pairing-1".into(),
            "Paired desktop".into(),
        )
        .with_origin_principal(Some(Principal::Reserved {
            module_id: "caller".into(),
        }))
        .with_project(Some(FederatedProject::new(
            "project-1",
            RootKey::new(RootKeyKind::Label, "repo"),
        )))
        .with_remote_claim(Some(RemoteClaim::run("agent-1").with_run_id("run-1")));
        let peer_box_id = "b".repeat(32);
        federated.peer_box_id = Some(peer_box_id.clone());
        federated.validate().unwrap();

        let stamp = ScopeStamp::new(carrier.clone(), "scope-1", 3, ScopeKind::Federated)
            .with_attributes(ScopeAttributes::new().with_federated(Some(federated)));
        let bind = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: 7,
            epoch: 1,
            target: RouteTarget::ManagementSurface {
                module_id: DEFAULT_MODULE_ID.into(),
            },
            identity: BindIdentity::new("fed-app:test", "s1"),
            principal: Some(carrier),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: Some(stamp),
            call_mode: None,
        })
        .unwrap();
        let attrs = &bind["scope"]["attributes"]["federated"];
        assert_eq!(attrs["peer_box_id"], peer_box_id);
        assert_eq!(attrs["origin_principal"]["module_id"], "caller");
        assert_eq!(attrs["project"]["project_id"], "project-1");
        assert_eq!(attrs["remote_claim"]["run_id"], "run-1");
        assert_route_bind_ack(bind).await;
    }

    async fn assert_route_bind_ack(bind: serde_json::Value) {
        let registry = Arc::new(Registry::with_defaults(QuotaConfig::default(), None));
        let (tx, mut rx) = mpsc::channel::<Frame>(4);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            7,
            serde_json::to_vec(&bind).unwrap(),
        )
        .unwrap();
        handle_control_request(
            frame,
            &tx,
            &registry,
            &test_vault(),
            &ServeCounters::default(),
        )
        .await
        .unwrap();

        let response = rx.try_recv().expect("a response frame was sent");
        assert_eq!(
            response.header.ty,
            FrameType::Response,
            "route.bind was refused: {}",
            String::from_utf8_lossy(&response.body)
        );
        let body: ModuleControlResponse = serde_json::from_slice(&response.body).unwrap();
        assert!(
            matches!(body, ModuleControlResponse::RouteBindAck {}),
            "expected route.bind ack, got {body:?}"
        );
    }
}
