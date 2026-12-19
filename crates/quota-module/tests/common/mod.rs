#![allow(dead_code)]
//! Shared consumer-side wire driver for the quota-module e2e tests.
//!
//! Both harnesses — `skeleton_e2e` (in-process subc daemon) and `real_daemon_e2e`
//! (the standalone `subc-core` binary supervising the module) — drive the SAME
//! consumer path against the module: authenticate as a client, `catalog.list`,
//! `route.open` the ManagementSurface, then `usage.get` on the route channel. That
//! consumer driver lives here so the two harnesses share one implementation and
//! only differ in how the daemon is stood up.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use serde_json::Value;
use subc_daemon::{read_frame, write_frame, Frame};
use subc_protocol::{BindIdentity, Flags, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_client, connection_file};
use tokio::{
    net::TcpStream,
    time::{timeout, Instant},
};

// Included by path rather than restated: this is a binary crate, so a test
// cannot `use` its constants. A second copy would drift the moment this module
// is renamed, leaving the suite exercising an id nothing uses -- which passes.
#[path = "../../src/ids.rs"]
mod ids;
#[allow(unused_imports)] // each consumer of this file uses a different subset
pub use ids::CREDENTIALS_MODULE_ID as VAULT_MODULE_ID;
pub use ids::DEFAULT_MODULE_ID as MODULE_ID;
/// How long a spawned module has to register before a test gives up.
///
/// Generous because the first test to run pays for a cold `cargo` link of the
/// module binary, and because these tests spawn real daemons and real modules
/// rather than stubs. Observed to expire on this host when three e2e tests
/// spawned concurrently under a loaded machine; the identical command passed
/// immediately afterwards.
///
/// A registration timeout is therefore weak evidence of a defect on its own.
/// Re-run before investigating: a genuine failure reproduces, and a scheduling
/// one does not. What distinguishes them is not the message, which is identical
/// either way.
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A process-unique temp path under the OS temp dir (no collision across tests).
pub fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{label}-{}-{n}", process::id()))
}

/// Expose `binary` to a test under the development name `ckdev-<name>`, and
/// return that path to spawn.
///
/// macOS shows a process by its executable's file name, and a `ck-<name>`
/// process is taken to be the production fleet binary from
/// `~/.local/share/cortexkit/bin`. A test that spawns cargo's
/// `target/debug/ck-insula` or a sibling's `ck-subc` directly would sit in
/// Activity Monitor indistinguishable from the live module, so every binary a
/// test spawns goes through here instead.
///
/// The fleet's shared helper publishes a content-addressed copy on the internal
/// disk (`/tmp/cortexkit-ckdev-<uid>/` on Unix), never under `target/`. That
/// location matters twice over. A copy is never a hard link, which macOS killed
/// at startup on a loaded Mac. And this repo's `target/` lives on an external
/// volume: a test daemon starts the module as its own macOS privacy identity, so
/// a binary run from that volume raises a removable-volume prompt, and while the
/// prompt is open every process's reads of that volume stall.
/// `rig` only guarantees the test's scratch directory exists.
pub fn ckdev_binary(binary: &Path, rig: &Path, name: &str) -> PathBuf {
    std::fs::create_dir_all(rig).expect("create the rig for a ckdev binary");
    let exposed = cortexkit_test_support::ckdev_binary(binary);
    let expected = format!("ckdev-{name}{}", std::env::consts::EXE_SUFFIX);
    assert_eq!(
        exposed.file_name().and_then(|n| n.to_str()),
        Some(expected.as_str()),
        "{} was published under an unexpected name",
        binary.display()
    );
    exposed
}

/// Variables a spawned test process inherits from the test runner, and why.
///
/// Everything else is cleared. These are the Windows system locations the OS
/// libraries resolve themselves through: without `SYSTEMROOT` Winsock cannot
/// initialise, and the module could not open a socket at all. None of them
/// names a user or a credential. Unix needs nothing from the parent: a run with
/// an empty inherited environment passes the whole e2e suite.
pub const INHERITED_ENV: &[&str] = &["SYSTEMROOT", "SYSTEMDRIVE", "WINDIR"];

/// Every variable a credential location is resolved from, pointed inside `rig`.
///
/// The module discovers provider sessions by reading files relative to the
/// home directory and the XDG / Windows profile roots. Inheriting any of them
/// from a developer's shell makes the suite read that developer's real
/// credentials and poll their real accounts -- including OAuth refresh grants
/// and usage polls that spend a shared per-account rate limit -- while the
/// tests still pass, because they accept a degraded entry as readily as a
/// healthy one. Pointing them at the rig makes every such read find nothing.
///
/// The directories need not exist: a missing credential file is the "no
/// session" case the module already handles.
pub fn isolated_env(rig: &Path) -> Vec<(&'static str, OsString)> {
    let home = rig.join("home");
    let mut env: Vec<(&'static str, OsString)> = vec![
        ("HOME", home.clone().into()),
        ("USERPROFILE", home.clone().into()),
        ("APPDATA", home.join("AppData").join("Roaming").into()),
        ("LOCALAPPDATA", home.join("AppData").join("Local").into()),
        ("XDG_CONFIG_HOME", rig.join("quota-config").into()),
        ("XDG_DATA_HOME", rig.join("xdg-data").into()),
        ("XDG_STATE_HOME", rig.join("xdg-state").into()),
        ("XDG_CACHE_HOME", rig.join("xdg-cache").into()),
        ("XDG_RUNTIME_DIR", rig.join("runtime").into()),
        ("CK_QUOTA_STATE_DIR", rig.join("quota-state").into()),
    ];
    for name in INHERITED_ENV {
        if let Some(value) = std::env::var_os(name) {
            env.push((name, value));
        }
    }
    env
}

/// Replace `command`'s whole environment with [`isolated_env`].
///
/// Clearing first, rather than overriding a list of known variables, is the
/// point: a provider key such as `MINIMAX_API_KEY` exported in the developer's
/// shell is read straight from the environment, and a deny-list goes stale the
/// day a provider adds a new variable. Anything set on `command` before this
/// call is discarded too, so set extra variables afterwards.
pub fn isolate_env<'a>(
    command: &'a mut tokio::process::Command,
    rig: &Path,
) -> &'a mut tokio::process::Command {
    command.env_clear().envs(isolated_env(rig))
}
/// Connect to a daemon from its connection file and complete the client HMAC
/// handshake. Works identically for the in-process and real-binary daemons.
pub async fn connect_consumer(connection_file_path: &Path) -> TcpStream {
    let conn = connection_file::read(connection_file_path).unwrap();
    let endpoint = conn.endpoints.first().unwrap();
    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .unwrap();
    authenticate_client(&mut stream, &conn, Duration::from_secs(2))
        .await
        .unwrap();
    stream
}

/// A route's wire identity: the `(channel, epoch)` pair the daemon assigns at
/// `route.open`. Both must be stamped on every frame sent on that route; the
/// daemon drops frames whose epoch does not match the live binding.
#[derive(Clone, Copy, Debug)]
pub struct Route {
    pub channel: u16,
    pub epoch: u32,
}

/// Send a channel-0 control request and read until its channel-0 reply for `corr`.
/// Channel-0 frames always carry epoch 0.
pub async fn control_rpc(stream: &mut TcpStream, corr: u64, body: Value) -> Frame {
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    read_until_channel0(stream, corr).await
}

async fn read_until_channel0(stream: &mut TcpStream, corr: u64) -> Frame {
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.channel == 0
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            && frame.header.corr == corr
        {
            return frame;
        }
    }
}

pub async fn read_frame_timeout(stream: &mut TcpStream) -> Frame {
    timeout(READ_TIMEOUT, async {
        read_frame(stream)
            .await
            .unwrap()
            .expect("connection should stay open")
    })
    .await
    .expect("timed out waiting for a frame")
}

/// `catalog.list` → the `modules` array.
pub async fn catalog_list(stream: &mut TcpStream, corr: u64) -> Vec<Value> {
    let frame = control_rpc(stream, corr, serde_json::json!({ "op": "catalog.list" })).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    value["modules"].as_array().cloned().unwrap_or_default()
}

/// Poll `catalog.list` until the quota module appears (real daemon spawns the
/// module asynchronously, so registration is not immediate after connect).
pub async fn wait_for_catalog(stream: &mut TcpStream, module_id: &str, wait: Duration) {
    let deadline = Instant::now() + wait;
    let mut corr = 1000;
    loop {
        let modules = catalog_list(stream, corr).await;
        if modules.iter().any(|m| m["module_id"] == module_id) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "module {module_id} did not appear in catalog within {wait:?}"
        );
        corr += 1;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn json_route_open() -> Value {
    let target = RouteTarget::ManagementSurface {
        module_id: MODULE_ID.to_string(),
    };
    // Constructed rather than written as a literal: upstream made this
    // `#[non_exhaustive]` so an added identity field does not force every
    // construction site in the fleet to migrate. Since subc-protocol 0.34 a
    // route carries no project of its own (a route's project comes only from a
    // session scope), and insula reads none, so the test route opens unscoped.
    let identity = BindIdentity::new("quota-e2e", "session-1");
    serde_json::json!({
        "op": "route.open",
        "target": target,
        "identity": identity,
    })
}

/// `route.open` the management surface; returns the route `(channel, epoch)`.
///
/// A daemon lists a module in its catalog when it spawns it, before the
/// module's HELLO registers, and answers `route.open` with `module_warming`
/// (`expected_back: true`) in between. So the open is retried on that answer
/// for up to [`SETUP_TIMEOUT`]; any other refusal fails at once.
pub async fn route_open(stream: &mut TcpStream, corr: u64) -> Route {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let mut corr = corr;
    let mut frame = control_rpc(stream, corr, json_route_open()).await;
    while frame.header.ty != FrameType::Response && Instant::now() < deadline {
        let body: Value = serde_json::from_slice(&frame.body).unwrap_or(Value::Null);
        if body["code"] != "module_warming" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        corr += 1_000;
        frame = control_rpc(stream, corr, json_route_open()).await;
    }
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "route.open should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    Route {
        channel: value["route_channel"].as_u64().unwrap() as u16,
        epoch: value["route_epoch"].as_u64().unwrap() as u32,
    }
}

/// Send a `usage.get` request on the route channel and return the decoded body.
pub async fn usage_get(stream: &mut TcpStream, route: Route, corr: u64) -> Value {
    raw_route_request(
        stream,
        route,
        corr,
        serde_json::json!({ "method": "usage.get", "params": {} }),
    )
    .await
}

/// Send a raw data-plane request on the route channel; returns the decoded body of
/// the terminal Response (panics on Error).
pub async fn raw_route_request(
    stream: &mut TcpStream,
    route: Route,
    corr: u64,
    body: Value,
) -> Value {
    let frame = raw_route_frame(stream, route, corr, body).await;
    match frame.header.ty {
        FrameType::Response => serde_json::from_slice(&frame.body).unwrap(),
        FrameType::Error => panic!(
            "route request returned error: {}",
            String::from_utf8_lossy(&frame.body)
        ),
        ty => panic!("unexpected route frame {ty:?}"),
    }
}

/// Like [`raw_route_request`] but returns the raw terminal frame (Response OR
/// Error) for callers asserting the error contract.
pub async fn raw_route_frame(
    stream: &mut TcpStream,
    route: Route,
    corr: u64,
    body: Value,
) -> Frame {
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route.channel,
        route.epoch,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == corr
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}
