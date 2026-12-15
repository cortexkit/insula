#![forbid(unsafe_code)]

//! Real-daemon supervision proof: the STANDALONE `ck-subc` daemon binary reads a
//! `subc.jsonc`, spawns + supervises `quota-module` as a child process it owns, and
//! routes `usage.get` end-to-end.
//!
//! This is the "is it actually a subc module" gate that `skeleton_e2e` cannot give:
//! skeleton_e2e runs the daemon IN-PROCESS and spawns the module itself. Here a real
//! `ck-subc` process — launched exactly as a user would run it — does the
//! spawning from config, injects `SUBC_MODULE_ID`, and supervises the child. We only
//! drive the consumer; the daemon owns the module lifecycle.
//!
//! Requires both binaries built (the harness builds them): `quota-module` (this
//! workspace) and `ck-subc` (the sibling `../subconscious` workspace). The test is
//! `#[ignore]` by default because it shells out to `cargo build` in a sibling repo
//! and binds real loopback ports — run it explicitly with
//! `cargo test -p quota-module --test it -- --ignored --nocapture real_daemon_e2e::`.

use crate::common;

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use tokio::process::{Child, Command};

use common::{
    ckdev_binary, connect_consumer, control_rpc, isolate_env, raw_route_frame, route_open,
    unique_temp_dir, usage_get, wait_for_catalog, MODULE_ID, SETUP_TIMEOUT,
};

const SUBCONSCIOUS_REL: &str = "../../../subconscious";

/// The end of the daemon's own log, for a failure message. The daemon logs to
/// a file under its data home rather than to stderr, so without this a daemon
/// that never starts fails with nothing to read.
fn daemon_log_tail(rig: &Path) -> String {
    let logs = rig
        .join("xdg-data")
        .join("cortexkit")
        .join("run")
        .join("logs");
    let Ok(entries) = std::fs::read_dir(&logs) else {
        return format!("(no daemon log folder at {})", logs.display());
    };
    let mut out = String::new();
    for entry in entries.flatten() {
        let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        out.push_str(&format!("--- {} ---\n", entry.path().display()));
        for line in &lines[lines.len().saturating_sub(40)..] {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// A real `ck-subc` daemon process plus its isolated rig dir; killed on drop.
struct RealDaemon {
    child: Child,
    rig: PathBuf,
    connection_file: PathBuf,
}

impl Drop for RealDaemon {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.rig);
    }
}

/// `CARGO_MANIFEST_DIR` is `crates/quota-module`; the sibling subconscious repo is
/// resolved relative to it so the test is location-independent.
fn subconscious_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(SUBCONSCIOUS_REL)
        .canonicalize()
        .expect("sibling ../subconscious repo must exist for the real-daemon test")
}

/// Build the subc daemon in the subconscious workspace and return its path.
/// The `subc-core` crate builds a binary named `ck-subc`; a stale `subc-core`
/// binary can linger in target/debug after the rename, so the build and the
/// path must both use the current artifact name to avoid running an old daemon.
fn build_subc_daemon() -> PathBuf {
    // An isolated worktree need not have a sibling checkout. The caller can
    // supply a prebuilt daemon; start_real_daemon still copies it to a ckdev path
    // so tests never execute or modify the installed daemon in place.
    if let Some(path) = std::env::var_os("CK_SUBC_BIN") {
        let path = PathBuf::from(path);
        assert!(path.is_file(), "CK_SUBC_BIN must name a daemon binary");
        return path;
    }
    let root = subconscious_root();
    let status = std::process::Command::new(env!("CARGO"))
        .current_dir(&root)
        .args(["build", "--bin", "ck-subc"])
        .status()
        .expect("run cargo build for the ck-subc daemon");
    assert!(status.success(), "building ck-subc failed");
    let bin = root.join("target/debug/ck-subc");
    assert!(bin.exists(), "ck-subc binary missing at {}", bin.display());
    bin
}

/// Launch a real ck-subc daemon with an isolated rig whose subc.jsonc supervises
/// our freshly-built quota-module binary. Waits for the connection file.
async fn start_real_daemon() -> RealDaemon {
    let rig = unique_temp_dir("quota-real-daemon");
    let subc_daemon = ckdev_binary(&build_subc_daemon(), &rig, "subc");
    let quota_module = ckdev_binary(Path::new(env!("CARGO_BIN_EXE_ck-insula")), &rig, "insula");
    // Both locations are the ones `isolate_env` gives the daemon below, which
    // is how the daemon finds this subc.jsonc and where it publishes its
    // connection file.
    let config_dir = rig.join("quota-config").join("cortexkit");
    let runtime_dir = rig.join("runtime");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&runtime_dir).unwrap();

    // The subc.jsonc the daemon reads: one module entry keyed by module_id, pointing
    // `program` at our binary. The daemon appends `--subc <connfile>` and injects
    // SUBC_MODULE_ID itself — we set neither here.
    let subc_jsonc = serde_json::json!({
        "version": 1,
        "modules": {
            MODULE_ID: { "protocol": "subc", "program": quota_module, "args": [], "env": {} }
        }
    });
    std::fs::write(
        config_dir.join("subc.jsonc"),
        serde_json::to_vec_pretty(&subc_jsonc).unwrap(),
    )
    .unwrap();

    // The daemon spawns the module with its own environment, so isolating the
    // daemon is what isolates the module: an inherited HOME here would have the
    // module read the developer's real provider sessions and poll their real
    // accounts. The subc.jsonc above adds nothing to that environment.
    let mut command = Command::new(&subc_daemon);
    isolate_env(&mut command, &rig);
    let child = command
        .env("SUBC_PORT", "0") // ephemeral port
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn real ck-subc daemon");

    let connection_file = runtime_dir.join("subc-connection.json");
    let deadline = tokio::time::Instant::now() + SETUP_TIMEOUT;
    while !connection_file.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "daemon did not publish a connection file within {SETUP_TIMEOUT:?}\n{}",
            daemon_log_tail(&rig)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    RealDaemon {
        child,
        rig,
        connection_file,
    }
}

/// The full supervision proof: a real ck-subc binary spawns the module from
/// subc.jsonc, it registers, and usage.get routes end-to-end returning a
/// ProviderUsage[] array (silent-degrade entries are fine — the point is the
/// real spawn + route, not live windows).
#[tokio::test]
#[ignore = "builds ck-subc in ../subconscious and binds loopback ports"]
async fn real_subc_daemon_supervises_quota_module_and_routes_usage_get() {
    let daemon = start_real_daemon().await;
    let mut consumer = connect_consumer(&daemon.connection_file).await;

    // The daemon spawns the module asynchronously; poll the catalog until it lands.
    wait_for_catalog(&mut consumer, MODULE_ID, SETUP_TIMEOUT).await;

    let provenance = control_rpc(
        &mut consumer,
        900,
        serde_json::json!({"op": "supervisor.provenance", "module_id": MODULE_ID}),
    )
    .await;
    assert_eq!(provenance.header.ty, subc_protocol::FrameType::Response);
    let provenance: serde_json::Value = serde_json::from_slice(&provenance.body).unwrap();
    assert_eq!(provenance["modules"][0]["module_id"], MODULE_ID);
    // A daemon that offers a registration channel reports how the module
    // registered, and insula must have used the channel. An older daemon
    // (the public release the release script also tests against) offers no
    // channel and reports no `registration`; insula then registers through
    // the connection file, which the rest of this test still exercises.
    let registration = &provenance["modules"][0]["registration"];
    assert!(
        registration.is_null() || registration == "channel",
        "insula registered as {registration} although the daemon reports registration"
    );

    let route = route_open(&mut consumer, 1).await;

    // Serving is cache-only: the module returns whatever its background
    // refresher has resolved so far, so poll until the first sweep warms the
    // array (or a deadline) — the real-consumer view of async-refreshed data.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
    let mut corr = 2;
    let result = loop {
        let response = usage_get(&mut consumer, route, corr).await;
        let result = response["result"]
            .as_array()
            .cloned()
            .expect("usage.get response must carry a result array");
        if !result.is_empty() || std::time::Instant::now() >= deadline {
            break result;
        }
        corr += 1;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    // Entries may be healthy or degraded depending on which provider sessions
    // exist on this machine. The proof is the SUPERVISION + ROUTE path through a
    // real daemon, so a non-panicking ProviderUsage[] suffices.
    eprintln!(
        "[real-daemon] usage.get returned {} provider entries",
        result.len()
    );
    assert!(
        !result.is_empty(),
        "expected the provider registry to return entries (healthy or degraded)"
    );
}

/// The module-level error contract holds through a REAL daemon too: an unknown
/// method on the route channel returns a canonical Error frame, not a Response.
#[tokio::test]
#[ignore = "builds ck-subc in ../subconscious and binds loopback ports"]
async fn real_daemon_unknown_method_returns_error_frame() {
    let daemon = start_real_daemon().await;
    let mut consumer = connect_consumer(&daemon.connection_file).await;
    wait_for_catalog(&mut consumer, MODULE_ID, SETUP_TIMEOUT).await;

    let route = route_open(&mut consumer, 1).await;

    let frame = raw_route_frame(
        &mut consumer,
        route,
        2,
        serde_json::json!({ "method": "does.not.exist", "params": {} }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        subc_protocol::FrameType::Error,
        "unknown method must return an Error frame"
    );
    let body: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body.code, "unknown_method");
}
