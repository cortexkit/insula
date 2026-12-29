use std::{fs, path::Path, time::Duration};

use serde::Serialize;
use serde_json::Value;
use subc_config::{ApplyKind, Layer, RecordedValue, Schema};
use subc_protocol::config::{
    ConfigAppliedReply, ConfigAppliedRequest, ConfigApplyResult, ConfigChanged, ConfigDeclareReply,
    ConfigDeclareRequest, ConfigGetReply, ConfigGetRequest, ConfigLayer, ConfigLayerSnapshot,
    ConfigReviewReply, ConfigReviewRequest, ConfigStatus, ConfigView,
};
use tokio::{io::DuplexStream, task::JoinHandle, time::timeout};

use super::*;

const MODULE: &str = "quota-fixture";
const DEADLINE: Duration = Duration::from_secs(2);

struct ConfigHome {
    _temp: tempfile::TempDir,
    file: PathBuf,
    old: PathBuf,
    backup: PathBuf,
}

impl ConfigHome {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let cortexkit = temp.path().join("cortexkit");
        fs::create_dir(&cortexkit).unwrap();
        let file = quota_config_path_from(
            |key| (key == "XDG_CONFIG_HOME").then(|| temp.path().as_os_str().to_owned()),
            cfg!(windows),
            MODULE,
        )
        .unwrap();
        Self {
            _temp: temp,
            file,
            old: cortexkit.join("ck-quota.jsonc"),
            backup: cortexkit.join("ck-quota.jsonc.migrated"),
        }
    }
}

struct Wire {
    daemon: DuplexStream,
    task: JoinHandle<Result<(), ModuleError>>,
}

impl Drop for Wire {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Wire {
    async fn start(gated: bool, path: &Path) -> Self {
        let path = path.to_owned();
        let (daemon, module) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(module);
            write_frame(&mut writer, &hello_frame(MODULE, None, false)?)
                .await
                .unwrap();
            let ack = expect_hello_ack(
                &mut reader,
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await?;
            let (tx, rx) = mpsc::channel(EGRESS_BUFFER);
            let (live, reload, delivery) =
                start_quota_settings(&ack, MODULE, Some(&path), &tx).await?;
            let managed = delivery.is_some().then(|| live.clone());
            let registry = Arc::new(Registry::with_defaults(live, None));
            let serve = Arc::new(ServeCounters::default());
            let vault = Arc::new(VaultClient::new(path.with_extension("unused")));
            let cancel = CancellationToken::new();
            let reload = spawn_config_reloader(reload, cancel.clone())
                .or_else(|| Some(spawn_user_file_check(managed?, cancel.clone())));
            let _cancel_on_exit = cancel.drop_guard();
            let result = tokio::try_join!(
                module_loop(
                    &mut reader,
                    tx,
                    None,
                    registry,
                    vault,
                    Arc::clone(&serve),
                    delivery
                ),
                drain_writer(writer, rx, &serve.samples.watches),
            );
            if let Some(reload) = reload {
                reload.abort();
            }
            result.map(|_| ())
        });
        let mut wire = Self { daemon, task };
        let hello = wire.recv().await;
        assert_eq!(hello.header.ty, FrameType::Hello);
        let hello: ModuleHelloBody = serde_json::from_slice(&hello.body).expect("valid HELLO");
        assert!(hello
            .control_ops
            .unwrap()
            .iter()
            .any(|op| op == CONFIG_REVIEW_OP));
        let capabilities = if gated {
            vec![CONFIG_GATE_CAPABILITY]
        } else {
            vec![]
        };
        wire.send(FrameType::HelloAck, HELLO_CORR, &json!({
            "negotiated_ver": PROTOCOL_VERSION, "subc_ops": [], "subc_capabilities": capabilities,
        })).await;
        wire
    }

    async fn send(&mut self, ty: FrameType, corr: u64, body: &impl Serialize) {
        let frame = Frame::build(
            ty,
            control_flags(),
            0,
            0,
            corr,
            serde_json::to_vec(body).unwrap(),
        )
        .unwrap();
        timeout(DEADLINE, write_frame(&mut self.daemon, &frame))
            .await
            .unwrap()
            .unwrap();
    }

    async fn recv(&mut self) -> Frame {
        timeout(DEADLINE, read_frame(&mut self.daemon))
            .await
            .expect("expected a settings frame")
            .unwrap()
            .expect("module disconnected")
    }

    async fn next_request<T: serde::de::DeserializeOwned>(&mut self) -> (u64, T) {
        let frame = self.recv().await;
        assert_eq!(
            (frame.header.ty, frame.header.channel, frame.header.epoch),
            (FrameType::Request, 0, 0)
        );
        (
            frame.header.corr,
            serde_json::from_slice(&frame.body).expect("expected typed config request"),
        )
    }

    async fn begin_get(&mut self) -> u64 {
        let (corr, _): (_, ConfigDeclareRequest) = self.next_request().await;
        self.send(FrameType::Response, corr, &ConfigDeclareReply::new())
            .await;
        self.next_get().await
    }

    async fn next_get(&mut self) -> u64 {
        let (corr, request): (_, ConfigGetRequest) = self.next_request().await;
        assert_eq!(request, ConfigGetRequest::new());
        corr
    }

    async fn get_after_hint(&mut self, generation: u64) -> u64 {
        self.send(FrameType::Push, 0, &ConfigChanged::new(generation, vec![]))
            .await;
        self.next_get().await
    }

    async fn outcome(&mut self) -> ConfigAppliedRequest {
        let (corr, applied) = self.next_request().await;
        self.send(FrameType::Response, corr, &ConfigAppliedReply::new())
            .await;
        applied
    }

    async fn health(&mut self) -> Value {
        const CORR: u64 = 991;
        self.send(
            FrameType::Request,
            CORR,
            &ModuleControlRequest::HealthCheck {},
        )
        .await;
        let frame = self.recv().await;
        assert_eq!(
            (frame.header.ty, frame.header.corr),
            (FrameType::Response, CORR),
            "expected health, not an unsolicited config call"
        );
        let ModuleControlResponse::HealthCheck { metrics, .. } =
            serde_json::from_slice(&frame.body).unwrap()
        else {
            panic!("expected a health reply");
        };
        metrics.unwrap().get("quotaConfig").unwrap().clone()
    }

    async fn review(&mut self, bytes: &[u8], base: Option<ConfigView>) -> ConfigReviewReply {
        const CORR: u64 = 992;
        let request = ConfigReviewRequest::new(
            base.as_ref().map_or(0, |view| view.generation),
            vec![ConfigLayerSnapshot::file(
                MODULE,
                ConfigLayer::User,
                "test.jsonc",
                Some(bytes.to_vec()),
            )],
            base,
        );
        self.send(FrameType::Request, CORR, &request).await;
        let frame = self.recv().await;
        assert_eq!(
            (frame.header.ty, frame.header.corr, frame.header.channel),
            (FrameType::Response, CORR, 0)
        );
        serde_json::from_slice(&frame.body).unwrap()
    }
}

fn view(generation: u64, attempt: Option<u64>, effective: Value) -> ConfigView {
    let status = if attempt.is_some() {
        ConfigStatus::Pending
    } else {
        ConfigStatus::Active
    };
    let mut view = ConfigView::new(generation, effective, Default::default(), vec![], status);
    view.attempt = attempt;
    view
}

#[tokio::test]
async fn declaration_has_a_closed_annotated_schema_and_module_user_file() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let (_, declaration): (_, ConfigDeclareRequest) = wire.next_request().await;
    assert_eq!(
        Path::new(&declaration.user_file),
        home._temp.path().join("cortexkit/quota-fixture.jsonc")
    );
    assert!(declaration.project_dirs.is_empty());

    let document = declaration.schema;
    assert_eq!(document["title"], "Usage Limits");
    assert_eq!(
        document["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    let compiled = Schema::new(document.clone()).expect("daemon settings schema must compile");
    let defaults = compiled.defaults();
    assert_eq!(defaults["codex"], json!({"saved_resets": "by_hand"}));
    assert!(defaults.pointer("/muse/team_id").is_none());
    assert!(defaults.pointer("/litellm/base_url").is_none());
    for path in [
        "",
        "/properties/codex",
        "/properties/muse",
        "/properties/litellm",
    ] {
        assert_eq!(
            document.pointer(path).unwrap()["unevaluatedProperties"],
            false
        );
    }
    for path in [
        "/properties/codex/properties/auto_use_resets",
        "/properties/codex/properties/redeem_on_account_wall_min_reset_secs",
        "/properties/muse/properties/team_id",
        "/properties/litellm/properties/base_url",
    ] {
        let leaf = document.pointer(path).unwrap();
        for field in ["title", "description"] {
            assert!(
                leaf[field].as_str().is_some_and(|text| !text.is_empty()),
                "{path} lacks {field}"
            );
        }
        assert_eq!(leaf["x-ck-apply"], "live");
        assert_eq!(leaf["x-ck-layers"], json!(["user"]));
        if path.contains("/codex/") {
            assert_eq!(leaf["type"], "integer");
            assert_eq!(leaf["minimum"], 0);
            assert!(leaf.get("default").is_none());
        } else {
            assert_eq!(leaf["type"], "string");
            assert_eq!(leaf["x-ck-required"], false);
            assert!(leaf.get("default").is_none());
        }
    }
}

/// The page offers one choice per provider. The older numbers aren't on it.
#[test]
fn the_page_shows_one_saved_reset_choice_per_provider_and_no_number() {
    let document = crate::managed_settings::schema_document();
    for provider in ["codex", "claude"] {
        let settings = document["properties"][provider]["properties"]
            .as_object()
            .unwrap();
        let shown: Vec<&str> = settings
            .iter()
            .filter(|(_, setting)| setting["x-ck-hidden"] != true)
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(shown, ["saved_resets"], "{provider}");
    }
    let compiled = Schema::new(document).expect("daemon settings schema must compile");
    assert_eq!(
        compiled.defaults()["codex"],
        json!({"saved_resets":"by_hand"})
    );
    assert_eq!(
        compiled.defaults()["claude"],
        json!({"saved_resets":"by_hand"})
    );
}

#[test]
fn the_schema_accepts_all_three_old_numbers_without_defaulting_them() {
    let document = json!({
        "codex": {"auto_use_resets": 3600, "redeem_on_account_wall_min_reset_secs": 172800},
        "claude": {"auto_use_resets": 7200}
    });
    assert_eq!(
        crate::managed_settings::refused_setting(document.clone()),
        None
    );
    let home = ConfigHome::new();
    fs::write(&home.file, document.to_string()).unwrap();
    assert!(crate::doctor::settings_problem(&home.file).is_none());
}

#[test]
fn the_file_uses_a_written_choice_then_the_old_number_then_by_hand() {
    let home = ConfigHome::new();
    for (codex, claude, expected) in [
        (
            json!({"redeem_on_account_wall_min_reset_secs": 9000}),
            json!({}),
            ["by_hand", "by_hand"],
        ),
        (
            json!({"auto_use_resets": 0}),
            json!({"auto_use_resets": 0}),
            ["by_hand", "by_hand"],
        ),
        (
            json!({"auto_use_resets": 1}),
            json!({"auto_use_resets": 1}),
            ["when_work_stops", "before_expiry"],
        ),
        (
            json!({"saved_resets": "by_hand", "auto_use_resets": 1}),
            json!({"saved_resets": "by_hand", "auto_use_resets": 1}),
            ["by_hand", "by_hand"],
        ),
        (
            json!({"saved_resets": "before_expiry", "auto_use_resets": 1}),
            json!({"saved_resets": "when_work_stops", "auto_use_resets": 1}),
            ["before_expiry", "when_work_stops"],
        ),
        (
            json!({"saved_resets": "someday", "auto_use_resets": 1}),
            json!({"saved_resets": "someday", "auto_use_resets": 1}),
            ["by_hand", "by_hand"],
        ),
    ] {
        fs::write(
            &home.file,
            json!({"codex":codex,"claude":claude}).to_string(),
        )
        .unwrap();
        let (live, _) = load_quota_config_file(&home.file);
        assert_eq!(
            ["codex", "claude"].map(|provider| live.saved_reset_use(provider).as_str()),
            expected
        );
    }
}

#[tokio::test]
async fn daemon_views_use_the_source_to_distinguish_a_choice_from_the_default() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let first = wire.begin_get().await;
    for (index, (status, source, choice, number, expected)) in [
        (
            ConfigStatus::Active,
            Some(Layer::Default),
            "by_hand",
            0,
            ["by_hand", "by_hand"],
        ),
        (
            ConfigStatus::Active,
            Some(Layer::Default),
            "by_hand",
            1,
            ["when_work_stops", "before_expiry"],
        ),
        (
            ConfigStatus::Pending,
            Some(Layer::Default),
            "by_hand",
            1,
            ["when_work_stops", "before_expiry"],
        ),
        (
            ConfigStatus::Unstamped,
            Some(Layer::Default),
            "by_hand",
            1,
            ["when_work_stops", "before_expiry"],
        ),
        (
            ConfigStatus::Active,
            Some(Layer::User),
            "by_hand",
            1,
            ["by_hand", "by_hand"],
        ),
        (
            ConfigStatus::Active,
            None,
            "by_hand",
            1,
            ["by_hand", "by_hand"],
        ),
        (
            ConfigStatus::Pending,
            Some(Layer::User),
            "before_expiry",
            1,
            ["before_expiry", "before_expiry"],
        ),
        (
            ConfigStatus::Pending,
            Some(Layer::User),
            "someday",
            1,
            ["by_hand", "by_hand"],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let generation = index as u64 + 1;
        let get = if index == 0 {
            first
        } else {
            wire.get_after_hint(generation).await
        };
        let pending = status == ConfigStatus::Pending;
        let mut delivered = view(
            generation,
            pending.then_some(generation),
            json!({
                "codex":{"saved_resets":choice,"auto_use_resets":number,"redeem_on_account_wall_min_reset_secs":9000},
                "claude":{"saved_resets":choice,"auto_use_resets":number}
            }),
        );
        delivered.status = status;
        if let Some(source) = source {
            delivered
                .sources
                .insert("/codex/saved_resets".into(), source);
            delivered
                .sources
                .insert("/claude/saved_resets".into(), source);
        }
        let reply = if pending {
            ConfigGetReply::new(None, Some(delivered))
        } else {
            ConfigGetReply::new(Some(delivered), None)
        };
        wire.send(FrameType::Response, get, &reply).await;
        if pending {
            let result = if choice == "someday" {
                ConfigApplyResult::Nack
            } else {
                ConfigApplyResult::Ack
            };
            assert_eq!(wire.outcome().await.result, result);
        }
        let health = wire.health().await;
        assert_eq!(health["codexSavedResets"], expected[0], "view {index}");
        assert_eq!(health["claudeSavedResets"], expected[1], "view {index}");
    }
}

/// An app shows these texts to a person who never opens the settings file.
#[test]
fn no_text_on_the_page_names_a_file_or_a_key() {
    fn check(node: &Value, seen: &mut usize) {
        if node["x-ck-hidden"] == true {
            return;
        }
        for field in ["title", "description"] {
            let text = node[field].as_str().unwrap();
            for word in ["file", ".json", "_", "insula", "schema"] {
                assert!(!text.contains(word), "{word:?} in {text:?}");
            }
            *seen += 1;
        }
        for child in node["properties"].as_object().into_iter().flatten() {
            check(child.1, seen);
        }
    }
    let mut seen = 0;
    check(&crate::managed_settings::schema_document(), &mut seen);
    assert_eq!(seen, 18, "the page, four sections and four settings");
}

/// The docs site looks up each setting by its heading in the module's page.
#[test]
fn the_docs_page_has_a_heading_for_each_setting_and_no_other() {
    fn leaves(object: &Value, path: &str, found: &mut Vec<String>) {
        for (name, child) in object["properties"].as_object().unwrap() {
            let path = format!("{path}/{name}");
            if child.get("properties").is_some() {
                leaves(child, &path, found);
            } else {
                found.push(path);
            }
        }
    }
    let mut settings = Vec::new();
    leaves(
        &crate::managed_settings::schema_document(),
        "",
        &mut settings,
    );
    settings.sort();

    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/module/insula.md");
    // Git on Windows checks the page out with CRLF line ends.
    let page = fs::read_to_string(page).unwrap().replace("\r\n", "\n");
    let section = page.split("\n## Settings\n").nth(1).unwrap();
    let section = section.split("\n## ").next().unwrap();
    let mut headings: Vec<String> = section
        .lines()
        .filter_map(|line| line.strip_prefix("### `")?.strip_suffix('`'))
        .map(str::to_owned)
        .collect();
    headings.sort();
    assert!(!settings.is_empty());
    assert_eq!(headings, settings);
}

#[tokio::test]
async fn delivery_prefers_pending_acks_its_attempt_and_refetches_on_change() {
    let home = ConfigHome::new();
    fs::write(&home.file, br#"{"codex":{"saved_resets":"before_expiry"}}"#).unwrap();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    assert_eq!(
        wire.health().await["codexSavedResets"],
        "by_hand",
        "the local file must not arm a managed module"
    );
    let active = view(4, None, json!({"codex":{"saved_resets":"by_hand"}}));
    let pending = view(
        5,
        Some(11),
        json!({"codex":{"saved_resets":"when_work_stops"}}),
    );
    let delivery = ConfigGetReply::new(Some(active), Some(pending));
    wire.send(FrameType::Response, get, &delivery).await;
    let first = wire.outcome().await;
    assert_eq!(
        (first.generation, first.attempt, &first.result),
        (5, 11, &ConfigApplyResult::Ack)
    );
    assert!(first.reasons.is_empty());
    let health = wire.health().await;
    assert_eq!(health["codexSavedResets"], "when_work_stops");
    assert!(health["loadedAt"].is_string());

    let get = wire.get_after_hint(5).await;
    wire.send(FrameType::Response, get, &delivery).await;
    assert_eq!(
        wire.outcome().await,
        first,
        "resend the same outcome if the daemon still reports the attempt"
    );
    assert_eq!(
        wire.health().await["loadedAt"],
        health["loadedAt"],
        "reporting again must not apply again"
    );

    let get = wire.get_after_hint(6).await;
    let active = view(6, None, json!({"codex":{"saved_resets":"before_expiry"}}));
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(active), None),
    )
    .await;
    // The health reply must be next: an active view without an attempt has no ACK.
    assert_eq!(wire.health().await["codexSavedResets"], "before_expiry");
}

#[tokio::test]
async fn delivery_nacks_bad_values_and_disarms_until_a_good_view() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let good = view(
        20,
        None,
        json!({"codex":{"saved_resets":"when_work_stops"}}),
    );
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(good.clone()), None),
    )
    .await;
    let health = wire.health().await;
    assert_eq!(health["codexSavedResets"], "when_work_stops");

    let get = wire.get_after_hint(21).await;
    let pending = view(
        21,
        Some(9),
        json!({"codex":{"saved_resets":"when_work_stops","redeem_on_account_wall_min_reset_secs":"do-not-echo"}}),
    );
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(good), Some(pending)),
    )
    .await;
    let nack = wire.outcome().await;
    assert_eq!(
        (nack.generation, nack.attempt, nack.result),
        (21, 9, ConfigApplyResult::Nack)
    );
    assert_eq!(nack.reasons.len(), 1);
    assert!(nack.reasons[0].contains("/codex/redeem_on_account_wall_min_reset_secs"));
    assert!(!nack.reasons[0].contains("do-not-echo"));
    let disarmed = wire.health().await;
    assert_eq!(disarmed["codexSavedResets"], "by_hand");
    assert_eq!(disarmed["loadedAt"], health["loadedAt"]);
    assert_eq!(disarmed["lastError"], nack.reasons[0]);

    let get = wire.get_after_hint(22).await;
    let good = view(22, None, json!({"codex":{"saved_resets":"before_expiry"}}));
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(good), None),
    )
    .await;
    let recovered = wire.health().await;
    assert_eq!(recovered["codexSavedResets"], "before_expiry");
    assert!(recovered["lastError"].is_null());
}

#[tokio::test]
async fn get_refusal_never_falls_back_to_an_armed_file() {
    let home = ConfigHome::new();
    fs::write(
        &home.file,
        br#"{"codex":{"saved_resets":"when_work_stops"}}"#,
    )
    .unwrap();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let good = view(
        20,
        None,
        json!({"codex":{"saved_resets":"when_work_stops"}}),
    );
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(good), None),
    )
    .await;
    assert_eq!(wire.health().await["codexSavedResets"], "when_work_stops");

    let get = wire.get_after_hint(21).await;
    wire.send(
        FrameType::Error,
        get,
        &ErrorBody::new(
            subc_protocol::error_codes::CONFIG_GATED,
            "do not echo this error",
        ),
    )
    .await;
    let health = wire.health().await;
    assert_eq!(health["codexSavedResets"], "by_hand");
    assert!(health["lastError"].as_str().unwrap().contains("gated"));
    assert!(!health["lastError"]
        .as_str()
        .unwrap()
        .contains("do not echo"));
}

/// The daemon serves the last approved settings and says nothing about the edit.
#[tokio::test]
async fn a_hand_edit_that_breaks_the_file_switches_automatic_resets_off() {
    let home = ConfigHome::new();
    fs::write(
        &home.file,
        br#"{"codex":{"saved_resets":"when_work_stops"}}"#,
    )
    .unwrap();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let approved = view(
        20,
        None,
        json!({"codex":{"saved_resets":"when_work_stops"}}),
    );
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(approved), None),
    )
    .await;
    assert_eq!(wire.health().await["codexSavedResets"], "when_work_stops");

    fs::write(&home.file, br#"{"codex":{"saved_resets":"#).unwrap();
    let health = timeout(CONFIG_RELOAD_INTERVAL * 2, async {
        loop {
            let health = wire.health().await;
            if health["codexSavedResets"] == "by_hand" {
                break health;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("a broken file must switch automatic resets off");
    assert_eq!(health["lastError"], "the settings file isn't valid JSONC");
}

#[tokio::test]
async fn without_config_gate_loads_module_file_without_declaring() {
    let home = ConfigHome::new();
    fs::write(
        home._temp.path().join("cortexkit/quota-fixture.jsonc"),
        br#"{"codex":{"saved_resets":"before_expiry"}}"#,
    )
    .unwrap();
    let mut wire = Wire::start(false, &home.file).await;
    assert_eq!(wire.health().await["codexSavedResets"], "before_expiry");
}

#[test]
fn migration_copies_exact_bytes_and_archives_the_old_file() {
    let home = ConfigHome::new();
    let text = b"// Keep this comment\r\n{\"codex\":{\"auto_use_resets\":300,},}\r\n";
    fs::write(&home.old, text).unwrap();
    settings_file::migrate(&home.file).unwrap();
    assert_eq!(fs::read(&home.file).unwrap(), text);
    assert_eq!(fs::read(&home.backup).unwrap(), text);
    assert!(!home.old.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&home.file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn migration_leaves_both_files_alone_if_the_new_file_exists() {
    let home = ConfigHome::new();
    fs::write(&home.old, b"// old\n{}").unwrap();
    fs::write(&home.file, b"// new\n{}").unwrap();
    settings_file::migrate(&home.file).unwrap();
    assert_eq!(fs::read(&home.old).unwrap(), b"// old\n{}");
    assert_eq!(fs::read(&home.file).unwrap(), b"// new\n{}");
    assert!(!home.backup.exists());
}

#[tokio::test]
async fn migration_preserves_invalid_old_content_but_first_apply_refuses_it() {
    let home = ConfigHome::new();
    let invalid = br#"{"codex":{"auto_use_resets":300},"muse":{"team_id":[]}}"#;
    assert!(parse_quota_config(std::str::from_utf8(invalid).unwrap()).is_err());
    fs::write(&home.old, invalid).unwrap();
    settings_file::migrate(&home.file).unwrap();
    let migrated = fs::read(&home.file).unwrap();
    assert_eq!(migrated, invalid);
    assert_eq!(fs::read(&home.backup).unwrap(), invalid);
    assert!(!home.old.exists());

    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let bad = view(1, Some(1), serde_json::from_slice(&migrated).unwrap());
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(None, Some(bad)),
    )
    .await;
    assert_eq!(wire.outcome().await.result, ConfigApplyResult::Nack);
    let health = wire.health().await;
    assert_eq!(health["codexSavedResets"], "by_hand");
    assert!(health["loadedAt"].is_null());
    assert!(health["lastError"]
        .as_str()
        .unwrap()
        .contains("/muse/team_id"));
}

#[tokio::test]
async fn the_claude_resets_leaf_is_declared_reviewed_and_applied_like_the_codex_one() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let (corr, declaration): (_, ConfigDeclareRequest) = wire.next_request().await;
    let document = declaration.schema;
    assert_eq!(
        Schema::new(document.clone()).unwrap().defaults()["claude"],
        json!({"saved_resets": "by_hand"})
    );
    assert_eq!(
        document["properties"]["claude"]["unevaluatedProperties"],
        false
    );
    let leaf = &document["properties"]["claude"]["properties"]["auto_use_resets"];
    let codex = &document["properties"]["codex"]["properties"]["auto_use_resets"];
    for field in ["type", "minimum", "default", "x-ck-apply", "x-ck-layers"] {
        assert_eq!(leaf[field], codex[field], "{field}");
    }
    assert!(leaf["description"].as_str().is_some_and(|t| !t.is_empty()));

    wire.send(FrameType::Response, corr, &ConfigDeclareReply::new())
        .await;
    let get = wire.next_get().await;
    let good = view(20, None, json!({"claude":{"saved_resets":"before_expiry"}}));
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(good), None),
    )
    .await;
    let health = wire.health().await;
    assert_eq!(health["claudeSavedResets"], "before_expiry");

    // Anything but whole non-negative seconds is refused. The refusal names the
    // leaf without its value, and the rule is off until a good view.
    let mut generation = 20;
    for value in [json!("do-not-echo"), json!(-1), json!(90.5), json!(null)] {
        generation += 1;
        let get = wire.get_after_hint(generation).await;
        let bad = view(
            generation,
            Some(31),
            json!({"claude":{"auto_use_resets":value}}),
        );
        wire.send(
            FrameType::Response,
            get,
            &ConfigGetReply::new(None, Some(bad)),
        )
        .await;
        let refused = wire.outcome().await;
        assert_eq!(refused.result, ConfigApplyResult::Nack, "{value}");
        assert!(
            refused.reasons[0].starts_with("/claude/auto_use_resets: "),
            "{:?}",
            refused.reasons
        );
        assert!(!refused.reasons[0].contains("do-not-echo"));
        assert_eq!(
            wire.health().await["claudeSavedResets"],
            "by_hand",
            "{value}"
        );

        generation += 1;
        let get = wire.get_after_hint(generation).await;
        let good = view(
            generation,
            None,
            json!({"claude":{"saved_resets":"before_expiry"}}),
        );
        wire.send(
            FrameType::Response,
            get,
            &ConfigGetReply::new(Some(good), None),
        )
        .await;
        assert_eq!(wire.health().await["claudeSavedResets"], "before_expiry");
    }
}

#[tokio::test]
async fn review_lists_changed_leaves_or_one_pointer_refusal_without_applying() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let _get = wire.begin_get().await;
    let mut base = view(
        8,
        None,
        json!({
            "codex":{"saved_resets":"by_hand","auto_use_resets":30},
            "claude":{"saved_resets":"by_hand"},
        }),
    );
    base.sources
        .insert("/codex/saved_resets".into(), Layer::Default);
    base.sources
        .insert("/claude/saved_resets".into(), Layer::Default);
    base.sources
        .insert("/codex/auto_use_resets".into(), Layer::User);
    let candidate = br#"{
        "codex":{"saved_resets":"by_hand","auto_use_resets":30},
        "litellm":{"base_url":"https://quota.example"},
    }"#;
    let valid = wire.review(candidate, Some(base)).await;
    assert!(valid.refusals.is_empty());
    assert_eq!(valid.fields.len(), 2);
    let codex = &valid.fields[0];
    assert_eq!(
        (
            codex.path.as_str(),
            codex.apply,
            codex.old_source,
            codex.new_source
        ),
        (
            "/codex/saved_resets",
            ApplyKind::Live,
            Layer::Default,
            Layer::User
        )
    );
    assert_eq!(codex.old, RecordedValue::new(json!("when_work_stops")));
    assert_eq!(codex.new, RecordedValue::new(json!("by_hand")));
    let lite = &valid.fields[1];
    assert_eq!(
        (lite.path.as_str(), lite.apply),
        ("/litellm/base_url", ApplyKind::Live)
    );
    assert_eq!(lite.new, RecordedValue::new(json!("https://quota.example")));

    let invalid = wire
        .review(
            br#"{"codex":{"auto_use_resets":-15}, "muse":{"team_id":42}}"#,
            None,
        )
        .await;
    assert!(invalid.fields.is_empty());
    assert_eq!(invalid.refusals.len(), 1);
    assert_eq!(invalid.refusals[0].code, "value_invalid");
    assert_eq!(invalid.refusals[0].paths, ["/codex/auto_use_resets"]);
    assert!(!invalid.refusals[0].reasons[0].contains("-15"));
    assert_eq!(wire.health().await["codexSavedResets"], "by_hand");
}

#[tokio::test]
async fn health_reports_daemon_and_file_sources() {
    let home = ConfigHome::new();
    let mut managed = Wire::start(true, &home.file).await;
    let _get = managed.begin_get().await;
    assert_eq!(managed.health().await["source"], "daemon");
    let mut legacy = Wire::start(false, &home.file).await;
    assert_eq!(legacy.health().await["source"], "file");
}

#[test]
fn migration_without_a_legacy_file_is_a_no_op() {
    let home = ConfigHome::new();
    settings_file::migrate(&home.file).unwrap();
    assert!(!home.file.exists());
    assert!(!home.backup.exists());
}

#[test]
fn migration_refuses_an_existing_archive_without_changing_either_copy() {
    let home = ConfigHome::new();
    fs::write(&home.old, b"// legacy\n{}").unwrap();
    fs::write(&home.backup, b"// archive\n{}").unwrap();
    let error = settings_file::migrate(&home.file).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&home.old).unwrap(), b"// legacy\n{}");
    assert_eq!(fs::read(&home.backup).unwrap(), b"// archive\n{}");
    assert!(!home.file.exists());
}

#[tokio::test]
async fn the_file_poller_applies_an_edit_to_the_live_settings() {
    let home = ConfigHome::new();
    fs::write(&home.file, br#"{"muse":{"team_id":"old"}}"#).unwrap();
    let (live, reloader) = load_quota_config_file(&home.file);
    assert_eq!(live.muse().team_id.as_deref(), Some("old"));
    fs::write(&home.file, br#"{"muse":{"team_id":"new"}}"#).unwrap();

    let cancel = CancellationToken::new();
    let reload = spawn_config_reloader(Some(reloader), cancel.clone()).unwrap();
    let _cancel_on_exit = cancel.clone().drop_guard();
    let updated = timeout(CONFIG_RELOAD_INTERVAL * 2, async {
        while live.muse().team_id.as_deref() != Some("new") {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    cancel.cancel();
    reload.await.unwrap();
    updated.expect("file edit must reach the existing live config handle");
}

#[tokio::test(start_paused = true)]
async fn an_expired_get_disarms_and_reports_a_timeout() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let active = view(1, None, json!({"codex":{"saved_resets":"when_work_stops"}}));
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(active), None),
    )
    .await;
    let good = wire.health().await;
    assert_eq!(good["codexSavedResets"], "when_work_stops");

    let _unanswered = wire.get_after_hint(2).await;
    tokio::time::advance(Duration::from_secs(31)).await;
    let timed_out = wire.health().await;
    assert_eq!(timed_out["codexSavedResets"], "by_hand");
    assert_eq!(timed_out["loadedAt"], good["loadedAt"]);
    assert_eq!(timed_out["lastError"], "config.get: request timed out");
}

/// The daemon is slow at the start and answers neither the declaration nor the
/// first question in time. Nobody changes a setting, and they still arrive.
#[tokio::test(start_paused = true)]
async fn a_call_without_an_answer_is_made_again() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let (_unanswered, first): (_, ConfigDeclareRequest) = wire.next_request().await;
    tokio::time::advance(Duration::from_secs(31)).await;
    assert_eq!(wire.health().await["codexSavedResets"], "by_hand");
    tokio::time::advance(FIRST_WAIT).await;
    let (declare, again): (_, ConfigDeclareRequest) = wire.next_request().await;
    assert_eq!(again, first);
    wire.send(FrameType::Response, declare, &ConfigDeclareReply::new())
        .await;

    let _unanswered = wire.next_get().await;
    tokio::time::advance(Duration::from_secs(31)).await;
    let timed_out = wire.health().await;
    assert_eq!(timed_out["lastError"], "config.get: request timed out");
    // The pause has doubled, so nothing is asked before the health reply.
    tokio::time::advance(FIRST_WAIT).await;
    assert_eq!(wire.health().await["codexSavedResets"], "by_hand");
    tokio::time::advance(FIRST_WAIT).await;
    let get = wire.next_get().await;
    let active = view(1, None, json!({"codex":{"saved_resets":"when_work_stops"}}));
    let reply = ConfigGetReply::new(Some(active), None);
    wire.send(FrameType::Response, get, &reply).await;
    let good = wire.health().await;
    assert_eq!(good["codexSavedResets"], "when_work_stops");
    assert!(good["lastError"].is_null());
}

/// A little more than the first pause before an unanswered call is made again.
const FIRST_WAIT: Duration = Duration::from_millis(5_500);

/// The daemon's answer while attempt 11 of generation 5 is pending.
fn pending_delivery() -> ConfigGetReply {
    ConfigGetReply::new(
        Some(view(4, None, json!({"codex":{"saved_resets":"by_hand"}}))),
        Some(view(
            5,
            Some(11),
            json!({"codex":{"saved_resets":"when_work_stops"}}),
        )),
    )
}

impl Wire {
    async fn refuse(&mut self, corr: u64) {
        let error = ErrorBody::new("invalid_request", "outcome not recorded");
        self.send(FrameType::Error, corr, &error).await;
    }

    /// Answer a `config.get` with `reply` and return the report that follows.
    async fn report_after(
        &mut self,
        get: u64,
        reply: &ConfigGetReply,
    ) -> (u64, ConfigAppliedRequest) {
        self.send(FrameType::Response, get, reply).await;
        self.next_request().await
    }
}

#[tokio::test]
async fn a_refused_outcome_report_is_sent_once_more_and_then_disarms() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let (report, first) = wire.report_after(get, &pending_delivery()).await;
    let applied = wire.health().await;
    assert_eq!(applied["codexSavedResets"], "when_work_stops");

    wire.refuse(report).await;
    let get = wire.next_get().await;
    assert_eq!(wire.health().await, applied, "one failure changes nothing");
    let (report, second) = wire.report_after(get, &pending_delivery()).await;
    assert_eq!(second, first);

    wire.refuse(report).await;
    // The health reply must be next: no third report and no config.get.
    let disarmed = wire.health().await;
    assert_eq!(disarmed["codexSavedResets"], "by_hand");
    assert_eq!(disarmed["lastError"], "config.applied: request refused");

    // The same attempt gets no new count, so one more failure is enough.
    let get = wire.get_after_hint(5).await;
    let (report, third) = wire.report_after(get, &pending_delivery()).await;
    assert_eq!(third, first);
    let again = wire.health().await;
    assert_eq!(again["codexSavedResets"], "when_work_stops");
    assert!(again["lastError"].is_null());
    wire.refuse(report).await;
    assert_eq!(wire.health().await["codexSavedResets"], "by_hand");
}

#[tokio::test(start_paused = true)]
async fn a_timed_out_outcome_report_is_sent_once_more_and_then_disarms() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let (_unanswered, first) = wire.report_after(get, &pending_delivery()).await;

    tokio::time::advance(Duration::from_secs(31)).await;
    let get = wire.next_get().await;
    assert_eq!(wire.health().await["codexSavedResets"], "when_work_stops");
    let (_unanswered, second) = wire.report_after(get, &pending_delivery()).await;
    assert_eq!(second, first);

    tokio::time::advance(Duration::from_secs(31)).await;
    let disarmed = wire.health().await;
    assert_eq!(disarmed["codexSavedResets"], "by_hand");
    assert_eq!(disarmed["lastError"], "config.applied: request timed out");
}

#[tokio::test(start_paused = true)]
async fn a_lost_report_and_then_an_accepted_one_keeps_the_new_settings() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let (_unanswered, first) = wire.report_after(get, &pending_delivery()).await;
    let applied = wire.health().await;

    tokio::time::advance(Duration::from_secs(31)).await;
    let get = wire.next_get().await;
    wire.send(FrameType::Response, get, &pending_delivery())
        .await;
    assert_eq!(wire.outcome().await, first);
    assert_eq!(wire.health().await, applied);
    assert_eq!(applied["codexSavedResets"], "when_work_stops");
    assert!(applied["lastError"].is_null());

    // The accepted report starts the count again: this failure is a first one.
    let get = wire.get_after_hint(5).await;
    let (report, _) = wire.report_after(get, &pending_delivery()).await;
    wire.refuse(report).await;
    wire.next_get().await;
    assert_eq!(wire.health().await, applied);
}

#[tokio::test]
async fn another_view_after_a_failed_report_replaces_it_and_starts_the_count_again() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let (report, _) = wire.report_after(get, &pending_delivery()).await;
    wire.refuse(report).await;

    let get = wire.next_get().await;
    let newer = view(
        6,
        Some(12),
        json!({"codex":{"saved_resets":"before_expiry"}}),
    );
    let newer = ConfigGetReply::new(None, Some(newer));
    let (report, outcome) = wire.report_after(get, &newer).await;
    assert_eq!((outcome.generation, outcome.attempt), (6, 12));
    wire.refuse(report).await;
    let get = wire.next_get().await;
    assert_eq!(wire.health().await["codexSavedResets"], "before_expiry");

    let active = view(7, None, json!({"codex":{"saved_resets":"when_work_stops"}}));
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(active), None),
    )
    .await;
    let health = wire.health().await;
    assert_eq!(health["codexSavedResets"], "when_work_stops");
    assert!(health["lastError"].is_null());
}

#[tokio::test]
async fn a_notice_during_a_report_that_is_then_refused_starts_one_fetch() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let (report, _) = wire.report_after(get, &pending_delivery()).await;
    wire.send(FrameType::Push, 0, &ConfigChanged::new(6, vec![]))
        .await;
    wire.refuse(report).await;

    let get = wire.next_get().await;
    let active = view(6, None, json!({"codex":{"saved_resets":"before_expiry"}}));
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(active), None),
    )
    .await;
    // The health reply must be next: the notice and the refusal share a fetch.
    assert_eq!(wire.health().await["codexSavedResets"], "before_expiry");
}

#[tokio::test]
async fn a_failed_report_of_refused_settings_is_sent_once_more() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let bad = view(5, Some(11), json!({"codex":{"auto_use_resets":"soon"}}));
    let bad = ConfigGetReply::new(None, Some(bad));
    let (report, first) = wire.report_after(get, &bad).await;
    assert_eq!(first.result, ConfigApplyResult::Nack);
    wire.refuse(report).await;

    let get = wire.next_get().await;
    assert_eq!(wire.health().await["lastError"], first.reasons[0]);
    let (report, second) = wire.report_after(get, &bad).await;
    assert_eq!(second, first);
    wire.refuse(report).await;
    let health = wire.health().await;
    assert_eq!(health["codexSavedResets"], "by_hand");
    assert_eq!(health["lastError"], "config.applied: request refused");
}

#[tokio::test]
async fn a_failed_get_after_a_failed_report_disarms() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let (report, _) = wire.report_after(get, &pending_delivery()).await;
    wire.refuse(report).await;
    let get = wire.next_get().await;
    wire.refuse(get).await;
    let disarmed = wire.health().await;
    assert_eq!(disarmed["codexSavedResets"], "by_hand");
    assert_eq!(disarmed["lastError"], "config.get: request refused");
}

#[tokio::test]
async fn a_pending_view_without_an_attempt_leaves_the_active_view_in_force() {
    let home = ConfigHome::new();
    let mut wire = Wire::start(true, &home.file).await;
    let get = wire.begin_get().await;
    let active = view(4, None, json!({"codex":{"saved_resets":"before_expiry"}}));
    let mut pending = view(
        5,
        Some(11),
        json!({"codex":{"saved_resets":"when_work_stops"}}),
    );
    pending.attempt = None;
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(Some(active), Some(pending.clone())),
    )
    .await;
    assert_eq!(wire.health().await["codexSavedResets"], "before_expiry");

    let get = wire.get_after_hint(5).await;
    wire.send(
        FrameType::Response,
        get,
        &ConfigGetReply::new(None, Some(pending)),
    )
    .await;
    let disarmed = wire.health().await;
    assert_eq!(disarmed["codexSavedResets"], "by_hand");
    assert_eq!(
        disarmed["lastError"],
        "config.get: reply did not include a settings view"
    );
}

async fn assert_settings_reject_route(channel: u16, epoch: u32) {
    let (writer, mut sent) = mpsc::channel(4);
    let live = LiveQuotaConfig::daemon_managed();
    let mut delivery = managed_settings::Delivery::new(MODULE, live, PROTOCOL_VERSION);
    delivery.declare("fixture.jsonc", &writer).await.unwrap();
    let declaration = sent.try_recv().unwrap();
    let deadline = delivery.deadline().unwrap();

    let mut reply = Frame::build(
        FrameType::Response,
        control_flags(),
        0,
        0,
        declaration.header.corr,
        serde_json::to_vec(&ConfigDeclareReply::new()).unwrap(),
    )
    .unwrap();
    reply.header.channel = channel;
    reply.header.epoch = epoch;
    assert!(!delivery.handle(&reply, &writer).await.unwrap());
    assert_eq!(delivery.deadline(), Some(deadline));
    assert!(matches!(
        sent.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn settings_reject_replies_on_a_nonzero_channel() {
    assert_settings_reject_route(1, 0).await;
}

#[tokio::test]
async fn settings_reject_replies_on_a_nonzero_epoch() {
    assert_settings_reject_route(0, 1).await;
}

#[tokio::test]
async fn a_reply_with_the_wrong_correlation_leaves_the_get_outstanding() {
    let (writer, mut sent) = mpsc::channel(4);
    let live = LiveQuotaConfig::daemon_managed();
    let mut delivery = managed_settings::Delivery::new(MODULE, live.clone(), PROTOCOL_VERSION);
    delivery.declare("fixture.jsonc", &writer).await.unwrap();
    let declare = sent.try_recv().unwrap();
    let reply =
        |corr, body| Frame::build(FrameType::Response, control_flags(), 0, 0, corr, body).unwrap();
    let declared = reply(
        declare.header.corr,
        serde_json::to_vec(&ConfigDeclareReply::new()).unwrap(),
    );
    assert!(delivery.handle(&declared, &writer).await.unwrap());
    let get = sent.try_recv().unwrap();
    let deadline = delivery.deadline().unwrap();
    let before = live.status();

    let stale_view = view(1, None, json!({"codex":{"saved_resets":"when_work_stops"}}));
    let stale = reply(
        declare.header.corr,
        serde_json::to_vec(&ConfigGetReply::new(Some(stale_view), None)).unwrap(),
    );
    delivery.handle(&stale, &writer).await.unwrap();
    assert_eq!(delivery.deadline(), Some(deadline));
    assert_eq!(live.status(), before);

    let active = view(1, None, json!({}));
    let matched = reply(
        get.header.corr,
        serde_json::to_vec(&ConfigGetReply::new(Some(active), None)).unwrap(),
    );
    assert!(delivery.handle(&matched, &writer).await.unwrap());
    assert!(delivery.deadline().is_none());
    assert!(live.status().loaded_at.is_some());
}

#[tokio::test]
async fn config_review_without_config_gate_keeps_the_file_path() {
    let home = ConfigHome::new();
    fs::write(&home.file, br#"{"muse":{"team_id":"fixture"}}"#).unwrap();
    let ack: ModuleHelloAckBody = serde_json::from_value(json!({
        "negotiated_ver": PROTOCOL_VERSION,
        "subc_ops": [],
        "subc_capabilities": [CONFIG_REVIEW_OP],
    }))
    .unwrap();
    let (writer, mut sent) = mpsc::channel(4);
    let (live, reloader, delivery) = start_quota_settings(&ack, MODULE, Some(&home.file), &writer)
        .await
        .unwrap();
    assert_eq!(live.status().source, ConfigSource::File);
    assert_eq!(live.muse().team_id.as_deref(), Some("fixture"));
    assert!(reloader.is_some());
    assert!(delivery.is_none());
    assert!(matches!(
        sent.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}
