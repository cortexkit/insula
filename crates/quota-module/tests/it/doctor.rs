use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use cortexkit_doctor::{
    CheckOutput, EvidenceValue, Finding, FixClass, FixOutput, FixResult, PathCategory, Severity,
};
use cortexkit_doctor_conformance::{Adapter, Outcome};
use tempfile::TempDir as ResetTempDir;

struct Homes {
    _root: ResetTempDir,
    data: PathBuf,
    config: PathBuf,
    program: PathBuf,
}

impl Homes {
    fn new() -> Self {
        let root = ResetTempDir::new().unwrap();
        let data = root.path().join("data");
        let config = root.path().join("config");
        fs::create_dir(&data).unwrap();
        fs::create_dir_all(config.join("cortexkit")).unwrap();
        let program = super::common::ckdev_binary(
            Path::new(env!("CARGO_BIN_EXE_ck-insula")),
            root.path(),
            "insula",
        );
        Self {
            _root: root,
            data,
            config,
            program,
        }
    }

    fn config_path(&self, name: &str) -> PathBuf {
        self.config.join("cortexkit").join(name)
    }

    fn doctor(&self, args: &[&str]) -> Vec<u8> {
        self.doctor_with_reader(args, None)
    }

    fn doctor_with_reader(&self, args: &[&str], reads: Option<&str>) -> Vec<u8> {
        let mut command = Command::new(&self.program);
        command
            .arg("doctor")
            .args(args)
            .env_clear()
            .env("XDG_DATA_HOME", &self.data)
            .env("XDG_CONFIG_HOME", &self.config)
            .stdin(Stdio::null());
        if let Some(reads) = reads {
            command.env("CORTEXKIT_DOCTOR_READS", reads);
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "doctor {args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "doctor {args:?}: {output:?}");
        output.stdout
    }

    fn check(&self) -> CheckOutput {
        CheckOutput::decode(&self.doctor(&["check", "--json"])).unwrap()
    }
}

#[test]
fn settings_findings_only_carry_causes_for_callers_that_read_them() {
    let homes = Homes::new();
    let args = ["check", "--json"];
    fs::write(homes.config_path("ck-quota.jsonc"), "{}").unwrap();

    for (contents, settings_id) in [
        ("{", "settings.unreadable"),
        (r#"{"codex":{"saved_resets":"wrong"}}"#, "settings.refused"),
    ] {
        fs::write(homes.config_path("insula.jsonc"), contents).unwrap();
        let legacy = homes.doctor(&args);
        assert_eq!(
            homes.doctor_with_reader(&args, Some("finding-extras/v1,causes/v10")),
            legacy
        );
        let legacy: serde_json::Value = serde_json::from_slice(&legacy).unwrap();
        let mut with_causes: serde_json::Value =
            serde_json::from_slice(&homes.doctor_with_reader(&args, Some("causes/v1"))).unwrap();
        let findings = with_causes["findings"].as_array_mut().unwrap();
        assert_eq!(findings.len(), 2);
        for finding in findings {
            let (code, group) = match finding["id"].as_str().unwrap() {
                id if id == settings_id => ("resets_held_back", "settings"),
                "settings.legacy_file" => ("old_settings_file", "settings"),
                id => panic!("unexpected finding {id}"),
            };
            assert_eq!(
                finding.as_object_mut().unwrap().remove("causes"),
                Some(serde_json::json!([{"code": code, "group": group}]))
            );
        }
        assert_eq!(
            with_causes, legacy,
            "negotiation must change only the causes members"
        );
    }
}

fn assert_finding<'a>(output: &'a CheckOutput, id: &str, severity: Severity) -> &'a Finding {
    let [finding] = output.findings() else {
        panic!("expected only {id}, got {:?}", output.findings());
    };
    assert_eq!(finding.id().as_str(), id);
    assert_eq!(finding.severity(), severity);
    assert_eq!(finding.fix().class(), FixClass::None);
    assert!(!finding.fix().needs_stop());
    assert!(finding.fix().plan().is_none());
    finding
}

fn assert_path(finding: &Finding, expected: &Path) {
    let evidence = finding
        .evidence()
        .iter()
        .find(|item| item.name() == "path")
        .unwrap();
    assert_eq!(
        evidence.value(),
        &EvidenceValue::Path {
            category: PathCategory::Config,
            path: expected.to_str().unwrap().to_owned(),
        },
    );
}

#[test]
fn unreadable_settings_are_reported_by_stage() {
    let homes = Homes::new();
    let path = homes.config_path("insula.jsonc");
    assert!(homes.check().findings().is_empty());

    for (bytes, stage) in [
        (&b"\xff"[..], "unreadable"),
        (&b"{ \"codex\": }"[..], "not_jsonc"),
        // The daemon refuses a repeated key, also when the last one is "off".
        (
            &br#"{"codex": {"auto_use_resets": 60, "auto_use_resets": 0}}"#[..],
            "not_jsonc",
        ),
    ] {
        fs::write(&path, bytes).unwrap();
        let output = homes.check();
        let finding = assert_finding(&output, "settings.unreadable", Severity::Error);
        assert_eq!(finding.summary(), "Usage Limits can't read its settings file, so automatic saved resets stay off until it's fixed. Correct the file shown, or set the values again in Settings in Alfonso Desktop.");
        assert_path(finding, &path);
        let code = finding
            .evidence()
            .iter()
            .find(|item| item.name() == "code")
            .unwrap();
        assert_eq!(code.value(), &EvidenceValue::Code(stage.into()));
    }

    for text in [
        "{ /* settings */ \"codex\": {\"auto_use_resets\": 0,}, }",
        // The same key in two sections.
        r#"{"codex": {"saved_resets": "by_hand"}, "claude": {"saved_resets": "by_hand"}}"#,
    ] {
        fs::write(&path, text).unwrap();
        assert!(homes.check().findings().is_empty());
    }
}

/// The daemon refuses such a file and goes on with the settings that it approved
/// before. The finding says which setting it is, and never what the file has there.
#[test]
fn a_setting_that_the_daemon_refuses_is_named() {
    let homes = Homes::new();
    let path = homes.config_path("insula.jsonc");
    for (text, code, setting) in [
        (
            r#"{"codex": {"saved_resets": "private-word"}}"#,
            "value_not_allowed",
            Some("codex.saved_resets"),
        ),
        (
            r#"{"codex": {"auto_use_resets": "0"}}"#,
            "value_not_allowed",
            Some("codex.auto_use_resets"),
        ),
        (
            r#"{"codex": {"private-word": "by_hand"}}"#,
            "unknown_setting",
            Some("codex"),
        ),
        (r#"{"private-word": 1}"#, "unknown_setting", None),
        (r#"["private-word"]"#, "value_not_allowed", None),
    ] {
        fs::write(&path, text).unwrap();
        let output = homes.check();
        let finding = assert_finding(&output, "settings.refused", Severity::Error);
        assert_path(finding, &path);
        let evidence = |name: &str| {
            let item = finding.evidence().iter().find(|item| item.name() == name);
            item.map(|item| item.value().clone())
        };
        let expected = |code: &str| EvidenceValue::Code(code.into());
        assert_eq!(evidence("code"), Some(expected(code)), "{text}");
        assert_eq!(evidence("setting"), setting.map(expected), "{text}");
        assert!(
            finding
                .summary()
                .contains(setting.unwrap_or("settings file")),
            "{text}"
        );
        assert!(!finding.summary().contains("private-word"), "{text}");
    }
}

#[test]
fn legacy_settings_are_reported_only_while_they_exist() {
    let homes = Homes::new();
    assert!(homes.check().findings().is_empty());
    let old = homes.config_path("ck-quota.jsonc");
    fs::write(&old, "{}\n").unwrap();
    let output = homes.check();
    let finding = assert_finding(&output, "settings.legacy_file", Severity::Info);
    assert_eq!(finding.summary(), "An old Usage Limits settings file, ck-quota.jsonc, is still here. Usage Limits no longer reads it, so you can delete it once its values are in Settings.");
    assert_path(finding, &old);

    fs::rename(old, homes.config_path("ck-quota.jsonc.migrated")).unwrap();
    assert!(homes.check().findings().is_empty());
}

fn seed_homes(data: &Path, config: &Path) -> io::Result<()> {
    let config = config.join("cortexkit");
    fs::create_dir_all(&config)?;
    fs::write(config.join("ck-quota.jsonc"), "{}\n")?;
    fs::create_dir(data.join("existing"))?;
    fs::write(data.join("existing/item"), "leave existing data alone\n")
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, entries: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            let bytes = if kind.is_dir() {
                walk(root, &path, entries);
                None
            } else {
                assert!(kind.is_file(), "unexpected entry: {path:?}");
                Some(fs::read(&path).unwrap())
            };
            entries.insert(path.strip_prefix(root).unwrap().to_owned(), bytes);
        }
    }
    let mut entries = BTreeMap::new();
    walk(root, root, &mut entries);
    entries
}

#[test]
fn check_in_an_empty_environment_with_only_xdg_roots_is_read_only() {
    let homes = Homes::new();
    seed_homes(&homes.data, &homes.config).unwrap();
    let before = (snapshot(&homes.data), snapshot(&homes.config));
    let quick = homes.check();
    assert_eq!(before, (snapshot(&homes.data), snapshot(&homes.config)));

    let full = CheckOutput::decode(&homes.doctor(&["check", "--full", "--json"])).unwrap();
    assert_eq!(full, quick);
    assert_eq!(before, (snapshot(&homes.data), snapshot(&homes.config)));
}

#[test]
fn fix_refuses_present_nonfixable_and_unknown_findings() {
    let homes = Homes::new();
    fs::write(homes.config_path("ck-quota.jsonc"), "{}\n").unwrap();
    let digest = format!("sha256:{}", "0".repeat(64));
    for (id, expected) in [
        ("settings.legacy_file", "plan_changed"),
        ("settings.unreadable", "unknown_finding"),
    ] {
        let output = FixOutput::decode(&homes.doctor(&["fix", id, "--digest", &digest])).unwrap();
        assert_eq!(output.result(), FixResult::Refused);
        assert_eq!(output.code(), Some(expected));
    }
}

struct DoctorAdapter<'a>(&'a Path);

impl Adapter for DoctorAdapter<'_> {
    fn program(&self) -> &Path {
        self.0
    }

    fn seed(&mut self, data: &Path, config: &Path) -> io::Result<()> {
        seed_homes(data, config)
    }
}

#[test]
fn built_binary_passes_doctor_conformance() {
    let homes = Homes::new();
    let results = cortexkit_doctor_conformance::run(&mut DoctorAdapter(&homes.program));
    let mut passed = Vec::new();
    let mut skipped = Vec::new();
    for rule in results {
        println!("{}: {:?}", rule.name, rule.outcome);
        match rule.outcome {
            Outcome::Passed => passed.push(rule.name),
            Outcome::Skipped { .. } => skipped.push(rule.name),
            other => panic!("{}: {other:?}", rule.name),
        }
    }
    passed.sort_unstable();
    skipped.sort_unstable();
    assert_eq!(
        passed,
        [
            "check.full",
            "check.read_only",
            "check.unasked_members",
            "cli.help",
            "manifest.digest",
            "manifest.valid",
            "output.valid"
        ]
    );
    // Nothing has a fix plan, so the kit must never attempt a fix or prompt.
    assert_eq!(
        skipped,
        [
            "fix.full_recheck",
            "fix.module_running",
            "fix.no_change_on_refusal",
            "fix.no_presence_prompt",
            "fix.stale_digest"
        ]
    );
}
