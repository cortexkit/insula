use std::process::Command;

#[test]
fn causes_flag_does_not_need_settings_a_home_or_vault() {
    let root = tempfile::tempdir().unwrap();
    let settings = root.path().join("cortexkit/insula.jsonc");
    // A directory cannot be read as a settings file, even by a privileged test.
    std::fs::create_dir_all(settings).unwrap();
    let program = super::common::ckdev_binary(
        std::path::Path::new(env!("CARGO_BIN_EXE_ck-insula")),
        root.path(),
        "insula",
    );
    let output = Command::new(program)
        .env_clear()
        .env("XDG_CONFIG_HOME", root.path())
        .env("APPDATA", root.path())
        .arg("--causes")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout, include_bytes!("../../causes-insula.json"));
}
