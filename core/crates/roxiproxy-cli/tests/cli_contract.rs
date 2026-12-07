use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn command(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_roxiproxy"));
    cmd.env("HOME", home);
    for name in [
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        cmd.env_remove(name);
    }
    cmd
}

fn invoke(home: &Path, args: &[&str], code: i32) -> Value {
    let output = command(home).args(args).output().unwrap();
    decode(output, code)
}

fn decode(output: Output, code: i32) -> Value {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["schema_version"], 1);
    assert_eq!(result["ok"], code == 0);
    result
}

#[test]
fn paths_read_only() {
    let home = tempfile::tempdir().unwrap();
    let result = invoke(home.path(), &["paths", "--json"], 0);
    assert_eq!(
        result["data"]["config_file"],
        home.path()
            .join(".config/roxiproxy/config.toml")
            .to_str()
            .unwrap()
    );
    assert!(result["data"]["socket_file"].is_null());
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn configuration_defaults_and_validation_are_read_only() {
    let home = tempfile::tempdir().unwrap();
    let shown = invoke(home.path(), &["--json", "config", "show"], 0);
    assert_eq!(shown["data"]["source"], "defaults");
    assert_eq!(shown["data"]["ipc_timeout_ms"], 3000);
    let valid = invoke(home.path(), &["config", "validate", "--json"], 0);
    assert_eq!(valid["data"]["valid"], true);
    assert_eq!(valid["data"]["source"], "defaults");
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn initialization_never_clobbers_existing_file() {
    let home = tempfile::tempdir().unwrap();
    let initial = invoke(home.path(), &["config", "init", "--json"], 0);
    assert_eq!(initial["data"]["source"], "file");
    let path = home.path().join(".config/roxiproxy/config.toml");
    let contents = fs::read(&path).unwrap();
    let duplicate = invoke(home.path(), &["config", "init", "--json"], 1);
    assert_eq!(duplicate["error"]["code"], "CONFIG_ALREADY_EXISTS");
    assert_eq!(fs::read(&path).unwrap(), contents);
}

#[test]
fn concurrent_initialization_creates_exactly_one_file() {
    let home = tempfile::tempdir().unwrap();
    use std::process::Stdio;
    let a = command(home.path())
        .args(["config", "init", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let b = command(home.path())
        .args(["config", "init", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let results = [a.wait_with_output().unwrap(), b.wait_with_output().unwrap()];
    let mut codes: Vec<_> = results.iter().map(|r| r.status.code().unwrap()).collect();
    codes.sort();
    assert_eq!(codes, [0, 1]);
    let valid = invoke(home.path(), &["config", "validate", "--json"], 0);
    assert_eq!(valid["data"]["source"], "file");
}

#[test]
fn malformed_config_returns_stable_redacted_error() {
    let home = tempfile::tempdir().unwrap();
    invoke(home.path(), &["config", "init", "--json"], 0);
    let path = home.path().join(".config/roxiproxy/config.toml");
    fs::write(&path, "invalid secret-marker [").unwrap();
    let result = invoke(home.path(), &["config", "show", "--json"], 1);
    assert_eq!(result["error"]["code"], "INVALID_TOML");
    assert!(!result.to_string().contains("secret-marker"));
    assert_eq!(fs::read_to_string(path).unwrap(), "invalid secret-marker [");
}

#[test]
fn doctor_reports_only_implemented_checks() {
    let home = tempfile::tempdir().unwrap();
    let result = invoke(home.path(), &["doctor", "--json"], 0);
    assert_eq!(result["data"]["ready"], false);
    #[cfg(target_os = "linux")]
    assert_eq!(result["data"]["daemon"], "runtime_unavailable");
    #[cfg(not(target_os = "linux"))]
    assert_eq!(result["data"]["daemon"], "unsupported");
    #[cfg(target_os = "linux")]
    assert_eq!(result["data"]["runtime_path"], "missing");
}

#[test]
fn invalid_arguments_have_json_error_and_exit_two() {
    let home = tempfile::tempdir().unwrap();
    let result = invoke(home.path(), &["unknown", "--json"], 2);
    assert_eq!(result["error"]["code"], "INVALID_ARGUMENTS");
}

#[test]
fn invalid_home_is_structured() {
    let home = tempfile::tempdir().unwrap();
    let output = command(home.path())
        .env_remove("HOME")
        .args(["paths", "--json"])
        .output()
        .unwrap();
    let result = decode(output, 1);
    assert_eq!(result["error"]["code"], "INVALID_HOME");
}

#[cfg(unix)]
#[test]
fn dangling_symlink_is_not_treated_as_missing_or_overwritten() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join(".config/roxiproxy/config.toml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let target = home.path().join("missing");
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert_eq!(
        invoke(home.path(), &["config", "show", "--json"], 1)["error"]["code"],
        "IO_ERROR"
    );
    assert_eq!(
        invoke(home.path(), &["config", "init", "--json"], 1)["error"]["code"],
        "CONFIG_ALREADY_EXISTS"
    );
    assert_eq!(fs::read_link(path).unwrap(), target);
}

#[test]
fn version_and_help_keep_normal_clap_output() {
    let home = tempfile::tempdir().unwrap();
    for arg in ["--version", "--help"] {
        let output = command(home.path()).arg(arg).output().unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("roxiproxy"));
    }
}
