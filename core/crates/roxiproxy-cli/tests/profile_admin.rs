#![cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn invoke(home: &Path, args: &[&str], input: &[u8], expected: i32) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_roxiproxy"));
    cmd.env("HOME", home).env_remove("XDG_RUNTIME_DIR");
    for key in [
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
    ] {
        cmd.env_remove(key);
    }
    let mut child = cmd
        .args(args)
        .arg("--json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A rejected command can exit before reading stdin.
    let _ = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(expected), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}
fn spec() -> Value {
    json!({"label":"metadata QA","engine":"native","protocol":"socks5","host":"fixture.test","port":1080,"transport":"tcp","security":"none"})
}
#[test]
fn metadata_crud_requires_consent_and_exact_revision_without_runtime() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let data = home.join(".local/share/roxiproxy");
    let input = serde_json::to_vec(&spec()).unwrap();
    assert_eq!(
        invoke(&home, &["profile", "create"], &input, 1)["error"]["code"],
        "CONSENT_REQUIRED"
    );
    assert!(!data.exists());
    let id = "1".repeat(32);
    invoke(&home, &["profile", "show", &id], b"", 1);
    invoke(
        &home,
        &["profile", "delete", &id, "--revision", "1", "--consent"],
        b"",
        1,
    );
    invoke(
        &home,
        &["profile", "update", &id, "--revision", "1", "--consent"],
        &input,
        1,
    );
    assert!(!data.exists());
    let result = invoke(&home, &["profile", "create", "--consent"], &input, 0);
    let id = result["data"]["id"].as_str().unwrap();
    assert_eq!(result["data"]["revision"], 1);
    assert_eq!(result["data"]["runtime_ready"], false);
    assert_eq!(result["data"]["has_credential"], false);
    assert_eq!(
        invoke(&home, &["profile", "show", id], b"", 0)["data"],
        result["data"]
    );
    let mut changed = spec();
    changed["label"] = json!("Renamed");
    let update = serde_json::to_vec(&changed).unwrap();
    assert_eq!(
        invoke(
            &home,
            &["profile", "update", id, "--revision", "1", "--consent"],
            &update,
            0
        )["data"]["revision"],
        2
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "update", id, "--revision", "1", "--consent"],
            &input,
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "delete", id, "--revision", "1", "--consent"],
            b"",
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "delete", id, "--revision", "2", "--consent"],
            b"",
            0
        )["data"]["state"],
        "deleted"
    );
    assert_eq!(
        invoke(&home, &["profile", "show", id], b"", 1)["error"]["code"],
        "PROFILE_NOT_FOUND"
    );
}
#[test]
fn malformed_or_oversized_input_never_initializes_store() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let mut invalid = spec();
    invalid["password"] = json!("must-not-echo");
    let input = serde_json::to_vec(&invalid).unwrap();
    for input in [&input[..], &vec![b' '; 4097][..], b"{}"] {
        let r = invoke(&home, &["profile", "create", "--consent"], input, 1);
        assert_eq!(r["error"]["code"], "INVALID_PROFILE");
        assert!(!r.to_string().contains("must-not-echo"));
    }
    assert!(!home.join(".local/share/roxiproxy").exists());
}
#[test]
fn authenticated_profile_metadata_cannot_silently_change_credential_binding() {
    use roxiproxy_core::providers::{
        contracts::ProfileRepository,
        models::{Credential, ProfileSpec},
        repositories::SqliteProfiles,
    };
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let data = home.join(".local/share/roxiproxy");
    let mut repo = SqliteProfiles::open(&data).unwrap();
    let spec: ProfileSpec = serde_json::from_value(spec()).unwrap();
    let secret = Credential::new(b"private-fixture".to_vec()).unwrap();
    let profile = repo.create(&spec, Some(&secret)).unwrap();
    drop(repo);
    let mut altered = spec.clone();
    altered.host = "different.test".into();
    let r = invoke(
        &home,
        &[
            "profile",
            "update",
            profile.id.as_str(),
            "--revision",
            "1",
            "--consent",
        ],
        &serde_json::to_vec(&altered).unwrap(),
        1,
    );
    assert_eq!(r["error"]["code"], "INVALID_PROFILE");
    let mut renamed = spec;
    renamed.label = "Renamed".into();
    let r = invoke(
        &home,
        &[
            "profile",
            "update",
            profile.id.as_str(),
            "--revision",
            "1",
            "--consent",
        ],
        &serde_json::to_vec(&renamed).unwrap(),
        0,
    );
    assert_eq!(r["data"]["has_credential"], true);
    assert!(!r.to_string().contains("private-fixture"));
    let repo = SqliteProfiles::open_existing(&data).unwrap();
    assert_eq!(
        repo.credential(&profile.id, 2).unwrap().unwrap().expose(),
        secret.expose()
    );
}
