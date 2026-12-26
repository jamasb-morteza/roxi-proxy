#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn invoke(home: &Path, args: &[&str], input: &[u8], expected: i32) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_roxiproxy"));
    cmd.env("HOME", home)
        .env_remove("XDG_RUNTIME_DIR")
        .env("XDG_DATA_DIRS", home.join("empty-system-data"));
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
    let _ = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(expected), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn cli_manual_connection_preview_create_show_and_redaction() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let data = home.join(".local/share/roxiproxy");

    let payload = json!({
        "schema_version": 1,
        "label": "Manual CLI Trojan",
        "engine": "sing-box",
        "protocol": "trojan",
        "host": "trojan.fixture.test",
        "port": 443,
        "transport": { "kind": "websocket", "path": "/edge", "host": "cdn.fixture.test" },
        "security": {
            "kind": "tls",
            "server_name": "cdn.fixture.test",
            "alpn": ["http/1.1"],
            "fingerprint": "chrome"
        },
        "auth": { "kind": "trojan", "password": "must-never-leak-in-cli" }
    });
    let raw = serde_json::to_vec(&payload).unwrap();

    let preview = invoke(&home, &["profile", "preview-manual"], &raw, 0);
    assert_eq!(preview["ok"], true);
    assert_eq!(preview["data"]["writes_performed"], false);
    assert_eq!(preview["data"]["runtime_ready"], false);
    assert_eq!(preview["data"]["has_credential"], true);
    assert_eq!(preview["data"]["similar_existing"], 0);
    assert!(!preview.to_string().contains("must-never-leak-in-cli"));
    assert!(!data.exists(), "preview must not initialize profile store");

    let token = preview["data"]["review_token"].as_str().unwrap();
    assert_eq!(token.len(), 64);

    let denied = invoke(
        &home,
        &["profile", "create-manual", "--review-token", token],
        &raw,
        1,
    );
    assert_eq!(denied["error"]["code"], "CONSENT_REQUIRED");
    assert!(!data.exists());

    let created = invoke(
        &home,
        &[
            "profile",
            "create-manual",
            "--review-token",
            token,
            "--consent",
        ],
        &raw,
        0,
    );
    assert_eq!(created["ok"], true);
    assert_eq!(created["data"]["runtime_ready"], false);
    assert_eq!(created["data"]["profile"]["revision"], 1);
    assert_eq!(created["data"]["profile"]["has_credential"], true);
    assert!(!created.to_string().contains("must-never-leak-in-cli"));

    let id = created["data"]["profile"]["id"].as_str().unwrap();
    let shown = invoke(&home, &["profile", "show", id], b"", 0);
    assert_eq!(shown["data"]["id"], id);
    assert_eq!(shown["data"]["spec"]["label"], "Manual CLI Trojan");
    assert_eq!(shown["data"]["has_credential"], true);
    assert!(!shown.to_string().contains("must-never-leak-in-cli"));

    // Replay of the consumed review token fails closed with conflict.
    let replay = invoke(
        &home,
        &[
            "profile",
            "create-manual",
            "--review-token",
            token,
            "--consent",
        ],
        &raw,
        1,
    );
    assert_eq!(replay["error"]["code"], "PROFILE_CONFLICT");

    // Oversized or malformed payloads fail without echoing secrets.
    let bad = json!({
        "schema_version": 1,
        "label": "Bad",
        "engine": "native",
        "protocol": "socks5",
        "host": "bad.test",
        "port": 0,
        "transport": { "kind": "tcp" },
        "security": { "kind": "none" },
        "auth": { "kind": "password", "username": "u", "password": "secret-not-echoed" }
    });
    let rejected = invoke(
        &home,
        &["profile", "preview-manual"],
        &serde_json::to_vec(&bad).unwrap(),
        1,
    );
    assert_eq!(rejected["error"]["code"], "INVALID_PROFILE");
    assert!(!rejected.to_string().contains("secret-not-echoed"));
}
