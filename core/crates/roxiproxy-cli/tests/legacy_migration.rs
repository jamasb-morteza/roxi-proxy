#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn invoke(home: &Path, args: &[&str], expected: i32) -> Value {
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
    let output = cmd
        .args(args)
        .arg("--json")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(expected), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn cli_migrate_legacy_preview_apply_idempotency_and_parity_checks() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let legacy = root.path().join("legacy");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&legacy).unwrap();

    let state = json!({
        "profiles": {
            "00000000000000000000000000000021": {
                "name": "CLI Legacy SOCKS",
                "engine": "sing-box",
                "group": "pg-cli",
                "config": {
                    "type": "socks",
                    "version": "5",
                    "server": "cli.fixture.test",
                    "server_port": 1080,
                    "username": "user",
                    "password": "cli-secret-must-not-appear"
                }
            },
            "00000000000000000000000000000022": {
                "name": "CLI Legacy SSH",
                "engine": "ssh",
                "config": { "server": "ssh.fixture.test", "server_port": 22, "user": "ops" }
            }
        },
        "groups": {
            "profiles": { "pg-cli": "CLI Profiles" },
            "apps": { "ag-cli": "CLI Apps" }
        },
        "appGroupSettings": {
            "ag-cli": { "profile": "00000000000000000000000000000021", "electron": true }
        },
        "apps": {
            "example.desktop": {
                "label": "Example",
                "group": "ag-cli",
                "profile": "00000000000000000000000000000021",
                "electron": false,
                "routingMode": "application_proxy"
            }
        },
        "subscriptions": {
            "pg-cli": {
                "url": "https://sub.fixture.test/cli-secret-url",
                "updated_at": 1700000000
            }
        },
        "systemTun": {
            "profile": "00000000000000000000000000000021",
            "mode": "include",
            "iran": false,
            "include": "allowed.fixture.test\n",
            "exclude": "198.51.100.1\n"
        }
    });
    let state_bytes = serde_json::to_vec(&state).unwrap();
    let state_path = legacy.join("state.json");
    fs::write(&state_path, &state_bytes).unwrap();
    let legacy_str = legacy.to_str().unwrap();

    // 1. Read-only preview.
    let preview = invoke(
        &home,
        &["migrate", "preview-legacy", "--legacy-dir", legacy_str],
        0,
    );
    assert_eq!(preview["ok"], true);
    assert_eq!(preview["data"]["kind"], "preview");
    assert_eq!(preview["data"]["writes_performed"], false);
    assert_eq!(preview["data"]["runtime_ready"], false);
    assert_eq!(preview["data"]["execution_authorized"], false);
    assert_eq!(preview["data"]["can_apply"], true);
    assert!(!preview.to_string().contains("cli-secret-must-not-appear"));
    assert!(!preview.to_string().contains("cli-secret-url"));
    assert!(!home.join(".local/share/roxiproxy").exists());
    let token = preview["data"]["review_token"].as_str().unwrap();

    // 2. Apply without consent fails closed.
    let denied = invoke(
        &home,
        &[
            "migrate",
            "apply-legacy",
            "--legacy-dir",
            legacy_str,
            "--review-token",
            token,
        ],
        1,
    );
    assert_eq!(denied["error"]["code"], "CONSENT_REQUIRED");
    assert!(!home.join(".local/share/roxiproxy").exists());

    // 3. Apply with consent creates backup and converts atomically.
    let applied = invoke(
        &home,
        &[
            "migrate",
            "apply-legacy",
            "--legacy-dir",
            legacy_str,
            "--review-token",
            token,
            "--consent",
        ],
        0,
    );
    assert_eq!(applied["ok"], true);
    assert_eq!(applied["data"]["kind"], "applied");
    assert_eq!(applied["data"]["target_schema_version"], 12);
    assert_eq!(applied["data"]["created_profiles"], 1);
    assert_eq!(applied["data"]["created_profile_groups"], 1);
    assert_eq!(applied["data"]["created_app_groups"], 1);
    assert_eq!(applied["data"]["created_apps"], 1);
    assert_eq!(applied["data"]["updated_whole_device_policy"], true);
    assert_eq!(applied["data"]["updated_route_rule_settings"], true);
    assert_eq!(applied["data"]["created_route_rules"], 2);
    assert!(!applied.to_string().contains("cli-secret-must-not-appear"));
    assert!(!applied.to_string().contains("cli-secret-url"));

    let backup_dir = PathBuf::from(applied["data"]["backup_dir"].as_str().unwrap());
    assert_eq!(
        fs::metadata(&backup_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(backup_dir.join("legacy-state.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(fs::read(&state_path).unwrap(), state_bytes);

    // 4. Independent parity checks via existing Core CLI commands.
    let shown_profile = invoke(
        &home,
        &["profile", "show", "00000000000000000000000000000021"],
        0,
    );
    assert_eq!(shown_profile["data"]["spec"]["label"], "CLI Legacy SOCKS");
    assert_eq!(shown_profile["data"]["spec"]["engine"], "native");
    assert_eq!(shown_profile["data"]["spec"]["protocol"], "socks5");
    assert_eq!(shown_profile["data"]["has_credential"], true);
    assert!(
        !shown_profile
            .to_string()
            .contains("cli-secret-must-not-appear")
    );

    let groups = invoke(&home, &["group", "list"], 0);
    assert_eq!(groups["data"]["groups"].as_array().unwrap().len(), 1);
    assert_eq!(groups["data"]["groups"][0]["label"], "CLI Profiles");

    let apps = invoke(&home, &["application", "list"], 0);
    assert_eq!(apps["data"]["groups"].as_array().unwrap().len(), 1);
    assert_eq!(apps["data"]["applications"].as_array().unwrap().len(), 1);
    assert_eq!(
        apps["data"]["applications"][0]["individual_policy"]["profile_id"],
        "00000000000000000000000000000021"
    );

    let wd = invoke(&home, &["routing", "whole-device-show"], 0);
    assert_eq!(wd["data"]["enabled"], true);
    assert_eq!(wd["data"]["profile_id"], "00000000000000000000000000000021");

    let rules = invoke(&home, &["routing", "rules-show"], 0);
    assert_eq!(rules["data"]["settings"]["mode"], "include_only");
    assert_eq!(rules["data"]["rules"].as_array().unwrap().len(), 2);

    // 5. Re-preview and re-apply are idempotent with zero writes.
    let repreview = invoke(
        &home,
        &["migrate", "preview-legacy", "--legacy-dir", legacy_str],
        0,
    );
    assert_eq!(repreview["data"]["counts"]["create"], 0);
    assert_eq!(repreview["data"]["counts"]["conflicts"], 0);
    assert_eq!(repreview["data"]["can_apply"], false);

    let retoken = repreview["data"]["review_token"].as_str().unwrap();
    let noop = invoke(
        &home,
        &[
            "migrate",
            "apply-legacy",
            "--legacy-dir",
            legacy_str,
            "--review-token",
            retoken,
            "--consent",
        ],
        0,
    );
    assert_eq!(noop["data"]["created_profiles"], 0);
    assert!(noop["data"]["backup_dir"].is_null());
}
