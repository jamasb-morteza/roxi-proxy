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

fn initialize_to_v11(home: &Path) -> String {
    let spec = json!({
        "label": "Exit-A",
        "engine": "native",
        "protocol": "socks5",
        "host": "127.0.0.1",
        "port": 1080,
        "transport": "tcp",
        "security": "none"
    });
    let created = invoke(
        home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec).unwrap(),
        0,
    );
    let pid = created["data"]["id"].as_str().unwrap().to_owned();
    invoke(home, &["group", "init", "--consent"], b"", 0);
    invoke(home, &["subscription", "init", "--consent"], b"", 0);
    invoke(home, &["subscription", "init-history", "--consent"], b"", 0);
    invoke(home, &["subscription", "init-policy", "--consent"], b"", 0);
    invoke(
        home,
        &["subscription", "init-detached", "--consent"],
        b"",
        0,
    );
    invoke(
        home,
        &["profile", "init-probe-history", "--consent"],
        b"",
        0,
    );
    invoke(
        home,
        &["profile", "init-session-history", "--consent"],
        b"",
        0,
    );
    invoke(home, &["application", "init", "--consent"], b"", 0);
    invoke(home, &["application", "env-init", "--consent"], b"", 0);
    let v11 = invoke(home, &["routing", "init", "--consent"], b"", 0);
    assert_eq!(v11["data"]["schema_version"], 11);
    pid
}

#[test]
fn route_rules_cli_full_lifecycle_conflicts_iran_local_dns_and_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();

    let pid = initialize_to_v11(&home);

    // Pre-v12 rules-show succeeds read-only without mutating schema.
    let pre = invoke(&home, &["routing", "rules-show"], b"", 0);
    assert_eq!(pre["data"]["kind"], "rules");
    assert_eq!(pre["data"]["settings"]["schema_initialized"], false);
    assert_eq!(pre["data"]["execution_authorized"], false);
    assert_eq!(pre["data"]["host_network_mutated"], false);

    // Consent required for schema v12 migration.
    let denied = invoke(&home, &["routing", "rules-init"], b"", 1);
    assert_eq!(denied["error"]["code"], "CONSENT_REQUIRED");

    let init = invoke(&home, &["routing", "rules-init", "--consent"], b"", 0);
    assert_eq!(init["data"]["schema_version"], 12);

    // Enable whole-device policy bound to Exit-A.
    let wd = invoke(
        &home,
        &[
            "routing",
            "whole-device-set",
            "--profile-id",
            &pid,
            "--profile-revision",
            "1",
            "--expected-revision",
            "1",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(wd["data"]["enabled"], true);

    // Configure global + local bypass + Iran bypass + split_by_rule DNS.
    let set = invoke(
        &home,
        &[
            "routing",
            "rules-set",
            "--expected-revision",
            "1",
            "--mode",
            "global",
            "--local-bypass",
            "true",
            "--iran-bypass",
            "true",
            "--dns-strategy",
            "split_by_rule",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(set["data"]["settings"]["revision"], 2);
    assert_eq!(set["data"]["settings"]["iran_bypass"], true);
    assert_eq!(set["data"]["settings"]["dns_strategy"], "split_by_rule");

    // Stale revision rejected with conflict.
    let stale = invoke(
        &home,
        &[
            "routing",
            "rules-set",
            "--expected-revision",
            "1",
            "--mode",
            "global",
            "--local-bypass",
            "true",
            "--iran-bypass",
            "false",
            "--dns-strategy",
            "provider_only",
            "--consent",
        ],
        b"",
        1,
    );
    assert_eq!(stale["error"]["code"], "PROFILE_CONFLICT");

    // Add a rule that triggers OverridesLocalBypass conflict reporting.
    let added_local = invoke(
        &home,
        &[
            "routing",
            "rules-add",
            "--expected-revision",
            "2",
            "--action",
            "include",
            "--matcher",
            "suffix:local",
            "--priority",
            "50",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(added_local["data"]["settings"]["revision"], 3);
    assert!(
        added_local["data"]["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["kind"] == "overrides_local_bypass")
    );
    let local_rule_id = added_local["data"]["rules"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Evaluate local LAN IP -> LocalBypass.
    let eval_lan = invoke(
        &home,
        &["routing", "rules-evaluate", "--ip", "192.168.10.25"],
        b"",
        0,
    );
    assert_eq!(eval_lan["data"]["target"], "direct_bypass");
    assert_eq!(eval_lan["data"]["winning_tier"], "local_bypass");
    assert_eq!(eval_lan["data"]["silent_direct_fallback"], false);

    // Evaluate built-in .ir suffix -> IranBypass + LocalBootstrapDns under split_by_rule.
    let eval_ir = invoke(
        &home,
        &[
            "routing",
            "rules-evaluate",
            "--domain",
            "portal.example.ir",
            "--dns",
            "--udp",
        ],
        b"",
        0,
    );
    assert_eq!(eval_ir["data"]["target"], "direct_bypass");
    assert_eq!(eval_ir["data"]["winning_tier"], "iran_bypass");
    assert_eq!(eval_ir["data"]["dns_target"], "local_bootstrap_dns");

    // Switch DNS strategy to block_all -> DNS fails closed.
    let set_block = invoke(
        &home,
        &[
            "routing",
            "rules-set",
            "--expected-revision",
            "3",
            "--mode",
            "include_only",
            "--local-bypass",
            "true",
            "--iran-bypass",
            "false",
            "--dns-strategy",
            "block_all",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(set_block["data"]["settings"]["revision"], 4);

    let eval_dns_blocked = invoke(
        &home,
        &[
            "routing",
            "rules-evaluate",
            "--domain",
            "api.example.org",
            "--dns",
            "--udp",
        ],
        b"",
        0,
    );
    assert_eq!(eval_dns_blocked["data"]["target"], "blocked_fail_closed");
    assert_eq!(
        eval_dns_blocked["data"]["dns_target"],
        "blocked_fail_closed"
    );

    // Unmatched non-DNS traffic in include_only mode goes direct at ModeDefault.
    let eval_inc_default = invoke(
        &home,
        &[
            "routing",
            "rules-evaluate",
            "--domain",
            "unmatched.example.org",
        ],
        b"",
        0,
    );
    assert_eq!(eval_inc_default["data"]["target"], "direct_bypass");
    assert_eq!(eval_inc_default["data"]["winning_tier"], "mode_default");

    // Remove the rule cleanly.
    let removed = invoke(
        &home,
        &[
            "routing",
            "rules-remove",
            "--expected-revision",
            "4",
            "--rule-id",
            &local_rule_id,
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(removed["data"]["settings"]["revision"], 5);
    assert_eq!(removed["data"]["rules"], json!([]));
}
