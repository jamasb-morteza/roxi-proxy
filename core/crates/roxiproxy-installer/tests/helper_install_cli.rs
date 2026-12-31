#![cfg(target_os = "linux")]

use std::{fs, process::Command};

#[test]
fn helper_install_cli_enforces_consent_and_root_without_touching_host() {
    let dir = tempfile::tempdir().unwrap();
    let pub_key = dir.path().join("helper.pub");
    fs::write(&pub_key, "00".repeat(32)).unwrap();

    // Missing --consent fails closed with CONSENT_REQUIRED.
    let no_consent = Command::new(env!("CARGO_BIN_EXE_roxiproxy-helper-install"))
        .args([
            "install",
            "--directory",
            dir.path().to_str().unwrap(),
            "--trusted-public-key",
            pub_key.to_str().unwrap(),
            "--version",
            "0.1.0",
            "--helper-ipc-version",
            "1",
            "--allowed-uid",
            "1000",
            "--socket-gid",
            "1000",
        ])
        .output()
        .unwrap();
    assert!(!no_consent.status.success());
    let json: serde_json::Value = serde_json::from_slice(&no_consent.stdout).unwrap();
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], "CONSENT_REQUIRED");

    // Non-root execution with --consent fails closed with ROOT_REQUIRED.
    if rustix::process::geteuid().as_raw() != 0 {
        let non_root = Command::new(env!("CARGO_BIN_EXE_roxiproxy-helper-install"))
            .args([
                "install",
                "--directory",
                dir.path().to_str().unwrap(),
                "--trusted-public-key",
                pub_key.to_str().unwrap(),
                "--version",
                "0.1.0",
                "--helper-ipc-version",
                "1",
                "--allowed-uid",
                "1000",
                "--socket-gid",
                "1000",
                "--consent",
            ])
            .output()
            .unwrap();
        assert!(!non_root.status.success());
        let json: serde_json::Value = serde_json::from_slice(&non_root.stdout).unwrap();
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "ROOT_REQUIRED");
    }

    // Uninstall without consent fails closed.
    let no_consent_uninstall = Command::new(env!("CARGO_BIN_EXE_roxiproxy-helper-install"))
        .args(["uninstall"])
        .output()
        .unwrap();
    assert!(!no_consent_uninstall.status.success());
    let json: serde_json::Value = serde_json::from_slice(&no_consent_uninstall.stdout).unwrap();
    assert_eq!(json["error"]["code"], "CONSENT_REQUIRED");

    // Opt-in mutation drop-in commands fail closed without consent or root.
    for cmd in ["enable-mutation", "disable-mutation"] {
        let no_consent_mut = Command::new(env!("CARGO_BIN_EXE_roxiproxy-helper-install"))
            .args([cmd, "--allowed-uid", "1000", "--socket-gid", "1000"])
            .output()
            .unwrap();
        assert!(!no_consent_mut.status.success());
        let json: serde_json::Value = serde_json::from_slice(&no_consent_mut.stdout).unwrap();
        assert_eq!(json["error"]["code"], "CONSENT_REQUIRED");

        if rustix::process::geteuid().as_raw() != 0 {
            let non_root_mut = Command::new(env!("CARGO_BIN_EXE_roxiproxy-helper-install"))
                .args([
                    cmd,
                    "--allowed-uid",
                    "1000",
                    "--socket-gid",
                    "1000",
                    "--consent",
                ])
                .output()
                .unwrap();
            assert!(!non_root_mut.status.success());
            let json: serde_json::Value = serde_json::from_slice(&non_root_mut.stdout).unwrap();
            assert_eq!(json["error"]["code"], "ROOT_REQUIRED");
        }
    }
}
