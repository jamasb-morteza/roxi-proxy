#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use roxiproxy_release::{
    actions::{NETWORK_HELPER_BINARY_NAME, verify_network_helper},
    models::NetworkHelperTrustPolicy,
};
use std::{fs, os::unix::fs::PermissionsExt, os::unix::fs::symlink, process::Command};

#[test]
fn cli_keygen_sign_core_and_verify_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let priv_key = dir.path().join("release.key");
    let pub_key = dir.path().join("release.pub");
    let bundle = dir.path().join("core-bundle");

    let keygen = Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-sign"))
        .args([
            "keygen",
            "--private-key-out",
            priv_key.to_str().unwrap(),
            "--public-key-out",
            pub_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(keygen.status.success(), "{keygen:?}");
    let keygen_json: serde_json::Value = serde_json::from_slice(&keygen.stdout).unwrap();
    assert_eq!(keygen_json["ok"], true);
    let priv_contents = fs::read_to_string(&priv_key).unwrap();
    let keygen_stdout = String::from_utf8(keygen.stdout).unwrap();
    assert!(!keygen_stdout.contains(&priv_contents));
    assert_eq!(
        fs::metadata(&priv_key).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let signed = Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-sign"))
        .args([
            "core",
            "--cli-bin",
            env!("CARGO_BIN_EXE_roxiproxy-release-verify"),
            "--daemon-bin",
            env!("CARGO_BIN_EXE_roxiproxy-release-verify"),
            "--output-dir",
            bundle.to_str().unwrap(),
            "--private-key",
            priv_key.to_str().unwrap(),
            "--version",
            "0.2.0",
        ])
        .output()
        .unwrap();
    assert!(signed.status.success(), "{signed:?}");
    let signed_json: serde_json::Value = serde_json::from_slice(&signed.stdout).unwrap();
    assert_eq!(signed_json["ok"], true);
    assert_eq!(signed_json["data"]["verified"], true);
    assert_eq!(signed_json["data"]["artifact_count"], 2);
    assert!(bundle.join("SHA256SUMS").is_file());
    assert!(
        !String::from_utf8(signed.stdout)
            .unwrap()
            .contains(&priv_contents)
    );

    let verified = Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-verify"))
        .args([
            "--directory",
            bundle.to_str().unwrap(),
            "--trusted-public-key",
            pub_key.to_str().unwrap(),
            "--version",
            "0.2.0",
        ])
        .output()
        .unwrap();
    assert!(verified.status.success(), "{verified:?}");
    let verified_json: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(verified_json["ok"], true);
    assert_eq!(verified_json["data"]["version"], "0.2.0");
}

#[test]
fn cli_sign_network_helper_and_verify_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let priv_key = dir.path().join("helper.key");
    let pub_key = dir.path().join("helper.pub");
    let bundle = dir.path().join("helper-bundle");

    let keygen = Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-sign"))
        .args([
            "keygen",
            "--private-key-out",
            priv_key.to_str().unwrap(),
            "--public-key-out",
            pub_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(keygen.status.success());

    let signed = Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-sign"))
        .args([
            "network-helper",
            "--helper-bin",
            env!("CARGO_BIN_EXE_roxiproxy-release-verify"),
            "--output-dir",
            bundle.to_str().unwrap(),
            "--private-key",
            priv_key.to_str().unwrap(),
            "--version",
            "0.2.0",
            "--helper-ipc-version",
            "1",
        ])
        .output()
        .unwrap();
    assert!(signed.status.success(), "{signed:?}");
    let signed_json: serde_json::Value = serde_json::from_slice(&signed.stdout).unwrap();
    assert_eq!(signed_json["data"]["verified"], true);
    assert!(bundle.join(NETWORK_HELPER_BINARY_NAME).is_file());
    assert!(bundle.join("SHA256SUMS").is_file());

    let pub_hex = fs::read_to_string(&pub_key).unwrap();
    let public_key: [u8; 32] = hex::decode(pub_hex.trim()).unwrap().try_into().unwrap();
    let verified = verify_network_helper(
        &bundle,
        &NetworkHelperTrustPolicy {
            public_key,
            expected_version: "0.2.0".parse().unwrap(),
            expected_target: "linux-x86_64".into(),
            expected_helper_ipc_version: 1,
        },
    )
    .unwrap();
    assert_eq!(verified.version, "0.2.0");
}

#[test]
fn sign_rejects_world_readable_key_symlink_non_elf_and_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let priv_key = dir.path().join("release.key");
    let pub_key = dir.path().join("release.pub");

    Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-sign"))
        .args([
            "keygen",
            "--private-key-out",
            priv_key.to_str().unwrap(),
            "--public-key-out",
            pub_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    // World-readable private key refused.
    fs::set_permissions(&priv_key, fs::Permissions::from_mode(0o644)).unwrap();
    let bad_perm = Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-sign"))
        .args([
            "core",
            "--cli-bin",
            env!("CARGO_BIN_EXE_roxiproxy-release-verify"),
            "--daemon-bin",
            env!("CARGO_BIN_EXE_roxiproxy-release-verify"),
            "--output-dir",
            dir.path().join("bad-perm").to_str().unwrap(),
            "--private-key",
            priv_key.to_str().unwrap(),
            "--version",
            "0.2.0",
        ])
        .output()
        .unwrap();
    assert!(!bad_perm.status.success());
    let perm_json: serde_json::Value = serde_json::from_slice(&bad_perm.stdout).unwrap();
    assert_eq!(perm_json["error"]["code"], "UNSAFE_KEY_PERMISSIONS");

    // Restore 0600 and verify symlink and non-ELF rejection.
    fs::set_permissions(&priv_key, fs::Permissions::from_mode(0o600)).unwrap();
    let sym = dir.path().join("sym-bin");
    symlink(env!("CARGO_BIN_EXE_roxiproxy-release-verify"), &sym).unwrap();
    let bad_sym = Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-sign"))
        .args([
            "core",
            "--cli-bin",
            sym.to_str().unwrap(),
            "--daemon-bin",
            env!("CARGO_BIN_EXE_roxiproxy-release-verify"),
            "--output-dir",
            dir.path().join("bad-sym").to_str().unwrap(),
            "--private-key",
            priv_key.to_str().unwrap(),
            "--version",
            "0.2.0",
        ])
        .output()
        .unwrap();
    assert!(!bad_sym.status.success());

    let non_elf = dir.path().join("not-elf");
    fs::write(&non_elf, b"#!/bin/sh\nexit 0\n").unwrap();
    let bad_elf = Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-sign"))
        .args([
            "core",
            "--cli-bin",
            non_elf.to_str().unwrap(),
            "--daemon-bin",
            env!("CARGO_BIN_EXE_roxiproxy-release-verify"),
            "--output-dir",
            dir.path().join("bad-elf").to_str().unwrap(),
            "--private-key",
            priv_key.to_str().unwrap(),
            "--version",
            "0.2.0",
        ])
        .output()
        .unwrap();
    assert!(!bad_elf.status.success());
    let elf_json: serde_json::Value = serde_json::from_slice(&bad_elf.stdout).unwrap();
    assert_eq!(elf_json["error"]["code"], "ARTIFACT_FORMAT");

    // Post-sign tamper detected by verifier.
    let bundle = dir.path().join("tamper-bundle");
    let signed = Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-sign"))
        .args([
            "core",
            "--cli-bin",
            env!("CARGO_BIN_EXE_roxiproxy-release-verify"),
            "--daemon-bin",
            env!("CARGO_BIN_EXE_roxiproxy-release-verify"),
            "--output-dir",
            bundle.to_str().unwrap(),
            "--private-key",
            priv_key.to_str().unwrap(),
            "--version",
            "0.2.0",
        ])
        .output()
        .unwrap();
    assert!(signed.status.success());
    let mut daemon = fs::read(bundle.join("roxiproxy-daemon")).unwrap();
    daemon.push(0);
    fs::write(bundle.join("roxiproxy-daemon"), daemon).unwrap();
    let tampered = Command::new(env!("CARGO_BIN_EXE_roxiproxy-release-verify"))
        .args([
            "--directory",
            bundle.to_str().unwrap(),
            "--trusted-public-key",
            pub_key.to_str().unwrap(),
            "--version",
            "0.2.0",
        ])
        .output()
        .unwrap();
    assert!(!tampered.status.success());
}
