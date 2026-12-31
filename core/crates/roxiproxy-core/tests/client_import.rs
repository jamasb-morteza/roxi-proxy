#![cfg(target_os = "linux")]

use roxiproxy_core::providers::{
    actions::{DesktopClient, apply_client_import, preview_client_import},
    errors::ProviderError,
    repositories::SqliteProfiles,
};
use rusqlite::Connection;
use std::os::unix::fs::symlink;

#[test]
fn throne_db_read_only_import_redacts_dedups_and_rejects_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let db_path = temp.path().join("throne.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE profiles (name TEXT, outbound_json TEXT);
         INSERT INTO profiles(name, outbound_json) VALUES (
           'Throne VLESS',
           '{\"type\":\"vless\",\"server\":\"vless.example\",\"server_port\":443,\"uuid\":\"f7af8e27-47c3-4f89-847b-9ecfaeb2a462\",\"tls\":{\"enabled\":true,\"server_name\":\"vless.example\"}}'
         );
         INSERT INTO profiles(name, outbound_json) VALUES (
           'Throne SOCKS',
           '{\"type\":\"socks\",\"version\":\"5\",\"server\":\"socks.example\",\"server_port\":1080}'
         );
         INSERT INTO profiles(name, outbound_json) VALUES (
           'Throne Insecure',
           '{\"type\":\"trojan\",\"server\":\"bad.example\",\"server_port\":443,\"password\":\"secret-bad\",\"tls\":{\"enabled\":true,\"insecure\":true}}'
         );",
    )
    .unwrap();
    drop(conn);

    let data = temp.path().join("core-data");
    let preview = preview_client_import(&data, DesktopClient::Throne, Some(&db_path)).unwrap();
    assert_eq!(preview.rows.len(), 2);
    assert!(!preview.writes_performed);
    let dumped = serde_json::to_string(&preview).unwrap();
    assert!(!dumped.contains("f7af8e27-47c3-4f89-847b-9ecfaeb2a462"));
    assert!(!dumped.contains("secret-bad"));

    assert!(matches!(
        apply_client_import(
            &data,
            DesktopClient::Throne,
            Some(&db_path),
            &preview.review_token,
            false
        ),
        Err(ProviderError::ConsentRequired)
    ));
    let receipt = apply_client_import(
        &data,
        DesktopClient::Throne,
        Some(&db_path),
        &preview.review_token,
        true,
    )
    .unwrap();
    assert_eq!(receipt.imported.len(), 2);
    assert!(SqliteProfiles::open_existing(&data).is_ok());

    let sym = temp.path().join("sym.db");
    symlink(&db_path, &sym).unwrap();
    assert!(preview_client_import(&data, DesktopClient::Throne, Some(&sym)).is_err());
}

#[test]
fn v2rayn_db_read_only_import_maps_protocols_and_skips_insecure() {
    let temp = tempfile::tempdir().unwrap();
    let db_path = temp.path().join("guiNDB.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE ProfileItem (
           configType INTEGER, remarks TEXT, address TEXT, port INTEGER,
           password TEXT, id TEXT, username TEXT, network TEXT,
           streamSecurity TEXT, sni TEXT, requestHost TEXT, path TEXT,
           fingerprint TEXT, publicKey TEXT, shortId TEXT, allowInsecure TEXT,
           security TEXT, protoExtra TEXT, transportExtra TEXT
         );
         INSERT INTO ProfileItem VALUES (
           5, 'V2 VLESS', 'v2.example', 443,
           'f7af8e27-47c3-4f89-847b-9ecfaeb2a463', '', '', 'ws',
           'tls', 'v2.example', 'cdn.example', '/ws',
           'chrome', '', '', 'false', '', '', ''
         );
         INSERT INTO ProfileItem VALUES (
           4, 'V2 SOCKS', 'socks2.example', 1080,
           'pass123', '', 'alice', 'tcp',
           'none', '', '', '', '', '', '', 'false', '', '', ''
         );
         INSERT INTO ProfileItem VALUES (
           6, 'V2 Insecure', 'bad.example', 443,
           'badpass', '', '', 'tcp',
           'tls', 'bad.example', '', '', '', '', '', 'true', '', '', ''
         );",
    )
    .unwrap();
    drop(conn);

    let data = temp.path().join("core-data");
    let preview = preview_client_import(&data, DesktopClient::V2rayN, Some(&db_path)).unwrap();
    assert_eq!(preview.rows.len(), 2);
    assert_eq!(preview.rows[0].protocol, "vless");
    assert_eq!(preview.rows[1].protocol, "socks5");
    let dumped = serde_json::to_string(&preview).unwrap();
    assert!(!dumped.contains("pass123"));
    assert!(!dumped.contains("badpass"));

    let receipt = apply_client_import(
        &data,
        DesktopClient::V2rayN,
        Some(&db_path),
        &preview.review_token,
        true,
    )
    .unwrap();
    assert_eq!(receipt.imported.len(), 2);
}
