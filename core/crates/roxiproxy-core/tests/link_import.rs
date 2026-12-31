#![cfg(target_os = "linux")]

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use roxiproxy_core::providers::{
    actions::{apply_link_file, apply_link_import, preview_link_file, preview_link_import},
    contracts::ProfileRepository,
    errors::ProviderError,
    models::Protocol,
    repositories::SqliteProfiles,
};
use std::{fs, os::unix::fs::symlink};

fn multi_protocol_payload() -> String {
    let vmess_json = r#"{"v":"2","ps":"VMess Node","add":"vmess.example","port":"443","id":"f7af8e27-47c3-4f89-847b-9ecfaeb2a462","aid":"0","net":"ws","type":"none","host":"cdn.example","path":"/ws","tls":"tls","sni":"vmess.example","fp":"chrome"}"#;
    let vmess = format!("vmess://{}", STANDARD.encode(vmess_json.as_bytes()));
    let ss_creds = URL_SAFE_NO_PAD.encode(b"aes-256-gcm:super+secret=key");
    let ss = format!("ss://{ss_creds}@ss.example:8388#SS%20Node");
    let trojan = "trojan://pass%2Bword@trojan.example:443?security=tls&sni=trojan.example&type=grpc&serviceName=svc#Trojan%20GRPC";
    let vless = "vless://f7af8e27-47c3-4f89-847b-9ecfaeb2a463@vless.example:443?encryption=none&security=tls&sni=vless.example&type=tcp#VLESS%20Node";
    let socks_auth = "socks5h://alice:p%2Bas+word@socks.example:1080#SOCKS%20Auth";
    let socks_anon = "socks5://anon.example:1080#SOCKS%20Anon";
    let http_proxy = "http://bob:secret@http.example:8080#HTTP%20Proxy";
    let https_proxy = "https://carol:secret@https.example:443#HTTPS%20Proxy";
    [
        vmess,
        ss,
        trojan.into(),
        vless.into(),
        socks_auth.into(),
        socks_anon.into(),
        http_proxy.into(),
        https_proxy.into(),
        socks_anon.into(), // duplicate
    ]
    .join("\n")
}

#[test]
fn link_import_supports_all_baseline_schemes_dedup_redaction_and_consent() {
    let temp = tempfile::tempdir().unwrap();
    let payload = multi_protocol_payload();
    let preview = preview_link_import(temp.path(), payload.as_bytes(), None).unwrap();
    assert_eq!(preview.rows.len(), 9);
    assert!(!preview.writes_performed);
    assert!(!preview.runtime_ready);
    assert_eq!(preview.rows[0].protocol, "vmess");
    assert_eq!(preview.rows[1].protocol, "shadowsocks");
    assert_eq!(preview.rows[2].protocol, "trojan");
    assert_eq!(preview.rows[3].protocol, "vless");
    assert_eq!(preview.rows[4].protocol, "socks5");
    assert_eq!(preview.rows[5].protocol, "socks5");
    assert_eq!(preview.rows[6].protocol, "http");
    assert_eq!(preview.rows[7].protocol, "https");

    let serialized = serde_json::to_string(&preview).unwrap();
    assert!(!serialized.contains("super+secret=key"));
    assert!(!serialized.contains("p+as+word"));
    assert!(!serialized.contains("f7af8e27-47c3-4f89-847b-9ecfaeb2a462"));

    assert!(matches!(
        apply_link_import(
            temp.path(),
            payload.as_bytes(),
            None,
            &preview.review_token,
            false
        ),
        Err(ProviderError::ConsentRequired)
    ));
    let receipt = apply_link_import(
        temp.path(),
        payload.as_bytes(),
        None,
        &preview.review_token,
        true,
    )
    .unwrap();
    assert_eq!(receipt.imported.len(), 8);
    assert_eq!(receipt.skipped_repeated, 1);
    assert!(!receipt.runtime_ready);

    // Confirm '+' survived percent_decode in native SOCKS5 credential.
    let repo = SqliteProfiles::open_existing(temp.path()).unwrap();
    let profiles = repo.list(20, None).unwrap();
    let socks = profiles
        .iter()
        .find(|p| p.spec.protocol == Protocol::Socks5 && p.spec.host == "socks.example")
        .unwrap();
    let secret = repo.credential(&socks.id, socks.revision).unwrap().unwrap();
    assert!(
        std::str::from_utf8(secret.expose())
            .unwrap()
            .contains("p+as+word")
    );
    let anon = profiles
        .iter()
        .find(|p| p.spec.protocol == Protocol::Socks5 && p.spec.host == "anon.example")
        .unwrap();
    assert!(!anon.has_credential);
}

#[test]
fn link_import_supports_label_override_base64_and_rejects_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let single = "socks5://user:pass@proxy.example:1080#Original";
    let preview = preview_link_import(temp.path(), single.as_bytes(), Some("My Custom")).unwrap();
    assert_eq!(preview.rows[0].label, "My Custom");
    assert!(matches!(
        apply_link_import(
            temp.path(),
            single.as_bytes(),
            Some("Different"),
            &preview.review_token,
            true
        ),
        Err(ProviderError::Conflict)
    ));

    let file_path = temp.path().join("links.txt");
    let encoded = STANDARD.encode(single.as_bytes());
    fs::write(&file_path, encoded).unwrap();
    let file_preview = preview_link_file(temp.path(), &file_path, Some("From File")).unwrap();
    assert_eq!(file_preview.rows[0].label, "From File");
    let receipt = apply_link_file(
        temp.path(),
        &file_path,
        Some("From File"),
        &file_preview.review_token,
        true,
    )
    .unwrap();
    assert_eq!(receipt.imported.len(), 1);

    let sym_path = temp.path().join("sym.txt");
    symlink(&file_path, &sym_path).unwrap();
    assert!(preview_link_file(temp.path(), &sym_path, None).is_err());
}
