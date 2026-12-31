#![cfg(target_os = "linux")]

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use roxiproxy_core::providers::{
    actions::{create_manual_connection, preview_manual_connection},
    contracts::ProfileRepository,
    errors::ProviderError,
    models::{EngineId, ProfileId, Protocol, Security, Transport},
    repositories::SqliteProfiles,
};
use serde_json::{Value, json};
use std::fs;

const UUID: &str = "f7af8e27-47c3-4f89-847b-9ecfaeb2a462";
const REALITY_PUBKEY: &str = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";

fn ed25519_key(seed: u8) -> String {
    let mut raw = Vec::with_capacity(51);
    raw.extend_from_slice(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20");
    raw.extend_from_slice(&[seed; 32]);
    format!("ssh-ed25519 {}", STANDARD.encode(raw))
}

fn rsa_key_3072(seed: u8) -> String {
    let mut raw = Vec::new();
    let name = b"ssh-rsa";
    let exp = [0x01u8, 0x00, 0x01];
    raw.extend_from_slice(&(name.len() as u32).to_be_bytes());
    raw.extend_from_slice(name);
    raw.extend_from_slice(&(exp.len() as u32).to_be_bytes());
    raw.extend_from_slice(&exp);
    let mut modulus = vec![0x80u8];
    modulus.resize(384, seed);
    raw.extend_from_slice(&((modulus.len() + 1) as u32).to_be_bytes());
    raw.push(0);
    raw.extend_from_slice(&modulus);
    format!("ssh-rsa {}", STANDARD.encode(raw))
}

fn mlkem_encryption() -> String {
    format!(
        "mlkem768x25519plus.native.1rtt.{}",
        URL_SAFE_NO_PAD.encode([0x42; 1184])
    )
}

#[test]
fn manual_connection_supports_all_baseline_providers_and_encrypts_credentials() {
    let temp = tempfile::tempdir().unwrap();
    let host_key = ed25519_key(0x21);
    let agent_id = ed25519_key(0x33);
    let mlkem = mlkem_encryption();

    let payloads: Vec<(&str, Value, bool, bool, Option<&str>)> = vec![
        (
            "native-socks5-noauth",
            json!({
                "schema_version": 1,
                "label": "Office SOCKS5",
                "engine": "native",
                "protocol": "socks5",
                "host": "proxy.example.test",
                "port": 1080,
                "transport": { "kind": "tcp" },
                "security": { "kind": "none" },
                "auth": { "kind": "none" }
            }),
            false,
            false,
            None,
        ),
        (
            "native-https-auth",
            json!({
                "schema_version": 1,
                "label": "Corporate HTTPS",
                "engine": "native",
                "protocol": "https",
                "host": "edge.example.test",
                "port": 443,
                "transport": { "kind": "tcp" },
                "security": { "kind": "tls", "server_name": "edge.example.test" },
                "auth": { "kind": "password", "username": "alice", "password": "secret-https-password" }
            }),
            true,
            false,
            Some("secret-https-password"),
        ),
        (
            "openssh-private-key",
            json!({
                "schema_version": 1,
                "label": "Bastion SSH Key",
                "engine": "openssh",
                "protocol": "ssh",
                "host": "bastion.example.test",
                "port": 22,
                "transport": { "kind": "tcp" },
                "security": { "kind": "none" },
                "auth": {
                    "kind": "ssh",
                    "username": "ops_user",
                    "host_key": host_key,
                    "authentication": { "kind": "private_key", "path": "/home/ops/.ssh/id_ed25519" }
                }
            }),
            true,
            false,
            Some("/home/ops/.ssh/id_ed25519"),
        ),
        (
            "openssh-agent",
            json!({
                "schema_version": 1,
                "label": "Bastion SSH Agent",
                "engine": "openssh",
                "protocol": "ssh",
                "host": "bastion2.example.test",
                "port": 2222,
                "transport": { "kind": "tcp" },
                "security": { "kind": "none" },
                "auth": {
                    "kind": "ssh",
                    "username": "ops_agent",
                    "host_key": host_key,
                    "authentication": {
                        "kind": "agent",
                        "socket": "/run/user/1000/ssh-agent.socket",
                        "identity": agent_id
                    }
                }
            }),
            true,
            false,
            Some("/run/user/1000/ssh-agent.socket"),
        ),
        (
            "openssh-password",
            json!({
                "schema_version": 1,
                "label": "Bastion SSH Password",
                "engine": "openssh",
                "protocol": "ssh",
                "host": "bastion3.example.test",
                "port": 22,
                "transport": { "kind": "tcp" },
                "security": { "kind": "none" },
                "auth": {
                    "kind": "ssh",
                    "username": "ops_pass",
                    "host_key": host_key,
                    "authentication": {
                        "kind": "password",
                        "password": "secret-ssh-password!"
                    }
                }
            }),
            true,
            false,
            Some("secret-ssh-password!"),
        ),
        (
            "openssh-rsa-keyscan-line",
            json!({
                "schema_version": 1,
                "label": "Ubuntu RSA SSH",
                "engine": "openssh",
                "protocol": "ssh",
                "host": "rsa.example.test",
                "port": 9011,
                "transport": { "kind": "tcp" },
                "security": { "kind": "none" },
                "auth": {
                    "kind": "ssh",
                    "username": "root",
                    "host_key": format!("[155.117.6.22]:9011 {} root@id-789130", rsa_key_3072(0x7a)),
                    "authentication": {
                        "kind": "password",
                        "password": "secret-rsa-ssh-password!"
                    }
                }
            }),
            true,
            false,
            Some("secret-rsa-ssh-password!"),
        ),
        (
            "singbox-vless-reality",
            json!({
                "schema_version": 1,
                "label": "VLESS Reality",
                "engine": "sing-box",
                "protocol": "vless",
                "host": "vless.example.test",
                "port": 443,
                "transport": { "kind": "tcp" },
                "security": {
                    "kind": "reality",
                    "server_name": "www.example.test",
                    "public_key": REALITY_PUBKEY,
                    "short_id": "0123456789abcdef",
                    "fingerprint": "chrome"
                },
                "auth": { "kind": "vless", "uuid": UUID, "flow": "vision" }
            }),
            true,
            false,
            Some(UUID),
        ),
        (
            "xray-vless-mlkem",
            json!({
                "schema_version": 1,
                "label": "Xray Quantum VLESS",
                "engine": "xray",
                "protocol": "vless",
                "host": "quantum.example.test",
                "port": 443,
                "transport": { "kind": "tcp" },
                "security": { "kind": "none" },
                "auth": { "kind": "vless", "uuid": UUID, "encryption": mlkem }
            }),
            true,
            true,
            Some(&mlkem),
        ),
        (
            "singbox-vmess-ws-tls",
            json!({
                "schema_version": 1,
                "label": "VMess WS TLS",
                "engine": "sing-box",
                "protocol": "vmess",
                "host": "vmess.example.test",
                "port": 443,
                "transport": { "kind": "websocket", "path": "/ws", "host": "cdn.example.test" },
                "security": {
                    "kind": "tls",
                    "server_name": "cdn.example.test",
                    "alpn": ["http/1.1"],
                    "fingerprint": "firefox"
                },
                "auth": { "kind": "vmess", "uuid": UUID }
            }),
            true,
            false,
            Some(UUID),
        ),
        (
            "xray-trojan-grpc-tls",
            json!({
                "schema_version": 1,
                "label": "Trojan gRPC",
                "engine": "xray",
                "protocol": "trojan",
                "host": "trojan.example.test",
                "port": 443,
                "transport": { "kind": "grpc", "service_name": "tunnel.svc" },
                "security": {
                    "kind": "tls",
                    "server_name": "trojan.example.test",
                    "alpn": ["h2"]
                },
                "auth": { "kind": "trojan", "password": "trojan-secret-value" }
            }),
            true,
            false,
            Some("trojan-secret-value"),
        ),
        (
            "singbox-shadowsocks",
            json!({
                "schema_version": 1,
                "label": "Shadowsocks AEAD",
                "engine": "sing-box",
                "protocol": "shadowsocks",
                "host": "ss.example.test",
                "port": 8388,
                "transport": { "kind": "tcp" },
                "security": { "kind": "none" },
                "auth": {
                    "kind": "shadowsocks",
                    "method": "chacha20-ietf-poly1305",
                    "password": "ss-secret-password"
                }
            }),
            true,
            false,
            Some("ss-secret-password"),
        ),
    ];

    for (index, (name, payload, has_cred, vless_enc, secret_marker)) in payloads.iter().enumerate()
    {
        let raw = serde_json::to_vec(payload).unwrap();
        let preview = preview_manual_connection(temp.path(), &raw)
            .unwrap_or_else(|e| panic!("preview failed for {name}: {e:?}"));
        assert_eq!(preview.schema_version, 1);
        assert_eq!(preview.has_credential, *has_cred, "{name}");
        assert_eq!(preview.vless_encryption, *vless_enc, "{name}");
        assert_eq!(preview.existing_profiles, index, "{name}");
        assert_eq!(preview.similar_existing, 0, "{name}");
        assert!(!preview.writes_performed);
        assert!(!preview.runtime_ready);
        if index == 0 {
            assert!(!temp.path().join("profiles").exists());
        }

        let serialized_preview = serde_json::to_string(&preview).unwrap();
        if let Some(marker) = secret_marker {
            assert!(
                !serialized_preview.contains(marker),
                "preview leaked secret for {name}"
            );
        }

        assert!(matches!(
            create_manual_connection(temp.path(), &raw, &preview.review_token, false),
            Err(ProviderError::ConsentRequired)
        ));

        let receipt = create_manual_connection(temp.path(), &raw, &preview.review_token, true)
            .unwrap_or_else(|e| panic!("create failed for {name}: {e:?}"));
        assert_eq!(receipt.schema_version, 1);
        assert!(!receipt.runtime_ready);
        assert_eq!(receipt.profile.revision, 1);
        assert_eq!(receipt.profile.has_credential, *has_cred);
        let serialized_receipt = serde_json::to_string(&receipt).unwrap();
        if let Some(marker) = secret_marker {
            assert!(
                !serialized_receipt.contains(marker),
                "receipt leaked secret for {name}"
            );
        }

        let repo = SqliteProfiles::open_existing(temp.path()).unwrap();
        let id = ProfileId::parse(&receipt.profile.id).unwrap();
        let stored_secret = repo.credential(&id, 1).unwrap();
        assert_eq!(stored_secret.is_some(), *has_cred, "{name}");
        if let Some(marker) = secret_marker {
            let stored = stored_secret.unwrap();
            let plaintext = std::str::from_utf8(stored.expose()).unwrap();
            assert!(
                plaintext.contains(marker),
                "decrypted secret missing {name}"
            );
        }
    }

    let database = fs::read(temp.path().join("profiles/profiles.sqlite3")).unwrap();
    for secret in [
        "secret-https-password",
        "secret-ssh-password!",
        "secret-rsa-ssh-password!",
        "trojan-secret-value",
        "ss-secret-password",
        UUID,
        &mlkem,
    ] {
        assert!(
            !database
                .windows(secret.len())
                .any(|window| window == secret.as_bytes()),
            "plaintext secret found in sqlite file: {secret}"
        );
    }

    // Re-previewing an existing endpoint reports similar_existing without failing.
    let duplicate_raw = serde_json::to_vec(&payloads[0].1).unwrap();
    let preview = preview_manual_connection(temp.path(), &duplicate_raw).unwrap();
    assert_eq!(preview.similar_existing, 1);
    assert_eq!(preview.existing_profiles, payloads.len());
}

#[test]
fn manual_connection_rejects_stale_review_and_invalid_inputs_without_creating_store() {
    let temp = tempfile::tempdir().unwrap();

    let valid = json!({
        "schema_version": 1,
        "label": "Valid Native HTTP",
        "engine": "native",
        "protocol": "http",
        "host": "proxy.example.test",
        "port": 8080,
        "transport": { "kind": "tcp" },
        "security": { "kind": "none" },
        "auth": { "kind": "password", "username": "user", "password": "pw" }
    });
    let valid_raw = serde_json::to_vec(&valid).unwrap();
    let preview = preview_manual_connection(temp.path(), &valid_raw).unwrap();
    assert!(!temp.path().join("profiles").exists());

    let mut modified = valid.clone();
    modified["port"] = json!(8081);
    assert!(matches!(
        create_manual_connection(
            temp.path(),
            &serde_json::to_vec(&modified).unwrap(),
            &preview.review_token,
            true
        ),
        Err(ProviderError::Conflict)
    ));
    assert!(!temp.path().join("profiles").exists());

    assert!(matches!(
        create_manual_connection(temp.path(), &valid_raw, "not-a-hex-token", true),
        Err(ProviderError::InvalidField("review_token"))
    ));

    let invalid_cases = [
        // Wrong schema version
        json!({
            "schema_version": 2,
            "label": "Bad",
            "engine": "native",
            "protocol": "socks5",
            "host": "proxy.example.test",
            "port": 1080,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": { "kind": "none" }
        }),
        // Unknown top-level field
        json!({
            "schema_version": 1,
            "label": "Extra",
            "engine": "native",
            "protocol": "socks5",
            "host": "proxy.example.test",
            "port": 1080,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": { "kind": "none" },
            "extra": true
        }),
        // Colon in HTTP Basic username
        json!({
            "schema_version": 1,
            "label": "Bad HTTP User",
            "engine": "native",
            "protocol": "http",
            "host": "proxy.example.test",
            "port": 8080,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": { "kind": "password", "username": "bad:user", "password": "pw" }
        }),
        // Plaintext remote VLESS without ML-KEM encryption
        json!({
            "schema_version": 1,
            "label": "Insecure VLESS",
            "engine": "sing-box",
            "protocol": "vless",
            "host": "remote.example.test",
            "port": 443,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": { "kind": "vless", "uuid": UUID }
        }),
        // ML-KEM encryption on sing-box instead of Xray
        json!({
            "schema_version": 1,
            "label": "Wrong Engine MLKEM",
            "engine": "sing-box",
            "protocol": "vless",
            "host": "remote.example.test",
            "port": 443,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": { "kind": "vless", "uuid": UUID, "encryption": mlkem_encryption() }
        }),
        // Non-canonical SSH host key
        json!({
            "schema_version": 1,
            "label": "Bad SSH Host Key",
            "engine": "openssh",
            "protocol": "ssh",
            "host": "bastion.example.test",
            "port": 22,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": {
                "kind": "ssh",
                "username": "ops",
                "host_key": "ssh-rsa AAAA",
                "authentication": { "kind": "private_key", "path": "/home/ops/.ssh/id_ed25519" }
            }
        }),
        // Relative SSH private key path
        json!({
            "schema_version": 1,
            "label": "Relative SSH Key",
            "engine": "openssh",
            "protocol": "ssh",
            "host": "bastion.example.test",
            "port": 22,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": {
                "kind": "ssh",
                "username": "ops",
                "host_key": ed25519_key(0x11),
                "authentication": { "kind": "private_key", "path": "../id_ed25519" }
            }
        }),
        // Empty SSH password rejected
        json!({
            "schema_version": 1,
            "label": "Empty SSH Password",
            "engine": "openssh",
            "protocol": "ssh",
            "host": "bastion.example.test",
            "port": 22,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": {
                "kind": "ssh",
                "username": "ops",
                "host_key": ed25519_key(0x11),
                "authentication": { "kind": "password", "password": "" }
            }
        }),
        // Control char in SSH password rejected
        json!({
            "schema_version": 1,
            "label": "Newline SSH Password",
            "engine": "openssh",
            "protocol": "ssh",
            "host": "bastion.example.test",
            "port": 22,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": {
                "kind": "ssh",
                "username": "ops",
                "host_key": ed25519_key(0x11),
                "authentication": { "kind": "password", "password": "bad\npassword" }
            }
        }),
        // Deferred engine rejected
        json!({
            "schema_version": 1,
            "label": "Deferred Engine",
            "engine": "wireguard",
            "protocol": "wireguard",
            "host": "wg.example.test",
            "port": 51820,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": { "kind": "none" }
        }),
    ];

    for case in invalid_cases {
        let raw = serde_json::to_vec(&case).unwrap();
        assert!(
            preview_manual_connection(temp.path(), &raw).is_err(),
            "expected rejection for {case}"
        );
    }
    assert!(!temp.path().join("profiles").exists());

    // Commit valid profile, then confirm old token is rejected on replay.
    let created =
        create_manual_connection(temp.path(), &valid_raw, &preview.review_token, true).unwrap();
    assert_eq!(created.profile.spec.engine, EngineId::Native);
    assert_eq!(created.profile.spec.protocol, Protocol::Http);
    assert_eq!(created.profile.spec.transport, Transport::Tcp);
    assert_eq!(created.profile.spec.security, Security::None);
    assert!(matches!(
        create_manual_connection(temp.path(), &valid_raw, &preview.review_token, true),
        Err(ProviderError::Conflict)
    ));
}
