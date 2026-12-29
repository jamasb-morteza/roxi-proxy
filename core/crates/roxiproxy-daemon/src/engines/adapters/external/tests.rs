use super::ExternalLaunch;
use crate::engines::models::LaunchSpec;
use roxiproxy_core::providers::models::{
    Credential, EngineId, Profile, ProfileId, ProfileSpec, Protocol, Security, Transport,
};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt};

fn profile(
    engine: EngineId,
    protocol: Protocol,
    transport: Transport,
    security: Security,
) -> Profile {
    Profile {
        id: ProfileId::parse("00000000000000000000000000000001").unwrap(),
        revision: 1,
        has_credential: true,
        spec: ProfileSpec {
            label: "fixture".into(),
            engine,
            protocol,
            host: "127.0.0.1".into(),
            port: 8443,
            transport,
            security,
        },
    }
}
fn credential(auth: Value, wire: Value, security: Value) -> Credential {
    Credential::new(
        serde_json::to_vec(
            &json!({"schema_version":1,"auth":auth,"transport":wire,"security":security}),
        )
        .unwrap(),
    )
    .unwrap()
}
fn credential_v2(auth: Value, wire: Value, security: Value) -> Credential {
    Credential::new(
        serde_json::to_vec(
            &json!({"schema_version":2,"auth":auth,"transport":wire,"security":security}),
        )
        .unwrap(),
    )
    .unwrap()
}
const UUID: &str = "f7af8e27-47c3-4f89-847b-9ecfaeb2a462";
fn cases() -> Vec<(Protocol, Transport, Security, Value, Value, Value)> {
    vec![
        (
            Protocol::Vmess,
            Transport::Tcp,
            Security::None,
            json!({"kind":"vmess","uuid":UUID}),
            json!({"kind":"tcp"}),
            json!({"kind":"none"}),
        ),
        (
            Protocol::Vless,
            Transport::Websocket,
            Security::Tls,
            json!({"kind":"vless","uuid":UUID}),
            json!({"kind":"websocket","path":"/qa","host":"server.test"}),
            json!({"kind":"tls","server_name":"server.test","alpn":["http/1.1"]}),
        ),
        (
            Protocol::Trojan,
            Transport::Grpc,
            Security::Tls,
            json!({"kind":"trojan","password":"fixture-password"}),
            json!({"kind":"grpc","service_name":"qa"}),
            json!({"kind":"tls","server_name":"server.test","alpn":["h2"]}),
        ),
        (
            Protocol::Shadowsocks,
            Transport::Tcp,
            Security::None,
            json!({"kind":"shadowsocks","method":"aes-128-gcm","password":"fixture-password"}),
            json!({"kind":"tcp"}),
            json!({"kind":"none"}),
        ),
        (
            Protocol::Vless,
            Transport::Tcp,
            Security::Reality,
            json!({"kind":"vless","uuid":UUID,"flow":"vision"}),
            json!({"kind":"tcp"}),
            json!({"kind":"reality","server_name":"server.test","public_key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short_id":"0123456789abcdef","fingerprint":"chrome"}),
        ),
    ]
}
#[test]
fn generated_configs_preserve_protocol_settings_and_have_no_direct_outbound() {
    for engine in [EngineId::SingBox, EngineId::Xray] {
        for (protocol, transport, security, auth, wire, tls) in cases() {
            let spec = ExternalLaunch::new(
                profile(engine, protocol, transport, security),
                credential(auth, wire, tls),
                0,
            )
            .unwrap();
            let dir = tempfile::tempdir().unwrap();
            let args = spec
                .args("127.0.0.1:12345".parse().unwrap(), dir.path())
                .unwrap();
            let path = dir.path().join("config.json");
            assert_eq!(args[0], "run");
            assert_eq!(args[1], "-c");
            assert_eq!(args[2], path.as_os_str());
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(config["outbounds"].as_array().unwrap().len(), 1);
            let outbound = &config["outbounds"][0];
            assert_eq!(outbound["tag"], "upstream");
            assert_eq!(config["inbounds"][0]["listen"], "127.0.0.1");
            if engine == EngineId::SingBox {
                assert_eq!(config["route"]["final"], "upstream");
                assert_eq!(outbound["network"], "tcp");
                assert_eq!(outbound["server"], "127.0.0.1");
                assert_eq!(outbound["server_port"], 8443);
                if security != Security::None {
                    assert_eq!(outbound["tls"]["insecure"], false);
                }
                if transport == Transport::Websocket {
                    assert_eq!(outbound["transport"]["path"], "/qa");
                }
                if transport == Transport::Grpc {
                    assert_eq!(outbound["transport"]["service_name"], "qa");
                }
                if security == Security::Reality {
                    assert_eq!(outbound["flow"], "xtls-rprx-vision");
                    assert_eq!(outbound["tls"]["reality"]["enabled"], true);
                }
            } else {
                assert_eq!(config["inbounds"][0]["settings"]["udp"], false);
                assert_eq!(outbound["settings"]["address"], "127.0.0.1");
                assert_eq!(outbound["settings"]["port"], 8443);
                if security == Security::Tls {
                    assert_eq!(
                        outbound["streamSettings"]["tlsSettings"]["allowInsecure"],
                        false
                    );
                }
                if transport == Transport::Websocket {
                    assert_eq!(outbound["streamSettings"]["wsSettings"]["path"], "/qa");
                }
                if transport == Transport::Grpc {
                    assert_eq!(
                        outbound["streamSettings"]["grpcSettings"]["serviceName"],
                        "qa"
                    );
                }
                if security == Security::Reality {
                    assert_eq!(outbound["settings"]["flow"], "xtls-rprx-vision");
                    assert_eq!(
                        outbound["streamSettings"]["realitySettings"]["shortId"],
                        "0123456789abcdef"
                    );
                }
            }
            spec.endpoint_verified(dir.path()).unwrap();
            assert!(!path.exists());
        }
    }
}
#[test]
fn rejects_mismatched_metadata_unknown_fields_and_insecure_tls() {
    let p = profile(
        EngineId::SingBox,
        Protocol::Vless,
        Transport::Tcp,
        Security::Tls,
    );
    let auth = json!({"kind":"vless","uuid":UUID});
    let wire = json!({"kind":"tcp"});
    for tls in [
        json!({"kind":"none"}),
        json!({"kind":"tls","server_name":"server.test","insecure":true}),
        json!({"kind":"tls","server_name":"bad\nname"}),
    ] {
        assert!(
            ExternalLaunch::new(p.clone(), credential(auth.clone(), wire.clone(), tls), 0).is_err()
        );
    }
    let tls = json!({"kind":"tls","server_name":"server.test"});
    assert!(
        ExternalLaunch::new(
            p.clone(),
            credential(
                json!({"kind":"vmess","uuid":UUID}),
                wire.clone(),
                tls.clone()
            ),
            0
        )
        .is_err()
    );
    assert!(
        ExternalLaunch::new(
            p.clone(),
            credential(
                auth.clone(),
                json!({"kind":"websocket","path":"/qa"}),
                tls.clone()
            ),
            0
        )
        .is_err()
    );
    assert!(
        ExternalLaunch::new(
            p.clone(),
            credential(auth.clone(), wire.clone(), tls.clone()),
            4
        )
        .is_err()
    );
    let mut plain = profile(
        EngineId::SingBox,
        Protocol::Vless,
        Transport::Tcp,
        Security::None,
    );
    plain.spec.host = "server.test".into();
    assert!(ExternalLaunch::new(plain, credential(auth, wire, json!({"kind":"none"})), 0).is_err());
}

#[test]
fn xray_vless_mlkem_is_preserved_and_malformed_encryption_is_rejected() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let encryption = format!(
        "mlkem768x25519plus.native.1rtt.{}",
        URL_SAFE_NO_PAD.encode([0x42; 1184])
    );
    let mut p = profile(
        EngineId::Xray,
        Protocol::Vless,
        Transport::Tcp,
        Security::None,
    );
    p.spec.host = "server.example".into();
    assert!(
        ExternalLaunch::new(
            p.clone(),
            credential(
                json!({"kind":"vless","uuid":UUID,"encryption":encryption}),
                json!({"kind":"tcp"}),
                json!({"kind":"none"}),
            ),
            0,
        )
        .is_err()
    );
    let launch = ExternalLaunch::new(
        p.clone(),
        credential_v2(
            json!({"kind":"vless","uuid":UUID,"encryption":encryption}),
            json!({"kind":"tcp"}),
            json!({"kind":"none"}),
        ),
        0,
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    launch
        .args("127.0.0.1:12345".parse().unwrap(), dir.path())
        .unwrap();
    let config: Value =
        serde_json::from_slice(&fs::read(dir.path().join("config.json")).unwrap()).unwrap();
    assert_eq!(config["outbounds"][0]["settings"]["encryption"], encryption);

    for malformed in [
        "mlkem768x25519plus.native.0rtt.",
        "mlkem768x25519plus.unknown.0rtt.QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI",
        "mlkem768x25519plus.native.0rtt.%%%",
    ] {
        assert!(
            ExternalLaunch::new(
                p.clone(),
                credential_v2(
                    json!({"kind":"vless","uuid":UUID,"encryption":malformed}),
                    json!({"kind":"tcp"}),
                    json!({"kind":"none"}),
                ),
                0,
            )
            .is_err()
        );
    }
    assert!(
        ExternalLaunch::new(
            profile(
                EngineId::SingBox,
                Protocol::Vless,
                Transport::Tcp,
                Security::None,
            ),
            credential_v2(
                json!({"kind":"vless","uuid":UUID,"encryption":encryption}),
                json!({"kind":"tcp"}),
                json!({"kind":"none"}),
            ),
            0,
        )
        .is_err()
    );
}

#[test]
fn external_vless_tls_fingerprint_is_preserved_for_both_engines() {
    for engine in [EngineId::SingBox, EngineId::Xray] {
        let profile = profile(engine, Protocol::Vless, Transport::Tcp, Security::Tls);
        assert!(
            ExternalLaunch::new(
                profile.clone(),
                credential(
                    json!({"kind":"vless","uuid":UUID}),
                    json!({"kind":"tcp"}),
                    json!({
                        "kind":"tls",
                        "server_name":"server.test",
                        "fingerprint":"firefox"
                    }),
                ),
                0,
            )
            .is_err()
        );
        let launch = ExternalLaunch::new(
            profile,
            credential_v2(
                json!({"kind":"vless","uuid":UUID}),
                json!({"kind":"tcp"}),
                json!({
                    "kind":"tls",
                    "server_name":"server.test",
                    "fingerprint":"firefox"
                }),
            ),
            0,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        launch
            .args("127.0.0.1:12345".parse().unwrap(), dir.path())
            .unwrap();
        let config: Value =
            serde_json::from_slice(&fs::read(dir.path().join("config.json")).unwrap()).unwrap();
        let outbound = &config["outbounds"][0];
        if engine == EngineId::Xray {
            assert_eq!(
                outbound["streamSettings"]["tlsSettings"]["fingerprint"],
                "firefox"
            );
        } else {
            assert_eq!(outbound["tls"]["utls"]["fingerprint"], "firefox");
        }
    }
}
#[test]
fn manual_connection_vault_payloads_are_accepted_by_external_launch_adapters() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use roxiproxy_core::providers::{
        actions::{create_manual_connection, preview_manual_connection},
        contracts::ProfileRepository,
        models::ProfileId,
        repositories::SqliteProfiles,
    };

    let temp = tempfile::tempdir().unwrap();
    let mlkem = format!(
        "mlkem768x25519plus.native.1rtt.{}",
        URL_SAFE_NO_PAD.encode([0x42; 1184])
    );
    let payloads = [
        json!({
            "schema_version": 1,
            "label": "Manual VLESS Reality",
            "engine": "sing-box",
            "protocol": "vless",
            "host": "reality.example.test",
            "port": 443,
            "transport": { "kind": "tcp" },
            "security": {
                "kind": "reality",
                "server_name": "www.example.test",
                "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
                "short_id": "0123456789abcdef",
                "fingerprint": "chrome"
            },
            "auth": { "kind": "vless", "uuid": UUID, "flow": "vision" }
        }),
        json!({
            "schema_version": 1,
            "label": "Manual Xray MLKEM",
            "engine": "xray",
            "protocol": "vless",
            "host": "quantum.example.test",
            "port": 443,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": { "kind": "vless", "uuid": UUID, "encryption": mlkem }
        }),
        json!({
            "schema_version": 1,
            "label": "Manual Trojan gRPC",
            "engine": "sing-box",
            "protocol": "trojan",
            "host": "trojan.example.test",
            "port": 443,
            "transport": { "kind": "grpc", "service_name": "svc" },
            "security": { "kind": "tls", "server_name": "trojan.example.test", "alpn": ["h2"], "fingerprint": "safari" },
            "auth": { "kind": "trojan", "password": "fixture-password" }
        }),
        json!({
            "schema_version": 1,
            "label": "Manual Shadowsocks",
            "engine": "xray",
            "protocol": "shadowsocks",
            "host": "ss.example.test",
            "port": 8388,
            "transport": { "kind": "tcp" },
            "security": { "kind": "none" },
            "auth": { "kind": "shadowsocks", "method": "aes-256-gcm", "password": "fixture-password" }
        }),
    ];

    for payload in payloads {
        let raw = serde_json::to_vec(&payload).unwrap();
        let preview = preview_manual_connection(temp.path(), &raw).unwrap();
        let receipt =
            create_manual_connection(temp.path(), &raw, &preview.review_token, true).unwrap();
        let repo = SqliteProfiles::open_existing(temp.path()).unwrap();
        let id = ProfileId::parse(&receipt.profile.id).unwrap();
        let stored_profile = repo.get(&id).unwrap();
        let stored_cred = repo
            .credential(&id, stored_profile.revision)
            .unwrap()
            .unwrap();
        let launch = ExternalLaunch::new(stored_profile, stored_cred, 0).unwrap();
        let dir = tempfile::tempdir().unwrap();
        launch
            .args("127.0.0.1:12345".parse().unwrap(), dir.path())
            .unwrap();
        let config: Value =
            serde_json::from_slice(&fs::read(dir.path().join("config.json")).unwrap()).unwrap();
        assert_eq!(config["outbounds"].as_array().unwrap().len(), 1);
    }
}

#[test]
#[ignore = "opt-in configuration-only validation with installed sing-box"]
fn actual_sing_box_config_validation() {
    for (protocol, transport, security, auth, wire, tls) in cases() {
        let dir = tempfile::tempdir().unwrap();
        let spec = ExternalLaunch::new(
            profile(EngineId::SingBox, protocol, transport, security),
            credential(auth, wire, tls),
            0,
        )
        .unwrap();
        spec.args("127.0.0.1:12345".parse().unwrap(), dir.path())
            .unwrap();
        let result = std::process::Command::new("/usr/bin/sing-box")
            .args(["check", "-c"])
            .arg(dir.path().join("config.json"))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "config check {protocol:?}/{transport:?}/{security:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        println!("Actual sing-box check {protocol:?}/{transport:?}/{security:?}: PASS");
    }
}

#[test]
#[ignore = "opt-in configuration-only validation with installed Xray"]
fn actual_xray_config_validation() {
    for (protocol, transport, security, auth, wire, tls) in cases() {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let spec = ExternalLaunch::new(
            profile(EngineId::Xray, protocol, transport, security),
            credential(auth, wire, tls),
            0,
        )
        .unwrap();
        spec.args("127.0.0.1:12345".parse().unwrap(), dir.path())
            .unwrap();
        let result = std::process::Command::new("/usr/bin/xray")
            .args(["run", "-test", "-c"])
            .arg(dir.path().join("config.json"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir.path())
            .env("XRAY_JSON_STRICT", "true")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "Xray config check {protocol:?}/{transport:?}/{security:?} failed"
        );
        println!("Actual Xray config check {protocol:?}/{transport:?}/{security:?}: PASS");
    }
}

#[test]
fn migrated_legacy_external_profiles_are_accepted_by_external_launch_adapters() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use roxiproxy_core::{
        paths::{AppPaths, XdgEnvironment},
        providers::{
            actions::{apply_legacy_migration, preview_legacy_migration},
            contracts::ProfileRepository,
            repositories::SqliteProfiles,
        },
    };

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let legacy = root.path().join("legacy");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&legacy).unwrap();
    let paths = AppPaths::from_environment(XdgEnvironment {
        home: Some(home.clone()),
        config_home: Some(home.join(".config")),
        data_home: Some(home.join(".local/share")),
        state_home: Some(home.join(".local/state")),
        cache_home: Some(home.join(".cache")),
        runtime_dir: None,
    })
    .unwrap();

    let mlkem = format!(
        "mlkem768x25519plus.native.1rtt.{}",
        URL_SAFE_NO_PAD.encode([0x55; 1184])
    );
    let state = json!({
        "profiles": {
            "00000000000000000000000000000011": {
                "name": "SB Reality",
                "engine": "sing-box",
                "config": {
                    "type": "vless",
                    "server": "127.0.0.1",
                    "server_port": 8443,
                    "uuid": UUID,
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": true,
                        "server_name": "server.test",
                        "utls": { "enabled": true, "fingerprint": "chrome" },
                        "reality": {
                            "enabled": true,
                            "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
                            "short_id": "0123456789abcdef"
                        }
                    }
                }
            },
            "00000000000000000000000000000012": {
                "name": "SB VMess WS",
                "engine": "sing-box",
                "config": {
                    "type": "vmess",
                    "server": "127.0.0.1",
                    "server_port": 8444,
                    "uuid": UUID,
                    "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "ws.test" } },
                    "tls": { "enabled": true, "server_name": "ws.test", "alpn": ["http/1.1"] }
                }
            },
            "00000000000000000000000000000013": {
                "name": "SB Trojan gRPC",
                "engine": "sing-box",
                "config": {
                    "type": "trojan",
                    "server": "127.0.0.1",
                    "server_port": 8445,
                    "password": "fixture-trojan-password",
                    "transport": { "type": "grpc", "service_name": "svc" },
                    "tls": { "enabled": true, "server_name": "trojan.test", "alpn": ["h2"] }
                }
            },
            "00000000000000000000000000000014": {
                "name": "SB SS",
                "engine": "sing-box",
                "config": {
                    "type": "shadowsocks",
                    "server": "127.0.0.1",
                    "server_port": 8388,
                    "method": "aes-256-gcm",
                    "password": "fixture-ss-password"
                }
            },
            "00000000000000000000000000000015": {
                "name": "Xray MLKEM",
                "engine": "xray",
                "config": {
                    "protocol": "vless",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": 9443,
                        "id": UUID,
                        "encryption": mlkem,
                        "flow": "xtls-rprx-vision"
                    },
                    "streamSettings": { "network": "tcp", "security": "none" }
                }
            },
            "00000000000000000000000000000016": {
                "name": "Xray Trojan TLS",
                "engine": "xray",
                "config": {
                    "protocol": "trojan",
                    "settings": {
                        "servers": [{
                            "address": "127.0.0.1",
                            "port": 9444,
                            "password": "fixture-xray-trojan"
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": { "serverName": "xtrojan.test", "alpn": ["h2"] }
                    }
                }
            }
        }
    });
    fs::write(
        legacy.join("state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();

    let preview = preview_legacy_migration(&paths, &legacy).unwrap();
    assert_eq!(preview.counts.create, 6);
    assert_eq!(preview.counts.conflicts, 0);
    apply_legacy_migration(&paths, &legacy, &preview.review_token, true).unwrap();

    let repo = SqliteProfiles::open_existing(paths.data_dir()).unwrap();
    let profiles = repo.list(50, None).unwrap();
    assert_eq!(profiles.len(), 6);
    for saved in profiles {
        let cred = repo
            .credential(&saved.id, saved.revision)
            .unwrap()
            .expect("migrated external profile must have encrypted credential");
        let engine = saved.spec.engine;
        let launch = ExternalLaunch::new(saved, cred, 0).unwrap();
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let _args = launch
            .args("127.0.0.1:12345".parse().unwrap(), dir.path())
            .unwrap();
        let cfg_path = dir.path().join("config.json");
        assert_eq!(
            fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["outbounds"][0]["tag"], "upstream");
        if engine == EngineId::Xray && cfg["outbounds"][0]["protocol"] == "vless" {
            assert_eq!(cfg["outbounds"][0]["settings"]["encryption"], mlkem);
        }
    }
}
