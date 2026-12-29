#![cfg(target_os = "linux")]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use roxiproxy_core::{
    paths::{AppPaths, XdgEnvironment},
    providers::{
        actions::{apply_legacy_migration, preview_legacy_migration},
        contracts::ProfileRepository,
        dto::LegacyItemStatus,
        errors::ProviderError,
        models::{
            ApplicationCompatibility, ApplicationMode, EngineId, ProfileId, ProfileSpec, Protocol,
            RouteRuleAction, RouteRuleMode, Security, Transport, resolve_app_id, resolve_hex32_id,
            sha256_hex,
        },
        repositories::SqliteProfiles,
    },
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};

const UUID_A: &str = "f7af8e27-47c3-4f89-847b-9ecfaeb2a462";
const UUID_B: &str = "11111111-2222-3333-4444-555555555555";
const REALITY_PUBKEY: &str = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";
const SOCKS_SECRET: &str = "socks-secret-never-leak";
const HTTPS_SECRET: &str = "https-secret-never-leak";
const TROJAN_SECRET: &str = "trojan-secret-never-leak";
const SS_SECRET: &str = "ss-secret-never-leak";
const SUB_URL_SECRET: &str = "https://sub.example.test/private/super-secret-token";
const BAD_UUID_SECRET: &str = "not-a-uuid-secret-leak-check";

fn isolated_paths(root: &std::path::Path) -> (AppPaths, PathBuf) {
    let home = root.join("home");
    let legacy = root.join("legacy-omarchy-app-proxy");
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
    (paths, legacy)
}

fn mlkem_encryption() -> String {
    format!(
        "mlkem768x25519plus.native.1rtt.{}",
        URL_SAFE_NO_PAD.encode([0x42; 1184])
    )
}

fn multi_protocol_legacy_state() -> Value {
    let mlkem = mlkem_encryption();
    json!({
        "profiles": {
            "00000000000000000000000000000001": {
                "name": "Office SOCKS",
                "engine": "sing-box",
                "group": "pg-main",
                "config": {
                    "type": "socks",
                    "version": "5",
                    "server": "socks.fixture.test",
                    "server_port": 1080,
                    "username": "alice",
                    "password": SOCKS_SECRET
                }
            },
            "legacy-https-id": {
                "name": "Edge HTTPS",
                "engine": "sing-box",
                "group": "pg-main",
                "config": {
                    "type": "http",
                    "server": "https.fixture.test",
                    "server_port": 443,
                    "username": "bob",
                    "password": HTTPS_SECRET,
                    "tls": { "enabled": true, "server_name": "https.fixture.test" }
                }
            },
            "00000000000000000000000000000003": {
                "name": "SingBox REALITY",
                "engine": "sing-box",
                "group": "pg-main",
                "config": {
                    "type": "vless",
                    "server": "reality.fixture.test",
                    "server_port": 443,
                    "uuid": UUID_A,
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": true,
                        "server_name": "cdn.fixture.test",
                        "utls": { "enabled": true, "fingerprint": "chrome" },
                        "reality": { "enabled": true, "public_key": REALITY_PUBKEY, "short_id": "0123abcd" }
                    }
                }
            },
            "00000000000000000000000000000004": {
                "name": "SingBox VMess",
                "engine": "sing-box",
                "config": {
                    "type": "vmess",
                    "server": "vmess.fixture.test",
                    "server_port": 8443,
                    "uuid": UUID_B,
                    "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "ws.fixture.test" } },
                    "tls": { "enabled": true, "server_name": "ws.fixture.test", "alpn": ["http/1.1"] }
                }
            },
            "00000000000000000000000000000005": {
                "name": "SingBox Trojan",
                "engine": "sing-box",
                "config": {
                    "type": "trojan",
                    "server": "trojan.fixture.test",
                    "server_port": 443,
                    "password": TROJAN_SECRET,
                    "transport": { "type": "grpc", "service_name": "grpc-svc" },
                    "tls": { "enabled": true, "server_name": "trojan.fixture.test", "alpn": ["h2"] }
                }
            },
            "00000000000000000000000000000006": {
                "name": "SingBox SS",
                "engine": "sing-box",
                "config": {
                    "type": "shadowsocks",
                    "server": "ss.fixture.test",
                    "server_port": 8388,
                    "method": "aes-256-gcm",
                    "password": SS_SECRET
                }
            },
            "00000000000000000000000000000007": {
                "name": "Xray MLKEM",
                "engine": "xray",
                "config": {
                    "protocol": "vless",
                    "settings": {
                        "address": "mlkem.fixture.test",
                        "port": 443,
                        "id": UUID_A,
                        "encryption": mlkem,
                        "flow": "xtls-rprx-vision"
                    },
                    "streamSettings": { "network": "tcp", "security": "none" }
                }
            },
            "00000000000000000000000000000008": {
                "name": "Xray Trojan",
                "engine": "xray",
                "config": {
                    "protocol": "trojan",
                    "settings": {
                        "servers": [{
                            "address": "xtrojan.fixture.test",
                            "port": 443,
                            "password": TROJAN_SECRET
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": { "serverName": "xtrojan.fixture.test", "alpn": ["h2"] }
                    }
                }
            },
            "legacy-ssh-no-hostkey": {
                "name": "Legacy SSH",
                "engine": "ssh",
                "group": "pg-main",
                "config": { "server": "ssh.fixture.test", "server_port": 22, "user": "ops" }
            },
            "legacy-hysteria2": {
                "name": "Deferred Hy2",
                "engine": "sing-box",
                "config": { "type": "hysteria2", "server": "hy2.fixture.test", "server_port": 443 }
            },
            "legacy-detour": {
                "name": "Chained VLESS",
                "engine": "sing-box",
                "config": {
                    "type": "vless",
                    "server": "chain.fixture.test",
                    "server_port": 443,
                    "uuid": UUID_A,
                    "detour": "upstream-hop"
                }
            },
            "legacy-insecure": {
                "name": "Insecure HTTP",
                "engine": "sing-box",
                "config": {
                    "type": "http",
                    "server": "insecure.fixture.test",
                    "server_port": 443,
                    "tls": { "enabled": true, "insecure": true }
                }
            },
            "legacy-bad-uuid": {
                "name": "Broken VLESS",
                "engine": "sing-box",
                "config": {
                    "type": "vless",
                    "server": "broken.fixture.test",
                    "server_port": 443,
                    "uuid": BAD_UUID_SECRET,
                    "tls": { "enabled": true, "server_name": "broken.fixture.test" }
                }
            }
        },
        "groups": {
            "profiles": {
                "pg-main": "Main Profiles"
            },
            "apps": {
                "ag-electron": "Electron Apps",
                "ag-missing-ref": "Unmigrated Policy Group"
            }
        },
        "appGroupSettings": {
            "ag-electron": {
                "profile": "00000000000000000000000000000003",
                "electron": true
            },
            "ag-missing-ref": {
                "profile": "legacy-hysteria2",
                "electron": false
            }
        },
        "apps": {
            "telegram.desktop": {
                "label": "Telegram",
                "group": "ag-electron",
                "profile": "00000000000000000000000000000001",
                "electron": false,
                "routingMode": "application_proxy"
            },
            "discord.desktop": {
                "label": "Discord",
                "routingMode": "follow_system"
            },
            "slack.desktop": {
                "label": "Slack",
                "profile": "00000000000000000000000000000001",
                "routingMode": "automatic"
            },
            "direct.desktop": {
                "label": "DirectApp",
                "routingMode": "direct",
                "electron": "auto"
            },
            "legacy-elf.desktop": {
                "label": "LegacyELF",
                "path": "/usr/bin/legacy-elf",
                "systemProfile": "00000000000000000000000000000003"
            },
            "unmanaged.desktop": {
                "label": "Unmanaged"
            }
        },
        "subscriptions": {
            "pg-main": {
                "url": SUB_URL_SECRET,
                "updated_at": 1700000000
            }
        },
        "systemTun": {
            "profile": "00000000000000000000000000000003",
            "mode": "include",
            "iran": true,
            "include": "# comment\n\n*.Example.COM.\n198.51.100.7/24\nhttps://sub.allowed.test/\nhttps://bad.test/path/not-allowed\n",
            "exclude": "internal.example.test\n203.0.113.10\n"
        }
    })
}

fn assert_no_secrets(text: &str) {
    for secret in [
        SOCKS_SECRET,
        HTTPS_SECRET,
        TROJAN_SECRET,
        SS_SECRET,
        SUB_URL_SECRET,
        BAD_UUID_SECRET,
        UUID_A,
        UUID_B,
        REALITY_PUBKEY,
        "mlkem768x25519plus",
    ] {
        assert!(!text.contains(secret), "secret leaked in output: {secret}");
    }
}

#[test]
fn legacy_migration_preview_apply_redaction_backup_perms_and_idempotency() {
    let root = tempfile::tempdir().unwrap();
    let (paths, legacy_dir) = isolated_paths(root.path());
    let state_bytes = serde_json::to_vec_pretty(&multi_protocol_legacy_state()).unwrap();
    let state_path = legacy_dir.join("state.json");
    fs::write(&state_path, &state_bytes).unwrap();
    let original_sha = sha256_hex(&state_bytes);

    let preview = preview_legacy_migration(&paths, &legacy_dir).unwrap();
    assert!(
        !paths.data_dir().exists(),
        "preview must not create data_dir"
    );
    assert!(
        !paths.state_dir().exists(),
        "preview must not create state_dir"
    );
    assert!(!preview.writes_performed);
    assert!(preview.legacy_untouched);
    assert!(!preview.runtime_ready);
    assert!(!preview.execution_authorized);
    assert!(!preview.host_network_mutated);
    assert!(preview.can_apply);
    assert_eq!(preview.source_sha256, original_sha);
    assert_eq!(preview.counts.conflicts, 0);
    assert_eq!(preview.counts.unsupported_needs_review, 5);
    assert_no_secrets(&serde_json::to_string(&preview).unwrap());

    let warning_codes: Vec<&str> = preview.warnings.iter().map(|w| w.code.as_str()).collect();
    for expected in [
        "ssh_missing_pinned_host_key",
        "unsupported_protocol",
        "chained_outbound_not_supported",
        "insecure_tls_refused",
        "invalid_legacy_profile_config",
        "group_member_not_migrated",
        "referenced_profile_not_migrated",
        "legacy_system_process_rule_not_migrated",
        "legacy_automatic_saved_profile_not_applied",
        "legacy_subscription_urls_not_migrated",
        "legacy_iran_ruleset_requires_bundle_import",
        "invalid_legacy_route_rule",
    ] {
        assert!(
            warning_codes.contains(&expected),
            "missing warning {expected} in {warning_codes:?}"
        );
    }

    let receipt = apply_legacy_migration(&paths, &legacy_dir, &preview.review_token, true).unwrap();
    assert_no_secrets(&serde_json::to_string(&receipt).unwrap());
    assert_eq!(receipt.target_schema_version, 12);
    assert_eq!(receipt.created_profiles, 8);
    assert_eq!(receipt.created_profile_groups, 1);
    assert_eq!(receipt.created_app_groups, 2);
    assert_eq!(receipt.created_apps, 6);
    assert!(receipt.updated_whole_device_policy);
    assert!(receipt.updated_route_rule_settings);
    assert_eq!(receipt.created_route_rules, 5);
    assert!(receipt.legacy_untouched);
    assert!(!receipt.runtime_ready);
    assert!(!receipt.execution_authorized);
    assert!(!receipt.host_network_mutated);

    // Legacy state.json remains byte-for-byte unchanged.
    assert_eq!(fs::read(&state_path).unwrap(), state_bytes);

    // Private backup permissions and sanitized manifest.
    let backup_dir = PathBuf::from(receipt.backup_dir.as_ref().unwrap());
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
    assert_eq!(
        fs::metadata(backup_dir.join("manifest.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(!backup_dir.join("pre-core-profiles.sqlite3").exists());
    let manifest_text = fs::read_to_string(backup_dir.join("manifest.json")).unwrap();
    assert_no_secrets(&manifest_text);
    let manifest_json: Value = serde_json::from_str(&manifest_text).unwrap();
    assert_eq!(manifest_json["source_sha256"], original_sha);
    assert_eq!(manifest_json["pre_core_db_sha256"], Value::Null);

    // Raw SQLite database must not contain plaintext secrets.
    let db_bytes = fs::read(paths.data_dir().join("profiles/profiles.sqlite3")).unwrap();
    let db_lossy = String::from_utf8_lossy(&db_bytes);
    assert_no_secrets(&db_lossy);

    // Verify migrated Core records directly.
    let repo = SqliteProfiles::open_existing(paths.data_dir()).unwrap();
    let snap = SqliteProfiles::read_migration_snapshot(paths.data_dir()).unwrap();
    assert_eq!(snap.schema_version, 12);
    assert_eq!(snap.profiles.len(), 8);
    assert_eq!(
        snap.profiles[&resolve_hex32_id("profile", "legacy-https-id")]
            .spec
            .protocol,
        Protocol::Https
    );
    assert_eq!(
        snap.profiles[&resolve_hex32_id("profile", "legacy-https-id")]
            .spec
            .engine,
        EngineId::Native
    );
    assert_eq!(
        snap.profiles["00000000000000000000000000000003"]
            .spec
            .security,
        Security::Reality
    );
    assert_eq!(
        snap.profiles["00000000000000000000000000000004"]
            .spec
            .transport,
        Transport::Websocket
    );
    assert!(
        repo.credential(
            &ProfileId::parse("00000000000000000000000000000007").unwrap(),
            1
        )
        .unwrap()
        .is_some()
    );

    let pg = &snap.profile_groups[&resolve_hex32_id("profile_group", "pg-main")];
    assert_eq!(pg.label, "Main Profiles");
    assert_eq!(pg.members.len(), 3);

    let ag = &snap.app_group_policies[&resolve_hex32_id("app_group", "ag-electron")];
    assert_eq!(ag.policy.compatibility, ApplicationCompatibility::Electron);
    assert_eq!(ag.policy.mode, ApplicationMode::ApplicationProxy);
    assert!(
        !snap
            .app_group_policies
            .contains_key(&resolve_hex32_id("app_group", "ag-missing-ref"))
    );

    // Check applications CHECK constraint semantics.
    let tg = &snap.applications[resolve_app_id("telegram.desktop").unwrap().as_str()];
    assert_eq!(
        tg.policy.as_ref().unwrap().mode,
        ApplicationMode::ApplicationProxy
    );
    assert_eq!(
        tg.policy.as_ref().unwrap().compatibility,
        ApplicationCompatibility::Standard
    );
    let slack = &snap.applications[resolve_app_id("slack.desktop").unwrap().as_str()];
    assert!(slack.policy.is_none());
    let discord = &snap.applications[resolve_app_id("discord.desktop").unwrap().as_str()];
    assert!(discord.policy.is_none());
    let direct = &snap.applications[resolve_app_id("direct.desktop").unwrap().as_str()];
    assert_eq!(
        direct.policy.as_ref().unwrap().mode,
        ApplicationMode::Direct
    );
    assert!(direct.policy.as_ref().unwrap().profile_id.is_none());

    assert!(snap.whole_device_policy.enabled);
    assert_eq!(
        snap.whole_device_policy
            .profile_id
            .as_ref()
            .unwrap()
            .as_str(),
        "00000000000000000000000000000003"
    );
    assert_eq!(snap.route_rule_settings.mode, RouteRuleMode::IncludeOnly);
    assert!(snap.route_rule_settings.iran_bypass);
    assert_eq!(snap.route_rules.len(), 5);
    assert!(
        snap.route_rules
            .values()
            .any(|r| r.action == RouteRuleAction::Include
                && r.matcher.canonical_string() == "suffix:example.com")
    );
    assert!(
        snap.route_rules
            .values()
            .any(|r| r.action == RouteRuleAction::Include
                && r.matcher.canonical_string() == "198.51.100.0/24")
    );
    assert!(
        snap.route_rules
            .values()
            .any(|r| r.action == RouteRuleAction::Exclude
                && r.matcher.canonical_string() == "203.0.113.10/32")
    );

    // Re-preview is fully idempotent with zero creates and zero conflicts.
    let repreview = preview_legacy_migration(&paths, &legacy_dir).unwrap();
    assert_eq!(repreview.counts.create, 0);
    assert_eq!(repreview.counts.conflicts, 0);
    assert_eq!(repreview.counts.unsupported_needs_review, 5);
    assert!(!repreview.can_apply);
    assert!(
        repreview
            .profiles
            .iter()
            .filter(|p| p.status == LegacyItemStatus::AlreadyMigrated)
            .count()
            == 8
    );

    let noop = apply_legacy_migration(&paths, &legacy_dir, &repreview.review_token, true).unwrap();
    assert!(noop.backup_dir.is_none());
    assert_eq!(noop.created_profiles, 0);
    assert_eq!(noop.created_route_rules, 0);
}

#[test]
fn legacy_migration_refusals_and_safety_guards() {
    let root = tempfile::tempdir().unwrap();
    let (paths, legacy_dir) = isolated_paths(root.path());
    let state = json!({
        "profiles": {
            "00000000000000000000000000000001": {
                "name": "One",
                "engine": "sing-box",
                "config": { "type": "socks", "server": "one.test", "server_port": 1080 }
            }
        }
    });
    let state_path = legacy_dir.join("state.json");
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();

    let preview = preview_legacy_migration(&paths, &legacy_dir).unwrap();
    assert!(matches!(
        apply_legacy_migration(&paths, &legacy_dir, &preview.review_token, false),
        Err(ProviderError::ConsentRequired)
    ));
    assert!(matches!(
        apply_legacy_migration(&paths, &legacy_dir, "bad-token", true),
        Err(ProviderError::InvalidField("review_token"))
    ));
    assert!(!paths.data_dir().exists());
    assert!(!paths.state_dir().exists());

    // Mutate state.json -> stale token rejected before backup creation.
    let changed = json!({
        "profiles": {
            "00000000000000000000000000000001": {
                "name": "Changed",
                "engine": "sing-box",
                "config": { "type": "socks", "server": "one.test", "server_port": 1080 }
            }
        }
    });
    fs::write(&state_path, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(matches!(
        apply_legacy_migration(&paths, &legacy_dir, &preview.review_token, true),
        Err(ProviderError::Conflict)
    ));
    assert!(!paths.state_dir().exists());

    // Symlink state.json is rejected.
    let sym_dir = root.path().join("sym-legacy");
    fs::create_dir(&sym_dir).unwrap();
    symlink(&state_path, sym_dir.join("state.json")).unwrap();
    assert!(matches!(
        preview_legacy_migration(&paths, &sym_dir),
        Err(ProviderError::Storage)
    ));

    // Oversized state.json is rejected.
    let big_dir = root.path().join("big-legacy");
    fs::create_dir(&big_dir).unwrap();
    fs::write(
        big_dir.join("state.json"),
        vec![b' '; roxiproxy_core::providers::dto::MAX_LEGACY_STATE_BYTES + 1],
    )
    .unwrap();
    assert!(matches!(
        preview_legacy_migration(&paths, &big_dir),
        Err(ProviderError::InvalidField("legacy_state"))
    ));

    // Malformed JSON is rejected without leaking contents.
    let bad_dir = root.path().join("bad-legacy");
    fs::create_dir(&bad_dir).unwrap();
    fs::write(bad_dir.join("state.json"), "{super-secret-broken").unwrap();
    let err = preview_legacy_migration(&paths, &bad_dir).unwrap_err();
    assert!(matches!(
        err,
        ProviderError::InvalidField("legacy_state_json")
    ));
    assert!(!err.to_string().contains("super-secret-broken"));
}

#[test]
fn legacy_migration_upgrades_existing_v1_store_and_backs_up_pre_core_db() {
    let root = tempfile::tempdir().unwrap();
    let (paths, legacy_dir) = isolated_paths(root.path());

    let mut repo = SqliteProfiles::open(paths.data_dir()).unwrap();
    let existing = repo
        .create(
            &ProfileSpec {
                label: "PreExisting".into(),
                engine: EngineId::Native,
                protocol: Protocol::Socks5,
                host: "pre.fixture.test".into(),
                port: 1080,
                transport: Transport::Tcp,
                security: Security::None,
            },
            None,
        )
        .unwrap();
    drop(repo);

    let pre_db_sha =
        sha256_hex(&fs::read(paths.data_dir().join("profiles/profiles.sqlite3")).unwrap());

    let state = json!({
        "profiles": {
            "legacy-new": {
                "name": "Migrated",
                "engine": "sing-box",
                "config": { "type": "socks", "server": "new.fixture.test", "server_port": 1081 }
            }
        }
    });
    fs::write(
        legacy_dir.join("state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();

    let preview = preview_legacy_migration(&paths, &legacy_dir).unwrap();
    assert_eq!(preview.existing_schema_version, 1);
    assert!(preview.can_apply);

    let receipt = apply_legacy_migration(&paths, &legacy_dir, &preview.review_token, true).unwrap();
    assert_eq!(receipt.target_schema_version, 12);
    assert_eq!(receipt.created_profiles, 1);

    let backup_dir = PathBuf::from(receipt.backup_dir.unwrap());
    let backed_up_db = backup_dir.join("pre-core-profiles.sqlite3");
    assert_eq!(
        fs::metadata(&backed_up_db).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(sha256_hex(&fs::read(&backed_up_db).unwrap()), pre_db_sha);
    let manifest: Value =
        serde_json::from_slice(&fs::read(backup_dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["pre_core_db_sha256"], pre_db_sha);

    let repo = SqliteProfiles::open_existing(paths.data_dir()).unwrap();
    assert_eq!(repo.get(&existing.id).unwrap().spec.label, "PreExisting");
    assert!(
        repo.get(&ProfileId::parse(&resolve_hex32_id("profile", "legacy-new")).unwrap())
            .is_ok()
    );
}

#[test]
fn legacy_migration_detects_profile_id_conflict_and_refuses_apply() {
    let root = tempfile::tempdir().unwrap();
    let (paths, legacy_dir) = isolated_paths(root.path());
    let state_a = json!({
        "profiles": {
            "000000000000000000000000000000aa": {
                "name": "Original",
                "engine": "sing-box",
                "config": { "type": "socks", "server": "a.fixture.test", "server_port": 1080 }
            }
        }
    });
    fs::write(
        legacy_dir.join("state.json"),
        serde_json::to_vec(&state_a).unwrap(),
    )
    .unwrap();
    let p1 = preview_legacy_migration(&paths, &legacy_dir).unwrap();
    apply_legacy_migration(&paths, &legacy_dir, &p1.review_token, true).unwrap();

    // Same ID with different host must be flagged as Conflict.
    let state_b = json!({
        "profiles": {
            "000000000000000000000000000000aa": {
                "name": "Conflicting",
                "engine": "sing-box",
                "config": { "type": "socks", "server": "b.fixture.test", "server_port": 1080 }
            }
        }
    });
    fs::write(
        legacy_dir.join("state.json"),
        serde_json::to_vec(&state_b).unwrap(),
    )
    .unwrap();
    let p2 = preview_legacy_migration(&paths, &legacy_dir).unwrap();
    assert_eq!(p2.counts.conflicts, 1);
    assert!(!p2.can_apply);
    assert_eq!(p2.profiles[0].status, LegacyItemStatus::Conflict);
    assert!(matches!(
        apply_legacy_migration(&paths, &legacy_dir, &p2.review_token, true),
        Err(ProviderError::Conflict)
    ));
}
