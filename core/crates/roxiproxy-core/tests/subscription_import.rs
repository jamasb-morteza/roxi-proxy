#![cfg(target_os = "linux")]

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use roxiproxy_core::providers::{
    actions::{apply_subscription_import, preview_subscription_import},
    contracts::ProfileRepository,
    errors::ProviderError,
    models::EngineId,
    repositories::SqliteProfiles,
};
use std::fs;

fn mlkem_client_key() -> String {
    URL_SAFE_NO_PAD.encode([0x42; 1184])
}

fn subscription() -> String {
    format!(
        "vless://f7af8e27-47c3-4f89-847b-9ecfaeb2a462@encrypted.example:443?encryption=mlkem768x25519plus.native.1rtt.{}&type=tcp#Quantum\n\
         vless://f7af8e27-47c3-4f89-847b-9ecfaeb2a463@normal.example:443?encryption=none&security=tls&sni=normal.example&type=ws&path=%2Fproxy#Normal",
        mlkem_client_key()
    )
}

#[test]
fn preview_and_apply_subscription_preserve_mlkem_and_encrypt_credentials() {
    let temp = tempfile::tempdir().unwrap();
    let raw = subscription();

    let preview = preview_subscription_import(temp.path(), &raw).unwrap();
    assert_eq!(preview.rows.len(), 2);
    assert_eq!(preview.rows[0].engine, "xray");
    assert!(preview.rows[0].vless_encryption);
    assert_eq!(preview.rows[1].engine, "sing-box");
    assert!(!preview.rows[1].vless_encryption);
    let safe_preview = serde_json::to_string(&preview).unwrap();
    assert!(!safe_preview.contains(&mlkem_client_key()));
    assert!(!safe_preview.contains("f7af8e27-47c3-4f89-847b-9ecfaeb2a462"));

    let token = preview.review_token.clone();
    assert!(matches!(
        apply_subscription_import(temp.path(), &raw, &token, false),
        Err(ProviderError::ConsentRequired)
    ));
    let receipt = apply_subscription_import(temp.path(), &raw, &token, true).unwrap();
    assert_eq!(receipt.imported.len(), 2);
    assert!(!receipt.runtime_ready);

    let repo = SqliteProfiles::open_existing(temp.path()).unwrap();
    let profiles = repo.list(10, None).unwrap();
    assert_eq!(profiles.len(), 2);
    let encrypted = profiles
        .iter()
        .find(|profile| profile.spec.engine == EngineId::Xray)
        .unwrap();
    assert!(encrypted.has_credential);
    let secret = repo
        .credential(&encrypted.id, encrypted.revision)
        .unwrap()
        .unwrap();
    let config = std::str::from_utf8(secret.expose()).unwrap();
    assert!(config.contains(&mlkem_client_key()));

    let database = fs::read(temp.path().join("profiles/profiles.sqlite3")).unwrap();
    assert!(
        !database
            .windows(mlkem_client_key().len())
            .any(|window| window == mlkem_client_key().as_bytes())
    );
}

#[test]
fn subscription_review_rejects_stale_content_and_malformed_mlkem_before_writing() {
    let temp = tempfile::tempdir().unwrap();
    let raw = subscription();
    let preview = preview_subscription_import(temp.path(), &raw).unwrap();
    let modified = raw.replace("Quantum", "Changed");
    assert!(matches!(
        apply_subscription_import(temp.path(), &modified, &preview.review_token, true),
        Err(ProviderError::Conflict)
    ));

    let malformed = "vless://f7af8e27-47c3-4f89-847b-9ecfaeb2a462@encrypted.example:443?encryption=mlkem768x25519plus.native.0rtt.&type=tcp";
    assert!(preview_subscription_import(temp.path(), malformed).is_err());
    assert!(!temp.path().join("profiles/profiles.sqlite3").exists());
}

#[test]
fn decodes_standard_and_url_safe_base64_subscriptions_and_deduplicates_repeated_links() {
    let raw = subscription();
    let standard = STANDARD.encode(raw.as_bytes());
    let url_safe = URL_SAFE_NO_PAD.encode(raw.as_bytes());
    for encoded in [standard, url_safe] {
        let temp = tempfile::tempdir().unwrap();
        let preview = preview_subscription_import(temp.path(), &encoded).unwrap();
        assert_eq!(preview.rows.len(), 2);
        assert!(preview.rows.iter().all(|row| matches!(
            row.state,
            roxiproxy_core::providers::dto::SubscriptionImportState::Added
        )));
    }

    let line = "vless://f7af8e27-47c3-4f89-847b-9ecfaeb2a462@encrypted.example:443?encryption=mlkem768x25519plus.native.1rtt.QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI&type=tcp#Same";
    let source = format!("{line}\n{line}");
    let temp = tempfile::tempdir().unwrap();
    let preview = preview_subscription_import(temp.path(), &source).unwrap();
    assert!(matches!(
        preview.rows[0].state,
        roxiproxy_core::providers::dto::SubscriptionImportState::Added
    ));
    assert!(matches!(
        preview.rows[1].state,
        roxiproxy_core::providers::dto::SubscriptionImportState::Repeated
    ));
    let receipt =
        apply_subscription_import(temp.path(), &source, &preview.review_token, true).unwrap();
    assert_eq!(receipt.imported.len(), 1);
    assert_eq!(receipt.skipped_repeated, 1);
}
