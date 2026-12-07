#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    contracts::{GroupRepository, ProfileRepository, SubscriptionRepository},
    errors::ProviderError,
    models::{
        EngineId, ProfileId, ProfileSpec, Protocol, Security, SubscriptionReference, Transport,
    },
    repositories::SqliteProfiles,
};

fn spec(label: &str) -> ProfileSpec {
    ProfileSpec {
        label: label.into(),
        engine: EngineId::Native,
        protocol: Protocol::Socks5,
        host: "fixture.invalid".into(),
        port: 1080,
        transport: Transport::Tcp,
        security: Security::None,
    }
}
#[test]
fn explicit_v3_migration_preserves_existing_profiles_and_groups() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    let profile = repo.create(&spec("QA"), None).unwrap();
    assert!(matches!(
        repo.initialize_subscriptions(),
        Err(ProviderError::Schema)
    ));
    assert_eq!(repo.initialize_groups().unwrap(), 2);
    let group = repo.create_group("QA group").unwrap();
    let group = repo
        .replace_members(&group.id, 1, std::slice::from_ref(&profile.id))
        .unwrap();
    let db = root.path().join("profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    assert!(matches!(
        SqliteProfiles::open_existing(root.path())
            .unwrap()
            .list_subscriptions(10, None),
        Err(ProviderError::Schema)
    ));
    assert_eq!(std::fs::read(&db).unwrap(), before);
    repo.initialize_subscriptions().unwrap();
    assert_eq!(repo.initialize_groups().unwrap(), 3);
    repo.initialize_subscriptions().unwrap();
    drop(repo);
    let before = std::fs::read(&db).unwrap();
    let reader = SqliteProfiles::open_existing(root.path()).unwrap();
    assert_eq!(reader.get(&profile.id).unwrap(), profile);
    assert_eq!(reader.get_group(&group.id).unwrap(), group);
    assert!(reader.list_subscriptions(10, None).unwrap().is_empty());
    assert_eq!(std::fs::read(&db).unwrap(), before);
    assert_eq!(
        rusqlite::Connection::open(db)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
}
#[test]
fn reference_lifecycle_and_atomic_failure_preserve_profiles() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    repo.initialize_groups().unwrap();
    repo.initialize_subscriptions().unwrap();
    let a = repo.create(&spec("A"), None).unwrap();
    let b = repo.create(&spec("B"), None).unwrap();
    let source = repo.create_subscription("QA source").unwrap();
    let refs = [
        SubscriptionReference {
            source_key: "item-a".into(),
            profile_id: a.id.clone(),
        },
        SubscriptionReference {
            source_key: "item-b".into(),
            profile_id: b.id.clone(),
        },
    ];
    let saved = repo
        .replace_subscription_references(&source.id, 1, &refs)
        .unwrap();
    assert_eq!(saved.revision, 2);
    assert_eq!(
        repo.replace_subscription_references(&source.id, 2, &[refs[1].clone(), refs[0].clone()])
            .unwrap(),
        saved
    );
    assert!(matches!(
        repo.delete(&a.id, 1),
        Err(ProviderError::InvalidField(
            "profile_has_subscription_reference"
        ))
    ));
    assert!(matches!(
        repo.replace_subscription_references(&source.id, 1, &[]),
        Err(ProviderError::Conflict)
    ));
    let missing = SubscriptionReference {
        source_key: "missing".into(),
        profile_id: ProfileId::parse(&"0".repeat(32)).unwrap(),
    };
    assert!(matches!(
        repo.replace_subscription_references(&source.id, 2, &[refs[0].clone(), missing]),
        Err(ProviderError::NotFound)
    ));
    assert!(
        repo.replace_subscription_references(&source.id, 2, &[refs[0].clone(), refs[0].clone()])
            .is_err()
    );
    let duplicate_profile = SubscriptionReference {
        source_key: "other".into(),
        profile_id: a.id.clone(),
    };
    assert!(
        repo.replace_subscription_references(&source.id, 2, &[refs[0].clone(), duplicate_profile])
            .is_err()
    );
    assert_eq!(repo.get_subscription(&source.id).unwrap(), saved);
    let conn = rusqlite::Connection::open(root.path().join("profiles/profiles.sqlite3")).unwrap();
    conn.execute_batch("CREATE TRIGGER qa_abort_reference BEFORE INSERT ON subscription_references WHEN NEW.source_key='fail' BEGIN SELECT RAISE(ABORT,'fixture failure'); END;").unwrap();
    let replacement = [
        refs[0].clone(),
        SubscriptionReference {
            source_key: "fail".into(),
            profile_id: b.id.clone(),
        },
    ];
    assert!(matches!(
        repo.replace_subscription_references(&source.id, 2, &replacement),
        Err(ProviderError::Storage)
    ));
    assert_eq!(repo.get_subscription(&source.id).unwrap(), saved);
    let renamed = repo.rename_subscription(&source.id, 2, "Renamed").unwrap();
    assert_eq!(renamed.revision, 3);
    repo.delete_subscription(&source.id, 3).unwrap();
    assert_eq!(repo.get(&a.id).unwrap(), a);
    assert_eq!(repo.get(&b.id).unwrap(), b);
    repo.delete(&a.id, 1).unwrap();
}
#[test]
fn failed_migration_does_not_replace_preexisting_tables() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    repo.initialize_groups().unwrap();
    let conn = rusqlite::Connection::open(root.path().join("profiles/profiles.sqlite3")).unwrap();
    conn.execute_batch("CREATE TABLE subscription_references(marker TEXT); INSERT INTO subscription_references VALUES('keep');").unwrap();
    assert!(repo.initialize_subscriptions().is_err());
    assert_eq!(
        conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name='subscriptions'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        conn.query_row("SELECT marker FROM subscription_references", [], |r| r
            .get::<_, String>(
            0
        ))
        .unwrap(),
        "keep"
    );
}
