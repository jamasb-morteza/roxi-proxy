#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    contracts::{GroupRepository, ProfileRepository},
    errors::ProviderError,
    models::{EngineId, ProfileId, ProfileSpec, Protocol, Security, Transport},
    repositories::SqliteProfiles,
};
use rusqlite::Connection;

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
fn explicit_v1_migration_preserves_profiles_and_read_only_open() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    let profile = repo.create(&spec("QA"), None).unwrap();
    let db = root.path().join("profiles/profiles.sqlite3");
    let bytes = std::fs::read(&db).unwrap();
    assert!(matches!(
        repo.list_groups(10, None),
        Err(ProviderError::Schema)
    ));
    let reader = SqliteProfiles::open_existing(root.path()).unwrap();
    assert_eq!(reader.get(&profile.id).unwrap(), profile);
    drop(reader);
    assert_eq!(std::fs::read(&db).unwrap(), bytes);
    repo.initialize_groups().unwrap();
    assert_eq!(repo.get(&profile.id).unwrap(), profile);
    assert!(repo.list_groups(10, None).unwrap().is_empty());
    let bytes = std::fs::read(&db).unwrap();
    repo.initialize_groups().unwrap();
    drop(repo);
    let mut reader = SqliteProfiles::open_existing(root.path()).unwrap();
    assert_eq!(reader.get(&profile.id).unwrap(), profile);
    assert!(reader.list_groups(10, None).unwrap().is_empty());
    assert!(reader.create_group("not writable").is_err());
    drop(reader);
    assert_eq!(std::fs::read(&db).unwrap(), bytes);
    let db = Connection::open(db).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        2
    );
}
#[test]
fn group_membership_is_atomic_and_group_delete_preserves_profiles() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    let a = repo.create(&spec("A"), None).unwrap();
    let b = repo.create(&spec("B"), None).unwrap();
    repo.initialize_groups().unwrap();
    let g = repo.create_group("Work").unwrap();
    let h = repo.create_group("Other").unwrap();
    let g = repo
        .replace_members(&g.id, 1, &[a.id.clone(), b.id.clone()])
        .unwrap();
    let h = repo
        .replace_members(&h.id, 1, std::slice::from_ref(&a.id))
        .unwrap();
    assert_eq!(g.revision, 2);
    assert_eq!(g.members.len(), 2);
    assert!(matches!(
        repo.delete(&a.id, 1),
        Err(ProviderError::InvalidField("profile_has_group_membership"))
    ));
    let missing = ProfileId::parse(&"0".repeat(32)).unwrap();
    assert!(matches!(
        repo.replace_members(&g.id, 2, &[a.id.clone(), missing]),
        Err(ProviderError::NotFound)
    ));
    assert!(
        repo.replace_members(&g.id, 2, &[a.id.clone(), a.id.clone()])
            .is_err()
    );
    assert!(matches!(
        repo.rename_group(&g.id, 1, "stale"),
        Err(ProviderError::Conflict)
    ));
    assert_eq!(repo.get_group(&g.id).unwrap(), g);
    let g = repo.rename_group(&g.id, 2, "Renamed").unwrap();
    assert_eq!(g.revision, 3);
    assert!(matches!(
        repo.delete_group(&g.id, 2),
        Err(ProviderError::Conflict)
    ));
    repo.delete_group(&g.id, 3).unwrap();
    assert!(matches!(
        repo.get_group(&g.id),
        Err(ProviderError::NotFound)
    ));
    assert_eq!(repo.get(&b.id).unwrap(), b);
    assert_eq!(repo.get(&a.id).unwrap(), a);
    assert_eq!(repo.get_group(&h.id).unwrap(), h);
    assert!(repo.delete(&a.id, 1).is_err());
    let h = repo.replace_members(&h.id, 2, &[]).unwrap();
    assert!(h.members.is_empty());
    repo.delete(&a.id, 1).unwrap();
    assert_eq!(repo.get(&b.id).unwrap(), b);
}
#[test]
fn migration_collision_rolls_back_without_overwriting_existing_data() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    let profile = repo.create(&spec("A"), None).unwrap();
    let db = root.path().join("profiles/profiles.sqlite3");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch("CREATE TABLE profile_group_members(marker TEXT); INSERT INTO profile_group_members VALUES('preserve');").unwrap();
    assert!(repo.initialize_groups().is_err());
    assert_eq!(
        conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name='profile_groups'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        conn.query_row("SELECT marker FROM profile_group_members", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "preserve"
    );
    assert_eq!(repo.get(&profile.id).unwrap(), profile);
}
