#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    contracts::{CredentialChange, ProfileRepository, ProviderAdapter},
    errors::ProviderError,
    models::{Credential, EngineId, ProfileId, ProfileSpec, Protocol, Security, Transport},
    repositories::SqliteProfiles,
};
use rusqlite::{Connection, params};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
};

fn spec() -> ProfileSpec {
    ProfileSpec {
        label: "QA proxy".into(),
        engine: EngineId::Native,
        protocol: Protocol::Socks5,
        host: "proxy.example.invalid".into(),
        port: 1080,
        transport: Transport::Tcp,
        security: Security::None,
    }
}
fn secret() -> Credential {
    Credential::new(b"fixture-only-secret-0123456789".to_vec()).unwrap()
}
fn db(root: &Path) -> std::path::PathBuf {
    root.join("profiles/profiles.sqlite3")
}
fn key(root: &Path) -> std::path::PathBuf {
    root.join("profiles/credential.key")
}

#[test]
fn structural_validation_rejects_mismatches_and_credentials_in_host() {
    let mut s = spec();
    assert!(s.validate().is_ok());
    s.host = "user:password@proxy.example.invalid".into();
    assert!(s.validate().is_err());
    s.host = "proxy.example.invalid..".into();
    assert!(s.validate().is_err());
    s.host = "2001:db8::1".into();
    assert!(s.validate().is_ok());
    s.engine = EngineId::Xray;
    assert!(matches!(
        s.validate(),
        Err(ProviderError::UnsupportedProvider)
    ));
    s.engine = EngineId::Native;
    s.port = 0;
    assert!(s.validate().is_err());
    s.port = 1080;
    s.security = Security::Reality;
    assert!(s.validate().is_err());
    assert!(ProfileId::parse("../bad").is_err());
    assert!(Credential::new(vec![]).is_err());
    assert!(!format!("{:?}", secret()).contains("fixture-only-secret"));
}

#[test]
fn durable_profile_and_secret_round_trip_without_plaintext() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let mut repo = SqliteProfiles::open(path).unwrap();
    let p = repo.create(&spec(), Some(&secret())).unwrap();
    assert_eq!(p.revision, 1);
    assert!(p.has_credential);
    assert_eq!(
        repo.credential(&p.id, 1).unwrap().unwrap().expose(),
        secret().expose()
    );
    assert_eq!(repo.list(100, None).unwrap(), vec![p.clone()]);
    assert!(repo.list(100, Some(&p.id)).unwrap().is_empty());
    assert!(repo.list(0, None).is_err());
    drop(repo);
    let mut repo = SqliteProfiles::open(path).unwrap();
    assert_eq!(repo.get(&p.id).unwrap(), p);
    assert_eq!(
        repo.credential(&p.id, 1).unwrap().unwrap().expose(),
        secret().expose()
    );
    let raw = fs::read(db(path)).unwrap();
    assert!(
        !raw.windows(secret().expose().len())
            .any(|x| x == secret().expose())
    );
    assert_eq!(
        fs::metadata(db(path)).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(key(path)).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(path.join("profiles"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    repo.delete(&p.id, 1).unwrap();
    assert!(matches!(repo.get(&p.id), Err(ProviderError::NotFound)));
    assert!(matches!(
        repo.credential(&p.id, 1),
        Err(ProviderError::NotFound)
    ));
}

#[test]
fn stale_writers_and_changed_endpoint_are_atomic() {
    let root = tempfile::tempdir().unwrap();
    let mut a = SqliteProfiles::open(root.path()).unwrap();
    let mut b = SqliteProfiles::open(root.path()).unwrap();
    let p = a.create(&spec(), Some(&secret())).unwrap();
    let mut changed = spec();
    changed.label = "Renamed".into();
    let updated = a
        .update(&p.id, 1, &changed, CredentialChange::Keep)
        .unwrap();
    assert_eq!(updated.revision, 2);
    assert!(matches!(
        b.update(&p.id, 1, &spec(), CredentialChange::Remove),
        Err(ProviderError::Conflict)
    ));
    assert!(matches!(b.delete(&p.id, 1), Err(ProviderError::Conflict)));
    assert!(matches!(
        b.credential(&p.id, 1),
        Err(ProviderError::Conflict)
    ));
    changed.host = "other.example.invalid".into();
    assert!(matches!(
        b.update(&p.id, 2, &changed, CredentialChange::Keep),
        Err(ProviderError::InvalidField("credential_change_required"))
    ));
    assert_eq!(a.get(&p.id).unwrap(), updated);
    let replacement = Credential::new(b"fixture-new-secret".to_vec()).unwrap();
    let p = b
        .update(&p.id, 2, &changed, CredentialChange::Replace(&replacement))
        .unwrap();
    assert_eq!(p.revision, 3);
    assert_eq!(
        a.credential(&p.id, 3).unwrap().unwrap().expose(),
        replacement.expose()
    );
    let p = a
        .update(&p.id, 3, &changed, CredentialChange::Remove)
        .unwrap();
    assert!(!p.has_credential);
    assert!(b.credential(&p.id, 4).unwrap().is_none());
}

#[test]
fn missing_or_replaced_key_fails_closed_without_rekeying() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let mut repo = SqliteProfiles::open(path).unwrap();
    let p = repo.create(&spec(), Some(&secret())).unwrap();
    let saved = fs::read(key(path)).unwrap();
    fs::remove_file(key(path)).unwrap();
    assert!(matches!(
        repo.credential(&p.id, 1),
        Err(ProviderError::Credential)
    ));
    assert!(matches!(
        repo.create(&spec(), Some(&secret())),
        Err(ProviderError::Credential)
    ));
    assert!(!key(path).exists());
    assert_eq!(repo.list(100, None).unwrap().len(), 1);
    fs::write(key(path), [1u8; 32]).unwrap();
    fs::set_permissions(key(path), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        repo.credential(&p.id, 1),
        Err(ProviderError::Credential)
    ));
    assert!(matches!(
        repo.update(&p.id, 1, &spec(), CredentialChange::Replace(&secret())),
        Err(ProviderError::Credential)
    ));
    assert_eq!(repo.get(&p.id).unwrap(), p);
    fs::write(key(path), saved).unwrap();
    assert_eq!(
        repo.credential(&p.id, 1).unwrap().unwrap().expose(),
        secret().expose()
    );
}

#[test]
fn ciphertext_is_bound_to_profile_and_endpoint() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    let a = repo.create(&spec(), Some(&secret())).unwrap();
    let b = repo.create(&spec(), Some(&secret())).unwrap();
    let conn = Connection::open(db(root.path())).unwrap();
    let a_bytes: Vec<u8> = conn
        .query_row(
            "SELECT credential FROM profiles WHERE id=?1",
            [a.id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let b_bytes: Vec<u8> = conn
        .query_row(
            "SELECT credential FROM profiles WHERE id=?1",
            [b.id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_ne!(a_bytes, b_bytes);
    conn.execute(
        "UPDATE profiles SET credential=?2 WHERE id=?1",
        params![b.id.as_str(), &a_bytes],
    )
    .unwrap();
    assert!(matches!(
        repo.credential(&b.id, 1),
        Err(ProviderError::Credential)
    ));
    let mut corrupt = a_bytes;
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    conn.execute(
        "UPDATE profiles SET credential=?2 WHERE id=?1",
        params![a.id.as_str(), corrupt],
    )
    .unwrap();
    assert!(matches!(
        repo.credential(&a.id, 1),
        Err(ProviderError::Credential)
    ));
    let mut changed = spec();
    changed.port = 1081;
    conn.execute(
        "UPDATE profiles SET credential=?2,spec=?3 WHERE id=?1",
        params![
            b.id.as_str(),
            b_bytes,
            serde_json::to_string(&changed).unwrap()
        ],
    )
    .unwrap();
    assert!(matches!(
        repo.credential(&b.id, 1),
        Err(ProviderError::Credential)
    ));
}

#[test]
fn foreign_schema_and_symlink_are_not_replaced() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let dir = path.join("profiles");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let foreign = path.join("foreign");
    fs::write(&foreign, "untouched").unwrap();
    symlink(&foreign, db(path)).unwrap();
    assert!(matches!(
        SqliteProfiles::open(path),
        Err(ProviderError::Storage)
    ));
    assert_eq!(fs::read_to_string(&foreign).unwrap(), "untouched");
    fs::remove_file(db(path)).unwrap();
    let conn = Connection::open(db(path)).unwrap();
    conn.execute_batch("CREATE TABLE unrelated (id INTEGER); PRAGMA user_version=9;")
        .unwrap();
    fs::set_permissions(db(path), fs::Permissions::from_mode(0o600)).unwrap();
    drop(conn);
    assert!(matches!(
        SqliteProfiles::open(path),
        Err(ProviderError::Schema)
    ));
    let conn = Connection::open(db(path)).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 9);
}

#[test]
fn invalid_create_does_not_create_credential_key() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    let mut bad = spec();
    bad.port = 0;
    assert!(repo.create(&bad, Some(&secret())).is_err());
    assert!(!key(root.path()).exists());
    assert!(repo.list(100, None).unwrap().is_empty());
}

// Compile-time contract check: a metadata-only adapter cannot claim runtime support.
struct NotImplemented;
impl ProviderAdapter for NotImplemented {
    fn engine(&self) -> EngineId {
        EngineId::Native
    }
    fn protocol(&self) -> Protocol {
        Protocol::Socks5
    }
    fn validate(
        &self,
        _: &roxiproxy_core::providers::models::Profile,
        _: Option<&Credential>,
    ) -> Result<(), ProviderError> {
        Err(ProviderError::UnsupportedOperation)
    }
}
#[test]
fn adapter_default_connection_is_an_explicit_failure() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    let profile = repo.create(&spec(), None).unwrap();
    let adapter = NotImplemented;
    assert!(matches!(
        adapter.validate(&profile, None),
        Err(ProviderError::UnsupportedOperation)
    ));
    // Default async implementation returns immediately without allocating network resources.
    let mut future = std::pin::pin!(adapter.connect(&profile, None));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        std::future::Future::poll(future.as_mut(), &mut context),
        std::task::Poll::Ready(Err(ProviderError::UnsupportedOperation))
    ));
}

#[test]
fn actual_concurrent_writers_only_one_revision_wins() {
    use std::sync::{Arc, Barrier};
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    let p = repo.create(&spec(), Some(&secret())).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let handles = (0..2)
        .map(|i| {
            let path = root.path().to_owned();
            let id = p.id.clone();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let mut repo = SqliteProfiles::open(&path).unwrap();
                let mut updated = spec();
                updated.label = format!("Writer {i}");
                barrier.wait();
                repo.update(&id, 1, &updated, CredentialChange::Keep)
            })
        })
        .collect::<Vec<_>>();
    let results = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(ProviderError::Conflict)))
            .count(),
        1
    );
    let winner = repo.get(&p.id).unwrap();
    assert_eq!(winner.revision, 2);
    assert_eq!(
        repo.credential(&p.id, 2).unwrap().unwrap().expose(),
        secret().expose()
    );
}

#[test]
fn busy_transaction_is_bounded_and_does_not_change_profile() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    let p = repo.create(&spec(), None).unwrap();
    let conn = Connection::open(db(root.path())).unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = std::time::Instant::now();
    assert!(matches!(
        repo.update(&p.id, 1, &spec(), CredentialChange::Remove),
        Err(ProviderError::Busy)
    ));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    conn.execute_batch("ROLLBACK").unwrap();
    assert_eq!(repo.get(&p.id).unwrap(), p);
}

#[test]
fn existing_repository_open_is_read_only_and_never_initializes() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing");
    assert!(SqliteProfiles::open_existing(&missing).is_err());
    assert!(!missing.exists());
    let mut repo = SqliteProfiles::open(root.path()).unwrap();
    let p = repo.create(&spec(), Some(&secret())).unwrap();
    drop(repo);
    let bytes = fs::read(db(root.path())).unwrap();
    let mut readonly = SqliteProfiles::open_existing(root.path()).unwrap();
    assert_eq!(readonly.get(&p.id).unwrap(), p);
    assert_eq!(
        readonly.credential(&p.id, 1).unwrap().unwrap().expose(),
        secret().expose()
    );
    assert!(readonly.create(&spec(), None).is_err());
    drop(readonly);
    assert_eq!(fs::read(db(root.path())).unwrap(), bytes);
}
