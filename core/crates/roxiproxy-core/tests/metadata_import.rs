#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    actions::{apply_profile_metadata, preview_profile_metadata},
    contracts::ProfileRepository,
    errors::ProviderError,
    repositories::SqliteProfiles,
};
use serde_json::json;
use std::sync::{Arc, Barrier};

fn batch() -> Vec<u8> {
    let a = json!({"label":"QA A","engine":"native","protocol":"socks5","host":"a.fixture.invalid","port":1080,"transport":"tcp","security":"none"});
    let b = json!({"label":"QA B","engine":"native","protocol":"socks5","host":"b.fixture.invalid","port":1080,"transport":"tcp","security":"none"});
    serde_json::to_vec(&json!({"schema_version":1,"profiles":[a,b]})).unwrap()
}
#[test]
fn concurrent_apply_cannot_commit_the_same_review_twice() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().to_path_buf();
    SqliteProfiles::open(&data).unwrap();
    let raw = batch();
    let token = preview_profile_metadata(&data, &raw)
        .unwrap()
        .review_token
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let results = std::thread::scope(|s| {
        let run = || {
            barrier.wait();
            apply_profile_metadata(&data, &raw, &token, true)
        };
        let a = s.spawn(run);
        let b = s.spawn(run);
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(ProviderError::Conflict)))
            .count(),
        1
    );
    assert_eq!(
        SqliteProfiles::open_existing(&data)
            .unwrap()
            .list(100, None)
            .unwrap()
            .len(),
        2
    );
}
#[test]
fn failed_second_insert_rolls_back_first_insert() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path();
    SqliteProfiles::open(data).unwrap();
    let db = data.join("profiles/profiles.sqlite3");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch("CREATE TRIGGER qa_abort_second BEFORE INSERT ON profiles WHEN (SELECT count(*) FROM profiles)>0 BEGIN SELECT RAISE(ABORT,'fixture failure'); END;").unwrap();
    let raw = batch();
    let token = preview_profile_metadata(data, &raw)
        .unwrap()
        .review_token
        .unwrap();
    assert!(matches!(
        apply_profile_metadata(data, &raw, &token, true),
        Err(ProviderError::Storage)
    ));
    assert!(
        SqliteProfiles::open_existing(data)
            .unwrap()
            .list(100, None)
            .unwrap()
            .is_empty()
    );
    conn.execute_batch("DROP TRIGGER qa_abort_second;").unwrap();
    assert_eq!(
        apply_profile_metadata(data, &raw, &token, true)
            .unwrap()
            .inserted
            .len(),
        2
    );
}
