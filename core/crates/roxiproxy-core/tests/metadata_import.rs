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

#[test]
fn reimport_batch_failure_preserves_all_original_rows() {
    use roxiproxy_core::providers::actions::{apply_metadata_reimport, preview_metadata_reimport};
    let root = tempfile::tempdir().unwrap();
    let data = root.path();
    SqliteProfiles::open(data).unwrap();
    let raw = batch();
    let token = preview_profile_metadata(data, &raw)
        .unwrap()
        .review_token
        .unwrap();
    apply_profile_metadata(data, &raw, &token, true).unwrap();
    let original = SqliteProfiles::open_existing(data)
        .unwrap()
        .list(100, None)
        .unwrap();
    let updates: Vec<_> = original
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut spec = p.spec.clone();
            spec.label = format!("QA renamed {i}");
            json!({"id":p.id.as_str(),"expected_revision":p.revision,"spec":spec})
        })
        .collect();
    let raw = serde_json::to_vec(&json!({"schema_version":1,"updates":updates})).unwrap();
    let token = preview_metadata_reimport(data, &raw).unwrap().review_token;
    let conn = rusqlite::Connection::open(data.join("profiles/profiles.sqlite3")).unwrap();
    conn.execute_batch("CREATE TRIGGER qa_abort_second_update BEFORE UPDATE ON profiles WHEN (SELECT count(*) FROM profiles WHERE revision=2)>0 BEGIN SELECT RAISE(ABORT,'fixture failure'); END;").unwrap();
    assert!(matches!(
        apply_metadata_reimport(data, &raw, &token, true),
        Err(ProviderError::Storage)
    ));
    assert_eq!(
        SqliteProfiles::open_existing(data)
            .unwrap()
            .list(100, None)
            .unwrap(),
        original
    );
    conn.execute_batch("DROP TRIGGER qa_abort_second_update;")
        .unwrap();
    assert_eq!(
        apply_metadata_reimport(data, &raw, &token, true)
            .unwrap()
            .updated
            .len(),
        2
    );
}

#[test]
fn reimport_refuses_duplicate_targets_and_stale_or_missing_ids() {
    use roxiproxy_core::providers::actions::{apply_metadata_reimport, preview_metadata_reimport};
    let root = tempfile::tempdir().unwrap();
    let data = root.path();
    SqliteProfiles::open(data).unwrap();
    let raw = batch();
    let token = preview_profile_metadata(data, &raw)
        .unwrap()
        .review_token
        .unwrap();
    apply_profile_metadata(data, &raw, &token, true).unwrap();
    let original = SqliteProfiles::open_existing(data)
        .unwrap()
        .list(100, None)
        .unwrap();
    let p = &original[0];
    let entry = json!({"id":p.id.as_str(),"expected_revision":1,"spec":p.spec});
    let duplicate =
        serde_json::to_vec(&json!({"schema_version":1,"updates":[entry,entry]})).unwrap();
    assert!(matches!(
        preview_metadata_reimport(data, &duplicate),
        Err(ProviderError::InvalidField("reimport_identity"))
    ));
    let mut stale = entry.clone();
    stale["expected_revision"] = json!(2);
    let raw = serde_json::to_vec(&json!({"schema_version":1,"updates":[stale]})).unwrap();
    assert!(matches!(
        preview_metadata_reimport(data, &raw),
        Err(ProviderError::Conflict)
    ));
    let mut missing = entry;
    missing["id"] = json!("0".repeat(32));
    let raw = serde_json::to_vec(&json!({"schema_version":1,"updates":[missing]})).unwrap();
    assert!(matches!(
        preview_metadata_reimport(data, &raw),
        Err(ProviderError::NotFound)
    ));
    let raw=serde_json::to_vec(&json!({"schema_version":1,"updates":[{"id":p.id.as_str(),"expected_revision":1,"spec":p.spec}]})).unwrap();
    let preview = preview_metadata_reimport(data, &raw).unwrap();
    assert!(!preview.rows[0].changed);
    let receipt = apply_metadata_reimport(data, &raw, &preview.review_token, true).unwrap();
    assert!(receipt.updated.is_empty());
    assert_eq!(receipt.unchanged, 1);
    assert_eq!(
        SqliteProfiles::open_existing(data)
            .unwrap()
            .list(100, None)
            .unwrap(),
        original
    );
}
