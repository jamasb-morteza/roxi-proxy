#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    actions::{apply_subscription_refresh, preview_subscription_refresh},
    contracts::{GroupRepository, ProfileRepository, SubscriptionRepository},
    dto::RefreshState,
    errors::ProviderError,
    models::{EngineId, ProfileSpec, Protocol, Security, SubscriptionReference, Transport},
    repositories::SqliteProfiles,
};
use serde_json::{Value, json};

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
fn batch(id: &str, revision: u64, items: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({"schema_version":1,"subscription_id":id,"expected_revision":revision,"items":items})).unwrap()
}
fn item(key: &str, revision: Option<u64>, spec: ProfileSpec) -> Value {
    json!({"source_key":key,"expected_profile_revision":revision,"spec":spec})
}
fn store(data: &std::path::Path) -> SqliteProfiles {
    let mut repo = SqliteProfiles::open(data).unwrap();
    repo.initialize_groups().unwrap();
    repo.initialize_subscriptions().unwrap();
    repo
}

#[test]
fn refresh_updates_stable_ids_and_detaches_without_deleting() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let mut repo = store(data);
    let a = repo.create(&spec("A"), None).unwrap();
    let b = repo.create(&spec("B"), None).unwrap();
    let g = repo.create_group("Group").unwrap();
    let g = repo
        .replace_members(&g.id, 1, &[a.id.clone(), b.id.clone()])
        .unwrap();
    let s = repo.create_subscription("QA").unwrap();
    let s = repo
        .replace_subscription_references(
            &s.id,
            1,
            &[
                SubscriptionReference {
                    source_key: "a".into(),
                    profile_id: a.id.clone(),
                },
                SubscriptionReference {
                    source_key: "b".into(),
                    profile_id: b.id.clone(),
                },
            ],
        )
        .unwrap();
    let raw = batch(
        s.id.as_str(),
        2,
        vec![
            item("a", Some(1), spec("Updated A")),
            item("c", None, spec("C")),
        ],
    );
    let db = data.join("profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    assert_eq!(
        preview.rows.iter().map(|r| r.state).collect::<Vec<_>>(),
        [
            RefreshState::Updated,
            RefreshState::Added,
            RefreshState::Detached
        ]
    );
    assert!(!preview.writes_performed && !preview.runtime_ready);
    assert_eq!(std::fs::read(&db).unwrap(), before);
    assert!(matches!(
        apply_subscription_refresh(data, &raw, &preview.review_token, false),
        Err(ProviderError::ConsentRequired)
    ));
    let receipt = apply_subscription_refresh(data, &raw, &preview.review_token, true).unwrap();
    assert_eq!(receipt.revision, 3);
    assert_eq!(receipt.rows[0].profile_id.as_deref(), Some(a.id.as_str()));
    assert_eq!(receipt.rows[0].profile_revision, Some(2));
    assert_eq!(receipt.rows[2].profile_id.as_deref(), Some(b.id.as_str()));
    assert_eq!(repo.get_group(&g.id).unwrap(), g);
    assert_eq!(repo.get(&b.id).unwrap(), b);
    assert_eq!(repo.get(&a.id).unwrap().spec, spec("Updated A"));
    assert_eq!(repo.get_subscription(&s.id).unwrap().references.len(), 2);
    assert_eq!(repo.list(100, None).unwrap().len(), 3);
    assert!(matches!(
        apply_subscription_refresh(data, &raw, &preview.review_token, true),
        Err(ProviderError::Conflict)
    ));
    let raw = batch(
        s.id.as_str(),
        3,
        vec![
            item("a", Some(2), spec("Updated A")),
            item("c", Some(1), spec("C")),
        ],
    );
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    let before = std::fs::read(&db).unwrap();
    assert_eq!(
        apply_subscription_refresh(data, &raw, &preview.review_token, true)
            .unwrap()
            .revision,
        3
    );
    assert_eq!(std::fs::read(&db).unwrap(), before);
}

#[test]
fn refresh_refuses_shared_mutation_stale_revision_and_duplicate_key() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let mut repo = store(data);
    let p = repo.create(&spec("A"), None).unwrap();
    let s = repo.create_subscription("Source").unwrap();
    let r = SubscriptionReference {
        source_key: "a".into(),
        profile_id: p.id.clone(),
    };
    let s = repo
        .replace_subscription_references(&s.id, 1, std::slice::from_ref(&r))
        .unwrap();
    let raw = batch(s.id.as_str(), 2, vec![item("a", Some(1), spec("Changed"))]);
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    let other = repo.create_subscription("Other").unwrap();
    repo.replace_subscription_references(&other.id, 1, &[r])
        .unwrap();
    assert!(matches!(
        apply_subscription_refresh(data, &raw, &preview.review_token, true),
        Err(ProviderError::Conflict)
    ));
    assert!(matches!(
        preview_subscription_refresh(data, &raw),
        Err(ProviderError::InvalidField("refresh_profile_dependency"))
    ));
    let stale = batch(s.id.as_str(), 2, vec![item("a", Some(2), spec("A"))]);
    assert!(matches!(
        preview_subscription_refresh(data, &stale),
        Err(ProviderError::Conflict)
    ));
    let duplicate = batch(
        s.id.as_str(),
        2,
        vec![item("a", Some(1), spec("A")), item("a", Some(1), spec("A"))],
    );
    assert!(matches!(
        preview_subscription_refresh(data, &duplicate),
        Err(ProviderError::InvalidField("refresh_item"))
    ));
    assert_eq!(repo.get(&p.id).unwrap(), p);
    assert_eq!(repo.get_subscription(&s.id).unwrap(), s);
}
#[test]
fn refresh_rolls_back_insert_and_update_if_reference_write_fails() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let mut repo = store(data);
    let p = repo.create(&spec("A"), None).unwrap();
    let s = repo.create_subscription("Source").unwrap();
    let s = repo
        .replace_subscription_references(
            &s.id,
            1,
            &[SubscriptionReference {
                source_key: "a".into(),
                profile_id: p.id.clone(),
            }],
        )
        .unwrap();
    let raw = batch(
        s.id.as_str(),
        2,
        vec![
            item("a", Some(1), spec("Changed")),
            item("b", None, spec("B")),
        ],
    );
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    let conn = rusqlite::Connection::open(data.join("profiles/profiles.sqlite3")).unwrap();
    conn.execute_batch("CREATE TRIGGER qa_abort_reference BEFORE INSERT ON subscription_references WHEN NEW.source_key='b' BEGIN SELECT RAISE(ABORT,'fixture failure'); END;").unwrap();
    assert!(matches!(
        apply_subscription_refresh(data, &raw, &preview.review_token, true),
        Err(ProviderError::Storage)
    ));
    assert_eq!(repo.get(&p.id).unwrap(), p);
    assert_eq!(repo.list(100, None).unwrap().len(), 1);
    assert_eq!(repo.get_subscription(&s.id).unwrap(), s);
}
#[test]
fn simultaneous_refresh_commits_once() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let mut repo = store(data);
    let s = repo.create_subscription("Source").unwrap();
    let raw = batch(s.id.as_str(), 1, vec![item("a", None, spec("A"))]);
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let run = || {
            barrier.wait();
            apply_subscription_refresh(data, &raw, &preview.review_token, true)
        };
        let a = scope.spawn(run);
        let b = scope.spawn(run);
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
    assert_eq!(repo.list(100, None).unwrap().len(), 1);
}

#[test]
fn refresh_history_is_opt_in_atomic_and_read_only_paginated() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let mut repo = store(data);
    let s = repo.create_subscription("QA").unwrap();
    assert!(matches!(
        repo.subscription_history(&s.id, 10, None),
        Err(ProviderError::Schema)
    ));
    repo.initialize_subscription_history().unwrap();
    assert_eq!(repo.initialize_subscriptions().unwrap(), 4);
    assert_eq!(repo.initialize_groups().unwrap(), 4);
    repo.initialize_subscription_history().unwrap();
    let raw = batch(s.id.as_str(), 1, vec![item("a", None, spec("A"))]);
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    assert!(
        repo.subscription_history(&s.id, 10, None)
            .unwrap()
            .attempts
            .is_empty()
    );
    assert!(matches!(
        apply_subscription_refresh(data, &raw, &preview.review_token, false),
        Err(ProviderError::ConsentRequired)
    ));
    assert!(
        repo.subscription_history(&s.id, 10, None)
            .unwrap()
            .attempts
            .is_empty()
    );
    apply_subscription_refresh(data, &raw, &preview.review_token, true).unwrap();
    assert!(matches!(
        apply_subscription_refresh(data, &raw, &preview.review_token, true),
        Err(ProviderError::Conflict)
    ));
    let db = data.join("profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    let reader = SqliteProfiles::open_existing(data).unwrap();
    let h = reader.subscription_history(&s.id, 1, None).unwrap();
    assert_eq!(h.attempts.len(), 1);
    assert_eq!(
        h.attempts[0].error_code.as_deref(),
        Some("PROFILE_CONFLICT")
    );
    assert_eq!(h.attempts[0].committed_revision, None);
    assert_eq!(h.last_failure_at_ms, Some(h.attempts[0].completed_at_ms));
    let older = reader
        .subscription_history(&s.id, 1, h.next_before.map(|x| x as u64))
        .unwrap();
    assert_eq!(older.attempts[0].added, 1);
    assert_eq!(older.attempts[0].committed_revision, Some(2));
    assert_eq!(
        older.last_success_at_ms,
        Some(older.attempts[0].completed_at_ms)
    );
    assert!(older.next_before.is_none());
    assert_eq!(std::fs::read(&db).unwrap(), before);
    repo.delete_subscription(&s.id, 2).unwrap();
    assert_eq!(
        rusqlite::Connection::open(db)
            .unwrap()
            .query_row(
                "SELECT count(*) FROM subscription_refresh_history",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

#[test]
fn history_failure_rolls_back_successful_refresh_mutations() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let mut repo = store(data);
    repo.initialize_subscription_history().unwrap();
    let s = repo.create_subscription("QA").unwrap();
    let raw = batch(s.id.as_str(), 1, vec![item("a", None, spec("A"))]);
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    let conn = rusqlite::Connection::open(data.join("profiles/profiles.sqlite3")).unwrap();
    conn.execute_batch("CREATE TRIGGER qa_abort_success_history BEFORE INSERT ON subscription_refresh_history WHEN NEW.error_code IS NULL BEGIN SELECT RAISE(ABORT,'fixture failure'); END;").unwrap();
    assert!(matches!(
        apply_subscription_refresh(data, &raw, &preview.review_token, true),
        Err(ProviderError::Storage)
    ));
    assert_eq!(repo.get_subscription(&s.id).unwrap(), s);
    assert!(repo.list(100, None).unwrap().is_empty());
    let h = repo.subscription_history(&s.id, 10, None).unwrap();
    assert_eq!(h.attempts.len(), 1);
    assert_eq!(
        h.attempts[0].error_code.as_deref(),
        Some("PROVIDER_STORAGE_ERROR")
    );
    assert!(h.last_success_at_ms.is_none());
    conn.execute_batch("DROP TRIGGER qa_abort_success_history;")
        .unwrap();
    apply_subscription_refresh(data, &raw, &preview.review_token, true).unwrap();
    assert_eq!(
        repo.subscription_history(&s.id, 10, None)
            .unwrap()
            .attempts
            .len(),
        2
    );
}

#[test]
fn history_retention_preserves_last_failure_across_successes() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let mut repo = store(data);
    repo.initialize_subscription_history().unwrap();
    let s = repo.create_subscription("QA").unwrap();
    let raw = batch(s.id.as_str(), 1, vec![]);
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    assert!(matches!(
        apply_subscription_refresh(data, &raw, &"0".repeat(64), true),
        Err(ProviderError::Conflict)
    ));
    let first = repo
        .subscription_history(&s.id, 10, None)
        .unwrap()
        .last_failure_at_ms
        .unwrap();
    for _ in 0..65 {
        assert_eq!(
            apply_subscription_refresh(data, &raw, &preview.review_token, true)
                .unwrap()
                .revision,
            1
        );
    }
    let h = repo.subscription_history(&s.id, 50, None).unwrap();
    let older = repo
        .subscription_history(&s.id, 50, h.next_before.map(|x| x as u64))
        .unwrap();
    assert_eq!(h.attempts.len() + older.attempts.len(), 65);
    assert_eq!(h.last_failure_at_ms, Some(first));
    assert!(h.last_success_at_ms.is_some());
    assert_eq!(
        older.attempts.last().unwrap().error_code.as_deref(),
        Some("PROFILE_CONFLICT")
    );
    assert_eq!(repo.get_subscription(&s.id).unwrap(), s);
}

#[test]
fn history_migration_collision_preserves_v3() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let mut repo = store(data);
    let conn = rusqlite::Connection::open(data.join("profiles/profiles.sqlite3")).unwrap();
    conn.execute_batch("CREATE TABLE subscription_refresh_history(marker TEXT); INSERT INTO subscription_refresh_history VALUES('keep');").unwrap();
    assert!(repo.initialize_subscription_history().is_err());
    assert_eq!(
        conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
    assert_eq!(
        conn.query_row("SELECT marker FROM subscription_refresh_history", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "keep"
    );
}

#[test]
fn historical_reference_reattaches_exact_existing_profile_without_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let mut repo = store(data);
    repo.initialize_subscription_history().unwrap();
    repo.initialize_refresh_policy().unwrap();
    repo.initialize_detached_references().unwrap();
    assert_eq!(repo.initialize_refresh_policy().unwrap(), 6);
    let p = repo.create(&spec("QA"), None).unwrap();
    let g = repo.create_group("Group").unwrap();
    let g = repo
        .replace_members(&g.id, 1, std::slice::from_ref(&p.id))
        .unwrap();
    let s = repo.create_subscription("Source").unwrap();
    let s = repo
        .replace_subscription_references(
            &s.id,
            1,
            &[SubscriptionReference {
                source_key: "a".into(),
                profile_id: p.id.clone(),
            }],
        )
        .unwrap();
    let raw = batch(s.id.as_str(), 2, vec![]);
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    apply_subscription_refresh(data, &raw, &preview.review_token, true).unwrap();
    let detached = repo.detached_references(&s.id, 10, None).unwrap();
    assert_eq!(detached.references[0].profile_id, p.id.as_str());
    assert_eq!(detached.references[0].profile_revision, 1);
    let wrong = batch(s.id.as_str(), 3, vec![item("a", None, spec("QA"))]);
    assert!(matches!(
        preview_subscription_refresh(data, &wrong),
        Err(ProviderError::Conflict)
    ));
    let changed = batch(
        s.id.as_str(),
        3,
        vec![item("a", Some(1), spec("Different"))],
    );
    assert!(matches!(
        preview_subscription_refresh(data, &changed),
        Err(ProviderError::InvalidField(
            "reattach_requires_exact_metadata"
        ))
    ));
    let raw = batch(s.id.as_str(), 3, vec![item("a", Some(1), spec("QA"))]);
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    assert_eq!(preview.rows[0].state, RefreshState::Reattached);
    let receipt = apply_subscription_refresh(data, &raw, &preview.review_token, true).unwrap();
    assert_eq!(receipt.rows[0].state, RefreshState::Reattached);
    assert_eq!(receipt.rows[0].profile_id.as_deref(), Some(p.id.as_str()));
    assert_eq!(receipt.revision, 4);
    assert_eq!(repo.get(&p.id).unwrap(), p);
    assert_eq!(repo.get_group(&g.id).unwrap(), g);
    assert_eq!(repo.list(100, None).unwrap().len(), 1);
    assert!(
        repo.detached_references(&s.id, 10, None)
            .unwrap()
            .references
            .is_empty()
    );
    assert_eq!(
        repo.subscription_history(&s.id, 10, None).unwrap().attempts[0].added,
        1
    );
}

#[test]
fn explicitly_deleted_profile_does_not_resurrect_historical_identity() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let mut repo = store(data);
    repo.initialize_subscription_history().unwrap();
    repo.initialize_refresh_policy().unwrap();
    repo.initialize_detached_references().unwrap();
    let p = repo.create(&spec("QA"), None).unwrap();
    let s = repo.create_subscription("Source").unwrap();
    let s = repo
        .replace_subscription_references(
            &s.id,
            1,
            &[SubscriptionReference {
                source_key: "a".into(),
                profile_id: p.id.clone(),
            }],
        )
        .unwrap();
    let raw = batch(s.id.as_str(), 2, vec![]);
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    apply_subscription_refresh(data, &raw, &preview.review_token, true).unwrap();
    let raw = batch(s.id.as_str(), 3, vec![item("a", Some(1), spec("QA"))]);
    let reviewed = preview_subscription_refresh(data, &raw).unwrap();
    repo.delete(&p.id, 1).unwrap();
    assert!(
        repo.detached_references(&s.id, 10, None)
            .unwrap()
            .references
            .is_empty()
    );
    assert!(matches!(
        apply_subscription_refresh(data, &raw, &reviewed.review_token, true),
        Err(ProviderError::Conflict)
    ));
    let raw = batch(s.id.as_str(), 3, vec![item("a", None, spec("QA"))]);
    let preview = preview_subscription_refresh(data, &raw).unwrap();
    assert_eq!(preview.rows[0].state, RefreshState::Added);
    let receipt = apply_subscription_refresh(data, &raw, &preview.review_token, true).unwrap();
    assert_ne!(receipt.rows[0].profile_id.as_deref(), Some(p.id.as_str()));
}
