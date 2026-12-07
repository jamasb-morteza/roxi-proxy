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
