#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    actions::record_native_probe_result,
    contracts::{CredentialChange, ProfileRepository},
    dto::{NativeProbeReport, ProbeFreshness},
    errors::ProviderError,
    models::{Destination, EngineId, ProfileSpec, Protocol, Security, Transport},
    repositories::SqliteProfiles,
};
use std::time::Duration;

fn store(data: &std::path::Path) -> SqliteProfiles {
    let mut repo = SqliteProfiles::open(data).unwrap();
    repo.initialize_groups().unwrap();
    repo.initialize_subscriptions().unwrap();
    repo.initialize_subscription_history().unwrap();
    repo.initialize_refresh_policy().unwrap();
    repo.initialize_detached_references().unwrap();
    repo.initialize_probe_history().unwrap();
    repo
}
fn spec() -> ProfileSpec {
    ProfileSpec {
        label: "QA".into(),
        engine: EngineId::Native,
        protocol: Protocol::Socks5,
        host: "fixture.invalid".into(),
        port: 1080,
        transport: Transport::Tcp,
        security: Security::None,
    }
}
#[test]
fn recorded_observations_are_scoped_retained_and_revision_fenced() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path();
    let mut repo = store(data);
    let profile = repo.create(&spec(), None).unwrap();
    let target = Destination::new("one.fixture.invalid", 443).unwrap();
    let other = Destination::new("two.fixture.invalid", 443).unwrap();
    let initial = repo
        .probe_history(&profile.id, 1, &target, 5, None)
        .unwrap();
    assert_eq!(initial.freshness, ProbeFreshness::Unchecked);
    // Constructed observations test repository semantics, not network readiness.
    let mut report = NativeProbeReport {
        profile_id: profile.id.as_str().into(),
        revision: 1,
        protocol: Protocol::Socks5,
        destination: target.authority(),
        status: 204,
        latency_ms: 17,
        checked_at_ms: 0,
        route_verified: true,
        response_success: true,
    };
    assert!(matches!(
        record_native_probe_result(
            data,
            &profile,
            &other,
            Duration::from_millis(20),
            &Ok(report)
        ),
        Err(ProviderError::InvalidField("probe_observation"))
    ));
    report = NativeProbeReport {
        profile_id: profile.id.as_str().into(),
        revision: 1,
        protocol: Protocol::Socks5,
        destination: target.authority(),
        status: 204,
        latency_ms: 17,
        checked_at_ms: 0,
        route_verified: true,
        response_success: true,
    };
    record_native_probe_result(
        data,
        &profile,
        &target,
        Duration::from_millis(20),
        &Ok(report),
    )
    .unwrap();
    let h = repo
        .probe_history(&profile.id, 1, &target, 5, None)
        .unwrap();
    assert_eq!(h.freshness, ProbeFreshness::RecentSuccess);
    assert_eq!(h.latest.unwrap().latency_ms, Some(17));
    assert!(!h.route_authorized);
    assert_eq!(
        repo.probe_history(&profile.id, 1, &other, 5, None)
            .unwrap()
            .freshness,
        ProbeFreshness::Unchecked
    );
    for _ in 0..65 {
        record_native_probe_result(
            data,
            &profile,
            &target,
            Duration::from_millis(22),
            &Err(ProviderError::ProxyConnect),
        )
        .unwrap();
    }
    let h = repo
        .probe_history(&profile.id, 1, &target, 50, None)
        .unwrap();
    assert_eq!(h.freshness, ProbeFreshness::RecentFailure);
    assert_eq!(
        h.latest.as_ref().unwrap().error_code.as_deref(),
        Some("PROXY_CONNECT_FAILED")
    );
    assert_eq!(h.latest.as_ref().unwrap().latency_ms, None);
    let older = repo
        .probe_history(&profile.id, 1, &target, 50, h.next_before)
        .unwrap();
    assert_eq!(h.attempts.len() + older.attempts.len(), 64);
    assert_eq!(h.latest, older.latest);
    assert_eq!(h.metrics, older.metrics);
    assert_eq!(h.metrics.samples, 64);
    assert_eq!(h.metrics.consecutive_failures, 64);
    assert_eq!(h.metrics.success_rate_percent, Some(0.0));
    assert!(h.metrics.failure_streak_may_be_longer);
    let mut edited = spec();
    edited.label = "Edited".into();
    let p = repo
        .update(&profile.id, 1, &edited, CredentialChange::Keep)
        .unwrap();
    assert_eq!(p.revision, 2);
    assert_eq!(
        repo.probe_history(&profile.id, 1, &target, 5, None)
            .unwrap()
            .freshness,
        ProbeFreshness::StaleRevision
    );
    assert_eq!(
        repo.probe_history(&profile.id, 2, &target, 5, None)
            .unwrap()
            .freshness,
        ProbeFreshness::Unchecked
    );
    assert!(matches!(
        record_native_probe_result(
            data,
            &profile,
            &target,
            Duration::from_millis(5),
            &Err(ProviderError::ProxyConnect)
        ),
        Err(ProviderError::Conflict)
    ));
    repo.delete(&p.id, 2).unwrap();
    assert_eq!(
        rusqlite::Connection::open(data.join("profiles/profiles.sqlite3"))
            .unwrap()
            .query_row("SELECT count(*) FROM native_probe_history", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn session_history_has_separate_retention_and_revision_guards() {
    use roxiproxy_core::providers::{
        actions::record_session_probe_result, models::SessionProbeScope,
    };
    let root = tempfile::tempdir().unwrap();
    let data = root.path();
    let mut repo = store(data);
    let p = repo.create(&spec(), None).unwrap();
    let target = Destination::new("one.fixture.invalid", 443).unwrap();
    let scope = SessionProbeScope::new(
        p.id.clone(),
        1,
        &"a".repeat(32),
        &"b".repeat(32),
        target.clone(),
    )
    .unwrap();
    let generation = "c".repeat(32);
    let db = data.join("profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    record_session_probe_result(
        data,
        &p,
        &scope,
        &generation,
        Duration::from_millis(1),
        &Err(ProviderError::ProxyConnect),
    )
    .unwrap();
    assert_eq!(std::fs::read(&db).unwrap(), before);
    assert!(matches!(
        repo.session_probe_history(&scope, 10, None),
        Err(ProviderError::Schema)
    ));
    repo.initialize_session_probe_history().unwrap();
    repo.initialize_session_probe_history().unwrap();
    assert_eq!(repo.initialize_groups().unwrap(), 8);
    assert_eq!(repo.initialize_subscriptions().unwrap(), 8);
    assert_eq!(repo.initialize_subscription_history().unwrap(), 8);
    assert_eq!(repo.initialize_refresh_policy().unwrap(), 8);
    assert_eq!(repo.initialize_detached_references().unwrap(), 8);
    assert_eq!(repo.initialize_probe_history().unwrap(), 8);
    record_native_probe_result(
        data,
        &p,
        &target,
        Duration::from_millis(1),
        &Err(ProviderError::ProxyConnect),
    )
    .unwrap();
    for _ in 0..65 {
        record_session_probe_result(
            data,
            &p,
            &scope,
            &generation,
            Duration::from_millis(1),
            &Err(ProviderError::ProxyConnect),
        )
        .unwrap();
    }
    let h = repo.session_probe_history(&scope, 50, None).unwrap();
    let old = repo
        .session_probe_history(&scope, 50, h.next_before)
        .unwrap();
    assert_eq!(h.attempts.len() + old.attempts.len(), 64);
    assert_eq!(h.metrics, old.metrics);
    assert_eq!(h.metrics.failures, 64);
    assert_eq!(
        repo.probe_history(&p.id, 1, &target, 10, None)
            .unwrap()
            .attempts
            .len(),
        1
    );
    let mut other = scope.clone();
    other.destination = Destination::new("other.fixture.invalid", 443).unwrap();
    assert!(
        repo.session_probe_history(&other, 10, None)
            .unwrap()
            .attempts
            .is_empty()
    );
    let mut changed = p.spec.clone();
    changed.label = "Changed".into();
    let updated = repo
        .update(&p.id, 1, &changed, CredentialChange::Keep)
        .unwrap();
    assert!(matches!(
        record_session_probe_result(
            data,
            &p,
            &scope,
            &generation,
            Duration::from_millis(1),
            &Err(ProviderError::ProxyConnect)
        ),
        Err(ProviderError::Conflict)
    ));
    assert_eq!(
        repo.session_probe_history(&scope, 10, None)
            .unwrap()
            .current_revision,
        2
    );
    repo.delete(&updated.id, 2).unwrap();
    let conn = rusqlite::Connection::open(db).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM native_session_probe_history",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn session_history_migration_collision_is_atomic() {
    let root = tempfile::tempdir().unwrap();
    let mut repo = store(root.path());
    let db = root.path().join("profiles/profiles.sqlite3");
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.execute_batch("CREATE TABLE native_session_probe_history(marker TEXT); INSERT INTO native_session_probe_history VALUES('keep');").unwrap();
    assert!(repo.initialize_session_probe_history().is_err());
    assert_eq!(
        conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        7
    );
    assert_eq!(
        conn.query_row("SELECT marker FROM native_session_probe_history", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "keep"
    );
}
