use roxiproxy_core::{
    paths::{AppPaths, XdgEnvironment},
    providers::{
        actions::{
            classify_and_redact_route_failure, evaluate_observability_report,
            initialize_routing_policy, inspect_routing_observability, set_whole_device_policy,
        },
        contracts::{CredentialChange, ProfileRepository},
        dto::SetWholeDevicePolicyInput,
        errors::ProviderError,
        models::{
            DnsPolicyMode, EngineId, ExactProbeEvidence, KillSwitchScopeKind, ProfileSpec,
            Protocol, RouteFailureCode, RouteFailureDomain, RouteObservabilityState, ScopeCounters,
            ScopeObservabilityInput, Security, TrafficCapabilities, Transport,
            classify_provider_error,
        },
        repositories::SqliteProfiles,
    },
};
use std::{collections::HashMap, fs, os::unix::fs::PermissionsExt};
use tempfile::TempDir;

fn setup_paths() -> (TempDir, AppPaths) {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let paths = AppPaths::from_environment(XdgEnvironment {
        home: Some(home),
        ..Default::default()
    })
    .unwrap();
    (dir, paths)
}

fn migrate_to_v10(store: &mut SqliteProfiles) {
    store.initialize_groups().unwrap();
    store.initialize_subscriptions().unwrap();
    store.initialize_subscription_history().unwrap();
    store.initialize_refresh_policy().unwrap();
    store.initialize_detached_references().unwrap();
    store.initialize_probe_history().unwrap();
    store.initialize_session_probe_history().unwrap();
    store.initialize_applications().unwrap();
    store.initialize_application_environment().unwrap();
}

fn sample_spec(label: &str, port: u16) -> ProfileSpec {
    ProfileSpec {
        label: label.into(),
        engine: EngineId::Native,
        protocol: Protocol::Socks5,
        host: "127.0.0.1".into(),
        port,
        transport: Transport::Tcp,
        security: Security::None,
    }
}

#[test]
fn observability_progression_configured_active_and_effectively_routed_guards() {
    let probe = ExactProbeEvidence {
        profile_id: "0123456789abcdef0123456789abcdef".into(),
        profile_revision: 1,
        destination: "203.0.113.10:443".into(),
        protocol: "tcp".into(),
        route_verified: true,
        response_success: true,
        latency_ms: 9,
        checked_at_ms: 1_700_000_000_000,
    };

    // LaunchGuard only (`launch_guard_only = true, runtime_kill_switch_enforced = false`)
    // is never misclassified as Active or EffectivelyRouted when runtime route is not active.
    let cfg = evaluate_observability_report(
        "app-a".into(),
        KillSwitchScopeKind::Application,
        Some(probe.profile_id.clone()),
        Some(1),
        &ScopeObservabilityInput {
            configured: true,
            active: false,
            revision_current: true,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: true,
            runtime_kill_switch_enforced: false,
            exact_probe: None,
            counters: None,
            reported_failure: None,
        },
    );
    assert_eq!(cfg.state, RouteObservabilityState::Configured);
    assert!(cfg.configured && !cfg.active && !cfg.effectively_routed);
    assert!(cfg.launch_guard_only && !cfg.runtime_kill_switch_enforced);
    assert!(!cfg.silent_direct_fallback);
    assert!(!cfg.execution_authorized && !cfg.host_network_mutated);

    // Active without exact-route probe stays Active (not EffectivelyRouted).
    let active = evaluate_observability_report(
        "app-a".into(),
        KillSwitchScopeKind::Application,
        Some(probe.profile_id.clone()),
        Some(1),
        &ScopeObservabilityInput {
            configured: true,
            active: true,
            revision_current: true,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: false,
            runtime_kill_switch_enforced: true,
            exact_probe: None,
            counters: Some(ScopeCounters {
                egress_packets: 10,
                egress_bytes: 640,
                dropped_packets: 0,
                dropped_bytes: 0,
                leak_packets: 0,
                scope_attributed: true,
            }),
            reported_failure: None,
        },
    );
    assert_eq!(active.state, RouteObservabilityState::Active);
    assert!(active.active && !active.effectively_routed);

    // Exact probe verified + zero counter delta -> DegradedUnverified (inconclusive).
    let zero_delta = evaluate_observability_report(
        "app-a".into(),
        KillSwitchScopeKind::Application,
        Some(probe.profile_id.clone()),
        Some(1),
        &ScopeObservabilityInput {
            configured: true,
            active: true,
            revision_current: true,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: false,
            runtime_kill_switch_enforced: true,
            exact_probe: Some(probe.clone()),
            counters: Some(ScopeCounters {
                egress_packets: 0,
                egress_bytes: 0,
                dropped_packets: 0,
                dropped_bytes: 0,
                leak_packets: 0,
                scope_attributed: true,
            }),
            reported_failure: None,
        },
    );
    assert_eq!(
        zero_delta.state,
        RouteObservabilityState::DegradedUnverified
    );
    assert_eq!(
        zero_delta.failure.as_ref().map(|f| f.code),
        Some(RouteFailureCode::RouteCounterZeroInconclusive)
    );

    // Whole-interface counter (`scope_attributed = false`) cannot certify EffectivelyRouted.
    let unattributed = evaluate_observability_report(
        "whole_device".into(),
        KillSwitchScopeKind::WholeDevice,
        Some(probe.profile_id.clone()),
        Some(1),
        &ScopeObservabilityInput {
            configured: true,
            active: true,
            revision_current: true,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: false,
            runtime_kill_switch_enforced: true,
            exact_probe: Some(probe.clone()),
            counters: Some(ScopeCounters {
                egress_packets: 500,
                egress_bytes: 40_000,
                dropped_packets: 0,
                dropped_bytes: 0,
                leak_packets: 0,
                scope_attributed: false,
            }),
            reported_failure: None,
        },
    );
    assert_eq!(
        unattributed.state,
        RouteObservabilityState::DegradedUnverified
    );

    // Verified exact-route probe + non-zero scope-attributed counters -> EffectivelyRouted.
    let eff = evaluate_observability_report(
        "app-a".into(),
        KillSwitchScopeKind::Application,
        Some(probe.profile_id.clone()),
        Some(1),
        &ScopeObservabilityInput {
            configured: true,
            active: true,
            revision_current: true,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: false,
            runtime_kill_switch_enforced: true,
            exact_probe: Some(probe.clone()),
            counters: Some(ScopeCounters {
                egress_packets: 8,
                egress_bytes: 640,
                dropped_packets: 0,
                dropped_bytes: 0,
                leak_packets: 0,
                scope_attributed: true,
            }),
            reported_failure: None,
        },
    );
    assert_eq!(eff.state, RouteObservabilityState::EffectivelyRouted);
    assert!(eff.configured && eff.active && eff.effectively_routed);
    assert!(eff.failure.is_none());

    // Any leak_packets > 0 fails closed cleanly.
    let leaked = evaluate_observability_report(
        "app-a".into(),
        KillSwitchScopeKind::Application,
        Some(probe.profile_id.clone()),
        Some(1),
        &ScopeObservabilityInput {
            configured: true,
            active: true,
            revision_current: true,
            kill_switch_engaged: false,
            crash_recovery_required: false,
            launch_guard_only: false,
            runtime_kill_switch_enforced: true,
            exact_probe: Some(probe),
            counters: Some(ScopeCounters {
                egress_packets: 8,
                egress_bytes: 640,
                dropped_packets: 0,
                dropped_bytes: 0,
                leak_packets: 2,
                scope_attributed: true,
            }),
            reported_failure: Some((
                RouteFailureDomain::DnsTls,
                RouteFailureCode::DnsLeakDetected,
                "dns leak observed on eth0".into(),
            )),
        },
    );
    assert_eq!(leaked.state, RouteObservabilityState::BlockedFailClosed);
    assert!(!leaked.active && !leaked.effectively_routed);
    assert!(!leaked.silent_direct_fallback);
    assert_eq!(
        leaked.failure.as_ref().map(|f| (f.domain, f.code)),
        Some((
            RouteFailureDomain::DnsTls,
            RouteFailureCode::DnsLeakDetected
        ))
    );
}

#[test]
fn failure_taxonomy_redaction_and_sqlite_observability_inspection() {
    let f_runtime = classify_and_redact_route_failure(
        RouteFailureDomain::Runtime,
        RouteFailureCode::RuntimeProcessCrashed,
        "child died; XDG_CONFIG_HOME=/tmp/a token=tok_secret_99",
    );
    assert_eq!(f_runtime.domain, RouteFailureDomain::Runtime);
    assert!(f_runtime.redacted);
    assert!(!f_runtime.summary.contains("tok_secret_99"));

    let f_auth = classify_and_redact_route_failure(
        RouteFailureDomain::Auth,
        RouteFailureCode::ProxyAuthRejected,
        "Authorization: Bearer abc_bearer_xyz on http://u:p@127.0.0.1:1080",
    );
    assert_eq!(f_auth.domain, RouteFailureDomain::Auth);
    assert!(f_auth.redacted);
    assert!(!f_auth.summary.contains("abc_bearer_xyz"));
    assert!(!f_auth.summary.contains("u:p"));

    let (d, c) = classify_provider_error(&ProviderError::ProxyRejected);
    assert_eq!(
        (d, c),
        (
            RouteFailureDomain::Proxy,
            RouteFailureCode::ProxyTunnelRejected
        )
    );
    let (d, c) = classify_provider_error(&ProviderError::TlsVerification);
    assert_eq!(
        (d, c),
        (
            RouteFailureDomain::DnsTls,
            RouteFailureCode::TlsVerificationFailed
        )
    );
    let (d, c) = classify_provider_error(&ProviderError::Conflict);
    assert_eq!(
        (d, c),
        (
            RouteFailureDomain::Route,
            RouteFailureCode::RouteStaleRevision
        )
    );

    let (_tmp, paths) = setup_paths();
    let mut store = SqliteProfiles::open(paths.data_dir()).unwrap();
    migrate_to_v10(&mut store);
    assert_eq!(initialize_routing_policy(&paths, true).unwrap(), 11);
    let profile = store.create(&sample_spec("WD-Obs", 1080), None).unwrap();
    drop(store);

    set_whole_device_policy(
        &paths,
        &SetWholeDevicePolicyInput {
            profile_id: profile.id.as_str().into(),
            profile_revision: profile.revision,
            expected_revision: 1,
            lan_bypass: true,
            allow_ipv6: true,
            allow_udp: false,
            allow_quic: false,
            dns_mode: DnsPolicyMode::ProviderOnly,
            consent: true,
        },
    )
    .unwrap();

    let mut caps = HashMap::new();
    caps.insert(profile.id.clone(), TrafficCapabilities::ALL);

    let snap = inspect_routing_observability(&paths, &["org.roxi.Sample".into()], &caps).unwrap();
    assert!(!snap.execution_authorized && !snap.host_network_mutated);
    assert_eq!(snap.scopes.len(), 2);
    for scope in &snap.scopes {
        assert_eq!(scope.state, RouteObservabilityState::Configured);
        assert!(scope.configured && !scope.active && !scope.effectively_routed);
        assert!(scope.launch_guard_only && !scope.runtime_kill_switch_enforced);
        assert!(!scope.silent_direct_fallback);
    }

    // Bump profile revision -> stale binding transitions to BlockedFailClosed / RouteStaleRevision.
    let mut store = SqliteProfiles::open(paths.data_dir()).unwrap();
    store
        .update(
            &profile.id,
            profile.revision,
            &sample_spec("WD-Obs-Updated", 1081),
            CredentialChange::Keep,
        )
        .unwrap();
    drop(store);

    let stale = inspect_routing_observability(&paths, &["org.roxi.Sample".into()], &caps).unwrap();
    for scope in &stale.scopes {
        assert_eq!(scope.state, RouteObservabilityState::BlockedFailClosed);
        assert!(!scope.active && !scope.effectively_routed && !scope.silent_direct_fallback);
        assert_eq!(
            scope.failure.as_ref().map(|f| (f.domain, f.code)),
            Some((
                RouteFailureDomain::Route,
                RouteFailureCode::RouteStaleRevision
            ))
        );
    }
}
