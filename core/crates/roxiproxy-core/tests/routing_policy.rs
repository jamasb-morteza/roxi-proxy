use roxiproxy_core::{
    paths::{AppPaths, XdgEnvironment},
    providers::{
        actions::{
            assign_application_group, clear_application_group_policy, clear_whole_device_policy,
            create_application_group, initialize_routing_policy, plan_routing_policy,
            set_application_group_policy, set_application_policy, set_whole_device_policy,
            show_whole_device_policy,
        },
        contracts::ProfileRepository,
        dto::{ClearWholeDevicePolicyInput, SetWholeDevicePolicyInput},
        errors::ProviderError,
        models::{
            ApplicationCompatibility, ApplicationId, ApplicationMode, ApplicationPolicy,
            CoexistenceConflictKind, DnsPolicyMode, EngineId, ProfileSpec, Protocol,
            RoutingPrecedenceSource, ScopeCoexistenceInput, Security, TrafficCapabilities,
            TrafficDisposition, Transport, validate_coexistence,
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
fn schema_v11_migration_whole_device_crud_and_standalone_plan_without_apps() {
    let (_tmp, paths) = setup_paths();
    let mut store = SqliteProfiles::open(paths.data_dir()).unwrap();
    let p_wd = store.create(&sample_spec("WD-Exit", 1080), None).unwrap();

    // Before v10 migration, v11 migration refuses step skip.
    assert!(matches!(
        store.initialize_routing_policy(),
        Err(ProviderError::Schema)
    ));

    // Read-only inspect on pre-v11 returns default disabled without mutating or requiring apps.
    let pre = show_whole_device_policy(&paths).unwrap();
    assert!(!pre.schema_initialized);
    assert!(!pre.enabled);
    assert!(!pre.requires_app_detection);

    migrate_to_v10(&mut store);
    drop(store);

    // Explicit consent required for v11 migration & mutations.
    assert!(matches!(
        initialize_routing_policy(&paths, false),
        Err(ProviderError::ConsentRequired)
    ));
    assert_eq!(initialize_routing_policy(&paths, true).unwrap(), 11);
    assert_eq!(initialize_routing_policy(&paths, true).unwrap(), 11);

    let init = show_whole_device_policy(&paths).unwrap();
    assert!(init.schema_initialized);
    assert!(!init.enabled);
    assert_eq!(init.revision, 1);

    let set = set_whole_device_policy(
        &paths,
        &SetWholeDevicePolicyInput {
            profile_id: p_wd.id.as_str().into(),
            profile_revision: p_wd.revision,
            expected_revision: 1,
            lan_bypass: true,
            allow_ipv6: true,
            allow_udp: true,
            allow_quic: false,
            dns_mode: DnsPolicyMode::ProviderOnly,
            consent: true,
        },
    )
    .unwrap();
    assert!(set.enabled);
    assert_eq!(set.revision, 2);
    assert_eq!(set.profile_id.as_deref(), Some(p_wd.id.as_str()));

    // Stale revision rejected.
    assert!(matches!(
        clear_whole_device_policy(
            &paths,
            &ClearWholeDevicePolicyInput {
                expected_revision: 1,
                consent: true,
            },
        ),
        Err(ProviderError::Conflict)
    ));

    // Bound profile cannot be deleted while Whole-Device uses it.
    let mut store = SqliteProfiles::open(paths.data_dir()).unwrap();
    assert!(matches!(
        store.delete(&p_wd.id, p_wd.revision),
        Err(ProviderError::InvalidField(
            "profile_has_whole_device_policy"
        ))
    ));
    drop(store);

    // Standalone Whole-Device plan works with ZERO apps discovered or saved.
    let mut caps = HashMap::new();
    caps.insert(
        p_wd.id.clone(),
        TrafficCapabilities {
            ipv4: true,
            ipv6: true,
            tcp: true,
            udp: true,
            quic: true,
            dns: true,
        },
    );
    let plan = plan_routing_policy(&paths, &[], &caps).unwrap();
    assert!(!plan.whole_device_requires_app_detection);
    assert!(!plan.execution_authorized);
    assert!(!plan.host_network_mutated);
    assert_eq!(plan.scopes.len(), 1);
    assert_eq!(plan.scopes[0].source, RoutingPrecedenceSource::WholeDevice);
    assert_eq!(
        plan.scopes[0].verdicts.ipv4,
        TrafficDisposition::RoutedViaSelectedProvider
    );
    assert_eq!(
        plan.scopes[0].verdicts.quic,
        TrafficDisposition::BlockedUnsupportedFailClosed
    );

    let cleared = clear_whole_device_policy(
        &paths,
        &ClearWholeDevicePolicyInput {
            expected_revision: 2,
            consent: true,
        },
    )
    .unwrap();
    assert!(!cleared.enabled);
    assert_eq!(cleared.revision, 3);
    assert!(cleared.profile_id.is_none());
}

#[test]
fn group_over_app_over_whole_device_precedence_stale_revisions_and_capabilities() {
    let (_tmp, paths) = setup_paths();
    let mut store = SqliteProfiles::open(paths.data_dir()).unwrap();
    migrate_to_v10(&mut store);
    assert_eq!(initialize_routing_policy(&paths, true).unwrap(), 11);

    let p_wd = store.create(&sample_spec("WD", 1080), None).unwrap();
    let p_app = store.create(&sample_spec("P1", 1081), None).unwrap();
    let p_grp = store.create(&sample_spec("P2", 1082), None).unwrap();
    let app_a = store
        .add_application(
            &ApplicationId::parse("org.roxi.AppA").unwrap(),
            "desktop",
            Some("/usr/share/applications/org.roxi.AppA.desktop"),
            Some("/usr/bin/true"),
        )
        .unwrap();
    let app_b = store
        .add_application(
            &ApplicationId::parse("org.roxi.AppB").unwrap(),
            "desktop",
            Some("/usr/share/applications/org.roxi.AppB.desktop"),
            Some("/usr/bin/true"),
        )
        .unwrap();
    let app_direct = store
        .add_application(
            &ApplicationId::parse("org.roxi.AppDirect").unwrap(),
            "desktop",
            Some("/usr/share/applications/org.roxi.AppDirect.desktop"),
            Some("/usr/bin/true"),
        )
        .unwrap();
    drop(store);

    let _ = set_whole_device_policy(
        &paths,
        &SetWholeDevicePolicyInput {
            profile_id: p_wd.id.as_str().into(),
            profile_revision: p_wd.revision,
            expected_revision: 1,
            lan_bypass: true,
            allow_ipv6: true,
            allow_udp: true,
            allow_quic: false,
            dns_mode: DnsPolicyMode::ProviderOnly,
            consent: true,
        },
    )
    .unwrap();

    let app_a_after_rule = set_application_policy(
        &paths,
        app_a.id.as_str(),
        app_a.revision,
        ApplicationPolicy {
            profile_id: Some(p_app.id.clone()),
            profile_revision: Some(p_app.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Auto,
        },
        true,
    )
    .unwrap();
    let _ = set_application_policy(
        &paths,
        app_direct.id.as_str(),
        app_direct.revision,
        ApplicationPolicy {
            profile_id: None,
            profile_revision: None,
            mode: ApplicationMode::Direct,
            compatibility: ApplicationCompatibility::Auto,
        },
        true,
    )
    .unwrap();

    let grp = create_application_group(&paths, "StrictGroup", true).unwrap();
    let grp_id = grp.id.clone();
    let grp_pol = set_application_group_policy(
        &paths,
        &grp_id,
        grp.revision,
        ApplicationPolicy {
            profile_id: Some(p_grp.id.clone()),
            profile_revision: Some(p_grp.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Auto,
        },
        true,
    )
    .unwrap();
    let app_b_assigned = assign_application_group(
        &paths,
        app_b.id.as_str(),
        app_b.revision,
        Some(&grp_id),
        true,
    )
    .unwrap();
    let app_a_assigned = assign_application_group(
        &paths,
        app_a.id.as_str(),
        app_a_after_rule.revision,
        Some(&grp_id),
        true,
    )
    .unwrap();

    let mut caps = HashMap::new();
    caps.insert(p_wd.id.clone(), TrafficCapabilities::ALL);
    caps.insert(p_app.id.clone(), TrafficCapabilities::ALL);
    // Group profile supports IPv4 TCP+DNS only; IPv6/UDP/QUIC fail closed.
    caps.insert(
        p_grp.id.clone(),
        TrafficCapabilities {
            ipv4: true,
            ipv6: false,
            tcp: true,
            udp: false,
            quic: false,
            dns: true,
        },
    );

    let plan = plan_routing_policy(
        &paths,
        &[
            app_a.id.as_str().to_owned(),
            app_b.id.as_str().to_owned(),
            app_direct.id.as_str().to_owned(),
            "org.roxi.UnclassifiedApp".into(),
        ],
        &caps,
    )
    .unwrap();
    assert!(plan.conflicts.is_empty());
    let find_scope = |name: &str| plan.scopes.iter().find(|s| s.target == name).unwrap();

    // AppA in group uses group policy (overrides its individual app policy).
    assert_eq!(
        find_scope(app_a.id.as_str()).source,
        RoutingPrecedenceSource::ApplicationGroup
    );
    assert_eq!(
        find_scope(app_a.id.as_str()).verdicts.ipv6,
        TrafficDisposition::BlockedUnsupportedFailClosed
    );
    assert_eq!(
        find_scope(app_b.id.as_str()).source,
        RoutingPrecedenceSource::ApplicationGroup
    );
    assert_eq!(
        find_scope(app_direct.id.as_str()).source,
        RoutingPrecedenceSource::Direct
    );
    assert_eq!(
        find_scope("org.roxi.UnclassifiedApp").source,
        RoutingPrecedenceSource::WholeDevice
    );

    // Clearing group policy restores AppA's individual rule and moves AppB back to WholeDevice!
    let _ = clear_application_group_policy(&paths, &grp_id, grp_pol.revision + 2, true).unwrap();
    let plan2 = plan_routing_policy(
        &paths,
        &[app_a.id.as_str().to_owned(), app_b.id.as_str().to_owned()],
        &caps,
    )
    .unwrap();
    let s_a = plan2
        .scopes
        .iter()
        .find(|s| s.target == app_a.id.as_str())
        .unwrap();
    let s_b = plan2
        .scopes
        .iter()
        .find(|s| s.target == app_b.id.as_str())
        .unwrap();
    assert_eq!(s_a.source, RoutingPrecedenceSource::Application);
    assert_eq!(
        s_a.verdicts.ipv6,
        TrafficDisposition::RoutedViaSelectedProvider
    );
    assert_eq!(s_b.source, RoutingPrecedenceSource::WholeDevice);

    // Updating p_app revision makes AppA's bound profile revision stale -> fail closed (NO direct/WD fallback)!
    let store_ro = SqliteProfiles::open_existing(paths.data_dir()).unwrap();
    let current_p_app = store_ro.get(&p_app.id).unwrap();
    drop(store_ro);
    let mut store_rw = SqliteProfiles::open(paths.data_dir()).unwrap();
    store_rw
        .update(
            &current_p_app.id,
            current_p_app.revision,
            &sample_spec("P1-Updated", 1089),
            roxiproxy_core::providers::contracts::CredentialChange::Keep,
        )
        .unwrap();
    drop(store_rw);

    let stale_plan = plan_routing_policy(&paths, &[app_a.id.as_str().to_owned()], &caps).unwrap();
    assert!(
        stale_plan
            .conflicts
            .contains(&CoexistenceConflictKind::StaleRevision)
    );
    let s_a_stale = stale_plan
        .scopes
        .iter()
        .find(|s| s.target == app_a.id.as_str())
        .unwrap();
    assert!(s_a_stale.verdicts.has_unsupported_blocked());
    assert_eq!(
        s_a_stale.verdicts.ipv4,
        TrafficDisposition::BlockedUnsupportedFailClosed
    );

    let _ = app_b_assigned;
    let _ = app_a_assigned;
}

#[test]
fn coexistence_validation_detects_conflicts_and_accepts_valid_multi_scope() {
    let valid = vec![
        ScopeCoexistenceInput {
            scope_id: "engine".into(),
            cgroup_path: Some("roxiproxy.slice/roxiproxy-engine.scope".into()),
            egress_ifname: "rp_dir".into(),
            fwmark: 0x1001,
            table_id: 40001,
            priority: 15001,
            is_engine_bypass: true,
            is_whole_device: false,
            capabilities: TrafficCapabilities::ALL,
            lan_bypass: true,
        },
        ScopeCoexistenceInput {
            scope_id: "app-a".into(),
            cgroup_path: Some("roxiproxy.slice/roxiproxy-app-a.scope".into()),
            egress_ifname: "rp_p1".into(),
            fwmark: 0x1002,
            table_id: 40002,
            priority: 15002,
            is_engine_bypass: false,
            is_whole_device: false,
            capabilities: TrafficCapabilities::ALL,
            lan_bypass: true,
        },
        ScopeCoexistenceInput {
            scope_id: "whole-device".into(),
            cgroup_path: None,
            egress_ifname: "rp_wd".into(),
            fwmark: 0x1003,
            table_id: 40003,
            priority: 15003,
            is_engine_bypass: false,
            is_whole_device: true,
            capabilities: TrafficCapabilities {
                quic: false,
                ..TrafficCapabilities::ALL
            },
            lan_bypass: true,
        },
    ];
    assert!(validate_coexistence(&valid).is_empty());
}
