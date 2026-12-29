use roxiproxy_core::{
    paths::{AppPaths, XdgEnvironment},
    providers::{
        actions::{
            add_route_rule, add_route_rules_batch, assign_application_group,
            create_application_group, evaluate_route_query, initialize_route_rules,
            initialize_routing_policy, inspect_route_rules, remove_route_rule,
            set_application_group_policy, set_application_policy, set_whole_device_policy,
            show_whole_device_policy, update_route_rule_settings,
        },
        contracts::{CredentialChange, ProfileRepository},
        dto::{
            AddRouteRuleInput, EvaluateRouteQueryInput, RemoveRouteRuleInput,
            SetWholeDevicePolicyInput, UpdateRouteRuleSettingsInput,
        },
        errors::ProviderError,
        models::{
            ApplicationCompatibility, ApplicationId, ApplicationMode, ApplicationPolicy,
            CountryRuleBundle, DnsDecisionTarget, DnsPolicyMode, DnsRuleStrategy, EngineId,
            MAX_ROUTE_RULES, ProfileSpec, Protocol, RouteDecisionTarget, RouteDecisionTier,
            RouteMatcher, RouteRule, RouteRuleAction, RouteRuleConflictKind, RouteRuleMode,
            RouteRuleScope, Security, TrafficCapabilities, Transport, parse_route_matcher,
        },
        repositories::SqliteProfiles,
    },
};
use std::{
    collections::HashMap,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::PermissionsExt,
};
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
fn schema_v12_sequential_migration_consent_and_v11_compatibility() {
    let (_tmp, paths) = setup_paths();
    let mut store = SqliteProfiles::open(paths.data_dir()).unwrap();
    let profile = store.create(&sample_spec("Exit-A", 1080), None).unwrap();

    // Pre-v12 read-only inspection returns defaults without migrating.
    let pre = inspect_route_rules(&paths).unwrap();
    assert!(!pre.settings.schema_initialized);
    assert!(pre.rules.is_empty());

    // Step-skip from v1 -> v12 rejected.
    assert!(matches!(
        store.initialize_route_rules(),
        Err(ProviderError::Schema)
    ));

    migrate_to_v10(&mut store);
    // Step-skip from v10 -> v12 rejected.
    assert!(matches!(
        store.initialize_route_rules(),
        Err(ProviderError::Schema)
    ));
    drop(store);

    assert_eq!(initialize_routing_policy(&paths, true).unwrap(), 11);

    // Explicit consent required for v12 migration.
    assert!(matches!(
        initialize_route_rules(&paths, false),
        Err(ProviderError::ConsentRequired)
    ));
    assert_eq!(initialize_route_rules(&paths, true).unwrap(), 12);
    assert_eq!(initialize_route_rules(&paths, true).unwrap(), 12);

    // Schema v11 Whole-Device CRUD continues working cleanly on a v12 database.
    let wd_before = show_whole_device_policy(&paths).unwrap();
    assert!(wd_before.schema_initialized);
    let wd_after = set_whole_device_policy(
        &paths,
        &SetWholeDevicePolicyInput {
            profile_id: profile.id.as_str().into(),
            profile_revision: profile.revision,
            expected_revision: wd_before.revision,
            lan_bypass: true,
            allow_ipv6: true,
            allow_udp: true,
            allow_quic: false,
            dns_mode: DnsPolicyMode::ProviderOnly,
            consent: true,
        },
    )
    .unwrap();
    assert!(wd_after.enabled);
    assert_eq!(wd_after.revision, 2);
}

#[test]
fn route_rules_crud_revisions_and_atomic_batch_rollback() {
    let (_tmp, paths) = setup_paths();
    let mut store = SqliteProfiles::open(paths.data_dir()).unwrap();
    migrate_to_v10(&mut store);
    store.initialize_routing_policy().unwrap();
    store.initialize_route_rules().unwrap();
    drop(store);

    let initial = inspect_route_rules(&paths).unwrap();
    assert!(initial.settings.schema_initialized);
    assert_eq!(initial.settings.revision, 1);

    let snap1 = add_route_rule(
        &paths,
        &AddRouteRuleInput {
            expected_revision: 1,
            scope: RouteRuleScope::WholeDevice,
            action: RouteRuleAction::Exclude,
            matcher: parse_route_matcher("198.51.100.0/24").unwrap(),
            priority: 100,
            enabled: true,
            note: Some("office-direct".into()),
            consent: true,
        },
    )
    .unwrap();
    assert_eq!(snap1.settings.revision, 2);
    assert_eq!(snap1.rules.len(), 1);
    let added_id = snap1.rules[0].id.clone();

    assert!(matches!(
        add_route_rule(
            &paths,
            &AddRouteRuleInput {
                expected_revision: 1,
                scope: RouteRuleScope::WholeDevice,
                action: RouteRuleAction::Block,
                matcher: parse_route_matcher("bad.example.com").unwrap(),
                priority: 50,
                enabled: true,
                note: None,
                consent: true,
            },
        ),
        Err(ProviderError::Conflict)
    ));
    assert!(matches!(
        remove_route_rule(
            &paths,
            &RemoveRouteRuleInput {
                expected_revision: 2,
                rule_id: added_id.clone(),
                consent: false,
            },
        ),
        Err(ProviderError::ConsentRequired)
    ));

    // Atomic batch rollback: second rule is invalid (WholeDevice + Any), so NEITHER is stored.
    let bad_batch = vec![
        RouteRule {
            id: String::new(),
            priority: 20,
            enabled: true,
            scope: RouteRuleScope::WholeDevice,
            matcher: RouteMatcher::DomainSuffix("valid.example.com".into()),
            action: RouteRuleAction::Include,
            note: None,
        },
        RouteRule {
            id: String::new(),
            priority: 30,
            enabled: true,
            scope: RouteRuleScope::WholeDevice,
            matcher: RouteMatcher::Any,
            action: RouteRuleAction::Include,
            note: None,
        },
    ];
    assert!(matches!(
        add_route_rules_batch(&paths, 2, &bad_batch, true),
        Err(ProviderError::InvalidField("route_rule"))
    ));

    let oversized: Vec<RouteRule> = (0..=MAX_ROUTE_RULES)
        .map(|i| RouteRule {
            id: String::new(),
            priority: 100,
            enabled: true,
            scope: RouteRuleScope::WholeDevice,
            matcher: RouteMatcher::DomainExact(format!("h{i}.example.com")),
            action: RouteRuleAction::Exclude,
            note: None,
        })
        .collect();
    assert!(matches!(
        add_route_rules_batch(&paths, 2, &oversized, true),
        Err(ProviderError::Capacity)
    ));

    let after_failed_batches = inspect_route_rules(&paths).unwrap();
    assert_eq!(after_failed_batches.settings.revision, 2);
    assert_eq!(after_failed_batches.rules.len(), 1);

    let snap2 = remove_route_rule(
        &paths,
        &RemoveRouteRuleInput {
            expected_revision: 2,
            rule_id: added_id,
            consent: true,
        },
    )
    .unwrap();
    assert_eq!(snap2.settings.revision, 3);
    assert!(snap2.rules.is_empty());
}

#[test]
fn end_to_end_evaluation_nine_tiers_dns_iran_split_tunnel_and_fail_closed() {
    let (_tmp, paths) = setup_paths();
    let mut store = SqliteProfiles::open(paths.data_dir()).unwrap();
    migrate_to_v10(&mut store);
    store.initialize_routing_policy().unwrap();
    store.initialize_route_rules().unwrap();

    let p_wd = store.create(&sample_spec("WD-NoV6", 1080), None).unwrap();
    let p_grp = store.create(&sample_spec("Grp-Full", 1081), None).unwrap();
    let p_direct_app = store
        .create(&sample_spec("App-Unused", 1082), None)
        .unwrap();
    let app_in_grp = store
        .add_application(
            &ApplicationId::parse("org.roxi.Codex").unwrap(),
            "desktop",
            Some("/usr/share/applications/org.roxi.Codex.desktop"),
            Some("/usr/bin/true"),
        )
        .unwrap();
    let app_direct = store
        .add_application(
            &ApplicationId::parse("org.roxi.LocalNotes").unwrap(),
            "desktop",
            Some("/usr/share/applications/org.roxi.LocalNotes.desktop"),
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
            allow_ipv6: false,
            allow_udp: true,
            allow_quic: false,
            dns_mode: DnsPolicyMode::ProviderOnly,
            consent: true,
        },
    )
    .unwrap();

    let grp = create_application_group(&paths, "Dev-Tools", true).unwrap();
    let _ = set_application_group_policy(
        &paths,
        &grp.id,
        grp.revision,
        ApplicationPolicy {
            profile_id: Some(p_grp.id.clone()),
            profile_revision: Some(p_grp.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Standard,
        },
        true,
    )
    .unwrap();
    let _ = assign_application_group(
        &paths,
        app_in_grp.id.as_str(),
        app_in_grp.revision,
        Some(&grp.id),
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
            compatibility: ApplicationCompatibility::Standard,
        },
        true,
    )
    .unwrap();

    let iran_bundle = CountryRuleBundle {
        country_code: "IR".into(),
        domain_suffixes: vec!["bankmellat.ir".into(), "iranlocal.com".into()],
        ipv4_cidrs: vec![(Ipv4Addr::new(5, 160, 0, 0), 16)],
        ipv6_cidrs: vec![("2001:db8:98::".parse().unwrap(), 64)],
    };
    let iran_sha = iran_bundle.canonical_sha256_hex();

    let snap = update_route_rule_settings(
        &paths,
        &UpdateRouteRuleSettingsInput {
            expected_revision: 1,
            mode: RouteRuleMode::Global,
            local_bypass: true,
            iran_bypass: true,
            dns_strategy: DnsRuleStrategy::SplitByRule,
            iran_bundle_sha256: Some(iran_sha),
            consent: true,
        },
    )
    .unwrap();
    assert_eq!(snap.settings.revision, 2);

    // Add deterministic rules across tiers.
    let batch = vec![
        RouteRule {
            id: String::new(),
            priority: 10,
            enabled: true,
            scope: RouteRuleScope::WholeDevice,
            matcher: RouteMatcher::IpCidrV4 {
                network: Ipv4Addr::new(198, 51, 100, 250),
                prefix_len: 32,
            },
            action: RouteRuleAction::Block,
            note: Some("block-sink".into()),
        },
        RouteRule {
            id: String::new(),
            priority: 20,
            enabled: true,
            scope: RouteRuleScope::ApplicationGroup(grp.id.as_str().into()),
            matcher: RouteMatcher::DomainSuffix("iranlocal.com".into()),
            action: RouteRuleAction::Include,
            note: Some("grp-override-iran".into()),
        },
        RouteRule {
            id: String::new(),
            priority: 30,
            enabled: true,
            scope: RouteRuleScope::Application("org.roxi.Codex".into()),
            matcher: RouteMatcher::DomainExact("direct.iranlocal.com".into()),
            action: RouteRuleAction::Exclude,
            note: Some("app-split-direct".into()),
        },
        RouteRule {
            id: String::new(),
            priority: 40,
            enabled: true,
            scope: RouteRuleScope::WholeDevice,
            matcher: RouteMatcher::DomainSuffix("corp.com".into()),
            action: RouteRuleAction::Exclude,
            note: None,
        },
        RouteRule {
            id: String::new(),
            priority: 50,
            enabled: true,
            scope: RouteRuleScope::WholeDevice,
            matcher: RouteMatcher::DomainExact("vpn.corp.com".into()),
            action: RouteRuleAction::Include,
            note: None,
        },
        // Intentional conflict pair to verify conflict reporting on snapshot.
        RouteRule {
            id: String::new(),
            priority: 60,
            enabled: true,
            scope: RouteRuleScope::WholeDevice,
            matcher: RouteMatcher::DomainSuffix("local".into()),
            action: RouteRuleAction::Include,
            note: None,
        },
    ];
    let snap = add_route_rules_batch(&paths, snap.settings.revision, &batch, true).unwrap();
    assert!(
        snap.conflicts
            .iter()
            .any(|c| c.kind == RouteRuleConflictKind::OverridesLocalBypass)
    );

    let mut caps = HashMap::new();
    caps.insert(p_wd.id.clone(), TrafficCapabilities::ALL);
    caps.insert(p_grp.id.clone(), TrafficCapabilities::ALL);
    caps.insert(p_direct_app.id.clone(), TrafficCapabilities::ALL);

    // 1. Engine bypass beats Block.
    let d_eng = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: None,
            ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250))),
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: Some("org.roxi.Codex".into()),
            group_id: None,
            is_engine_process: true,
        },
        &caps,
        Some(&iran_bundle),
    )
    .unwrap();
    assert_eq!(d_eng.target, RouteDecisionTarget::EngineBypassDirect);
    assert_eq!(d_eng.winning_tier, RouteDecisionTier::EngineBypass);
    assert!(!d_eng.silent_direct_fallback);

    // 2. Group split-tunnel Include inherits app's DB group membership cleanly.
    let d_grp = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: Some("api.iranlocal.com".into()),
            ip: None,
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: Some("org.roxi.Codex".into()),
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        Some(&iran_bundle),
    )
    .unwrap();
    assert_eq!(d_grp.target, RouteDecisionTarget::SelectedProvider);
    assert_eq!(d_grp.winning_tier, RouteDecisionTier::SplitTunnelScopeRule);

    // 3. App split-tunnel Exclude beats Group Include + sets LocalBootstrapDns under SplitByRule.
    let d_app_exclude = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: Some("direct.iranlocal.com".into()),
            ip: None,
            port: Some(53),
            is_udp: true,
            is_dns: true,
            app_id: Some("org.roxi.Codex".into()),
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        Some(&iran_bundle),
    )
    .unwrap();
    assert_eq!(d_app_exclude.target, RouteDecisionTarget::DirectBypass);
    assert_eq!(
        d_app_exclude.dns_target,
        DnsDecisionTarget::LocalBootstrapDns
    );
    assert_eq!(
        d_app_exclude.winning_tier,
        RouteDecisionTier::SplitTunnelScopeRule
    );

    // 4. WholeDevice exact Include beats WholeDevice suffix Exclude.
    let d_exact = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: Some("vpn.corp.com".into()),
            ip: None,
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: None,
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        Some(&iran_bundle),
    )
    .unwrap();
    assert_eq!(d_exact.target, RouteDecisionTarget::SelectedProvider);
    assert_eq!(d_exact.dns_target, DnsDecisionTarget::ProviderDns);
    assert_eq!(d_exact.winning_tier, RouteDecisionTier::WholeDeviceUserRule);

    // 5. LAN IP matches LocalBypass tier.
    let d_lan = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: None,
            ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))),
            port: Some(22),
            is_udp: false,
            is_dns: false,
            app_id: None,
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        Some(&iran_bundle),
    )
    .unwrap();
    assert_eq!(d_lan.target, RouteDecisionTarget::DirectBypass);
    assert_eq!(d_lan.winning_tier, RouteDecisionTier::LocalBypass);

    // 6. Verified Iran bundle matches IranBypass tier.
    let d_iran = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: Some("portal.iranlocal.com".into()),
            ip: Some(IpAddr::V4(Ipv4Addr::new(5, 160, 10, 2))),
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: None,
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        Some(&iran_bundle),
    )
    .unwrap();
    assert_eq!(d_iran.target, RouteDecisionTarget::DirectBypass);
    assert_eq!(d_iran.winning_tier, RouteDecisionTier::IranBypass);

    let d_iran_v6 = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: None,
            ip: Some(IpAddr::V6("2001:db8:98::42".parse::<Ipv6Addr>().unwrap())),
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: None,
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        Some(&iran_bundle),
    )
    .unwrap();
    assert_eq!(d_iran_v6.target, RouteDecisionTarget::DirectBypass);
    assert_eq!(d_iran_v6.winning_tier, RouteDecisionTier::IranBypass);

    // 7. Tampered Iran bundle fails closed instead of falling back to direct!
    let mut bad_bundle = iran_bundle.clone();
    bad_bundle.ipv4_cidrs.push((Ipv4Addr::new(1, 2, 3, 0), 24));
    let d_tampered = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: Some("foreign.example.org".into()),
            ip: None,
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: None,
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        Some(&bad_bundle),
    )
    .unwrap();
    assert_eq!(d_tampered.target, RouteDecisionTarget::BlockedFailClosed);
    assert_eq!(d_tampered.reason, "iran_bundle_unverified");

    // 8. Whole-Device allow_ipv6=false fails closed on IPv6 (never falls back to direct!).
    let d_v6_blocked = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: Some("foreign.example.org".into()),
            ip: Some(IpAddr::V6("2001:db8:42::10".parse().unwrap())),
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: None,
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        Some(&iran_bundle),
    )
    .unwrap();
    assert_eq!(d_v6_blocked.target, RouteDecisionTarget::BlockedFailClosed);

    // 9. Explicit Direct app stays DirectBypass at ScopeDefault when no rule overrides it.
    let d_app_direct = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: Some("foreign.example.org".into()),
            ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: Some("org.roxi.LocalNotes".into()),
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        Some(&iran_bundle),
    )
    .unwrap();
    assert_eq!(d_app_direct.target, RouteDecisionTarget::DirectBypass);
    assert_eq!(d_app_direct.winning_tier, RouteDecisionTier::ScopeDefault);

    // 10. Switch to IncludeOnly + ProviderOnly DNS WITH WholeDevice STILL ENABLED ->
    // unmatched traffic goes DirectBypass at ModeDefault while DNS goes ProviderDns,
    // and explicitly included vpn.corp.com goes SelectedProvider.
    let snap2 = update_route_rule_settings(
        &paths,
        &UpdateRouteRuleSettingsInput {
            expected_revision: snap.settings.revision,
            mode: RouteRuleMode::IncludeOnly,
            local_bypass: true,
            iran_bypass: false,
            dns_strategy: DnsRuleStrategy::ProviderOnly,
            iran_bundle_sha256: None,
            consent: true,
        },
    )
    .unwrap();
    assert!(
        snap2
            .conflicts
            .iter()
            .any(|c| c.kind == RouteRuleConflictKind::DnsLeakConflict)
    );
    let d_inc_only = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: Some("unmatched.example.org".into()),
            ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: None,
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        None,
    )
    .unwrap();
    assert_eq!(d_inc_only.target, RouteDecisionTarget::DirectBypass);
    assert_eq!(d_inc_only.dns_target, DnsDecisionTarget::ProviderDns);
    assert_eq!(d_inc_only.winning_tier, RouteDecisionTier::ModeDefault);

    let d_inc_vpn = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: Some("vpn.corp.com".into()),
            ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: None,
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        None,
    )
    .unwrap();
    assert_eq!(d_inc_vpn.target, RouteDecisionTarget::SelectedProvider);
    assert_eq!(d_inc_vpn.dns_target, DnsDecisionTarget::ProviderDns);

    // Stale WD revision fails closed even on ModeDefault / ScopeDefault!
    SqliteProfiles::open(paths.data_dir())
        .unwrap()
        .update(
            &p_wd.id,
            p_wd.revision,
            &sample_spec("WD-V2", 1089),
            CredentialChange::Keep,
        )
        .unwrap();
    let d_stale = evaluate_route_query(
        &paths,
        &EvaluateRouteQueryInput {
            domain: Some("vpn.corp.com".into()),
            ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            port: Some(443),
            is_udp: false,
            is_dns: false,
            app_id: None,
            group_id: None,
            is_engine_process: false,
        },
        &caps,
        None,
    )
    .unwrap();
    assert_eq!(d_stale.target, RouteDecisionTarget::BlockedFailClosed);
    assert!(!d_stale.silent_direct_fallback);
}
