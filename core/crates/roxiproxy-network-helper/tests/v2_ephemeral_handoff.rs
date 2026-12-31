#![cfg(target_os = "linux")]

use roxiproxy_core::providers::models::DaemonIncarnationHandle;
use roxiproxy_ipc::dto::{NetworkHelperRefusalCode, ProviderBridgeBindingV2Dto};
use roxiproxy_network_helper::{
    actions::register_daemon_incarnation,
    adapters::HostV2RoutePlanResolver,
    contracts::V2RoutePlanResolver,
    dto::{DAEMON_HANDOFF_SCHEMA_VERSION, DaemonIncarnationRegistration},
    models::{Ipv4RouteTarget, SelectedProviderPlan},
};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use std::{fs, net::Ipv4Addr, os::unix::fs::PermissionsExt};

#[test]
fn host_v2_resolver_enforces_exact_approved_binding_and_revocation() {
    let resolver = HostV2RoutePlanResolver::new();
    let digest = "a".repeat(64);
    let other_digest = "b".repeat(64);
    let binding = ProviderBridgeBindingV2Dto {
        profile_id: "profile-1".into(),
        profile_revision: 3,
        bridge_generation: "gen-1".into(),
        egress_ifname: "roxi0".into(),
        has_ipv4: true,
        has_ipv6: false,
        bridge_digest: digest.clone(),
    };
    let plan = SelectedProviderPlan {
        egress_ifname: "roxi0".into(),
        ipv4: Some(Ipv4RouteTarget {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: Some(Ipv4Addr::new(10, 200, 0, 1)),
            source: None,
        }),
        ipv6: None,
    };

    // Unregistered plan fails closed.
    assert_eq!(
        resolver.resolve_route_plan(&binding, &digest),
        Err(NetworkHelperRefusalCode::ForeignObjectConflict)
    );

    // Mismatched interface / address family rejected on registration.
    let mut bad_if = binding.clone();
    bad_if.egress_ifname = "eth0".into();
    assert_eq!(
        resolver.register_approved_plan(&bad_if, plan.clone()),
        Err(NetworkHelperRefusalCode::InvalidRequest)
    );
    let mut bad_fam = binding.clone();
    bad_fam.has_ipv6 = true;
    assert_eq!(
        resolver.register_approved_plan(&bad_fam, plan.clone()),
        Err(NetworkHelperRefusalCode::InvalidRequest)
    );

    // Exact approved plan resolves cleanly.
    resolver
        .register_approved_plan(&binding, plan.clone())
        .unwrap();
    assert_eq!(resolver.approved_count(), 1);
    assert_eq!(resolver.resolve_route_plan(&binding, &digest), Ok(plan));

    // Digest drift rejected as RevisionStale.
    let mut drifted = binding.clone();
    drifted.bridge_digest = other_digest;
    assert_eq!(
        resolver.resolve_route_plan(&drifted, &digest),
        Err(NetworkHelperRefusalCode::RevisionStale)
    );

    // Invalid route_spec_digest rejected.
    assert_eq!(
        resolver.resolve_route_plan(&binding, "not-sha256"),
        Err(NetworkHelperRefusalCode::InvalidRequest)
    );

    // Profile revocation removes approved plan.
    resolver.revoke_profile_plans("profile-1");
    assert_eq!(resolver.approved_count(), 0);
    assert_eq!(
        resolver.resolve_route_plan(&binding, &digest),
        Err(NetworkHelperRefusalCode::ForeignObjectConflict)
    );
}

#[test]
fn ephemeral_handoff_verifies_pid_binary_secret_and_redacts_debug() {
    let dir = tempfile::tempdir().unwrap();
    let runtime_dir = dir.path().canonicalize().unwrap();
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let lock_path = runtime_dir.join("daemon.lock");
    let lock_fd = open(
        &lock_path,
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )
    .unwrap();
    flock(&lock_fd, FlockOperation::NonBlockingLockExclusive).unwrap();
    let lock_file = fs::File::from(lock_fd);
    let lock_meta = rustix::fs::fstat(&lock_file).unwrap();
    let handle = DaemonIncarnationHandle::publish_for_current_process(
        &runtime_dir,
        (lock_meta.st_dev, lock_meta.st_ino),
        None,
    )
    .unwrap();

    let uid = rustix::process::geteuid().as_raw();
    let pid = std::process::id();
    let exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let secret_hex = hex::encode(handle.secret().as_bytes());
    let reg = DaemonIncarnationRegistration {
        schema_version: DAEMON_HANDOFF_SCHEMA_VERSION,
        secret_hex,
    };

    // Debug output never leaks the ephemeral secret.
    let dbg = format!("{reg:?}");
    assert!(dbg.contains("secret_redacted"));
    assert!(!dbg.contains(reg.secret_hex.as_str()));

    // Wrong schema version rejected.
    let mut bad_ver = reg.clone();
    bad_ver.schema_version = 99;
    assert!(matches!(
        register_daemon_incarnation(uid, pid, uid, &runtime_dir, &exe, &bad_ver, false),
        Err(NetworkHelperRefusalCode::VersionMismatch)
    ));

    // Invalid secret rejected.
    let bad_secret = DaemonIncarnationRegistration {
        schema_version: DAEMON_HANDOFF_SCHEMA_VERSION,
        secret_hex: "deadbeef".into(),
    };
    assert!(matches!(
        register_daemon_incarnation(uid, pid, uid, &runtime_dir, &exe, &bad_secret, false),
        Err(NetworkHelperRefusalCode::InvalidRequest)
    ));

    // Same-UID spoofing from a different PID rejected.
    if pid != 1 {
        assert!(matches!(
            register_daemon_incarnation(uid, 1, uid, &runtime_dir, &exe, &reg, false),
            Err(NetworkHelperRefusalCode::IncarnationRejected)
        ));
    }

    // Wrong executable path rejected.
    assert!(matches!(
        register_daemon_incarnation(
            uid,
            pid,
            uid,
            &runtime_dir,
            "/bin/true".as_ref(),
            &reg,
            false
        ),
        Err(NetworkHelperRefusalCode::ExecutableRejected)
    ));

    // Authentic current process registration succeeds when non-root.
    if uid != 0 {
        let registered =
            register_daemon_incarnation(uid, pid, uid, &runtime_dir, &exe, &reg, false).unwrap();
        assert_eq!(
            registered.incarnation_id_hex,
            hex::encode(handle.metadata().incarnation_id)
        );
        assert!(registered.verifier.verify_live_incarnation().is_ok());
        // Dropping daemon.lock invalidates live verification immediately.
        drop(lock_file);
        assert!(registered.verifier.verify_live_incarnation().is_err());
    }
}
