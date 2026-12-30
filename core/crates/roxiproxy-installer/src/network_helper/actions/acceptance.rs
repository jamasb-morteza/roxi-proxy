use super::{
    inspect_network_helper_packaging, install_network_helper,
    install_network_helper_with_controller, recover_network_helper_with_controller,
    rollback_network_helper_with_controller, uninstall_network_helper_with_controller,
    upgrade_network_helper_with_controller,
};
use crate::{
    adapters::systemd,
    errors::InstallError,
    network_helper::{
        adapters::{
            filesystem::{sha256_hex, write_atomic_regular_file},
            journal::HelperPackagingStore,
            state_mount::{
                ensure_private_state_mount, inspect_state_mount, unmount_private_state_mount,
            },
            systemd_controller::test_user_controller::UserRuntimeSystemdController,
        },
        contracts::{
            ControllerFuture, HelperReadinessProbe, HelperSystemController, HelperUnitState,
        },
        dto::{
            HelperInstallRequest, HelperRecoverRequest, HelperRecoveryOutcome,
            HelperRollbackRequest, HelperUninstallRequest, HelperUpgradeRequest,
        },
        models::{HelperTransactionOp, NetworkHelperInstallPaths, StateMountInspection},
    },
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use roxiproxy_release::{
    actions::NETWORK_HELPER_PRODUCT,
    dto::{ArtifactEntry, NetworkHelperManifest},
    models::NetworkHelperTrustPolicy,
};
use rustix::process::{Pid, Signal, kill_process};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
};

fn valid_elf(tag: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 128 + tag.len()];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..18].copy_from_slice(&2u16.to_le_bytes());
    b[18..20].copy_from_slice(&62u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&0x400078u64.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    b[64..68].copy_from_slice(&1u32.to_le_bytes());
    b[68..72].copy_from_slice(&5u32.to_le_bytes());
    b[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
    b[96..104].copy_from_slice(&128u64.to_le_bytes());
    b[104..112].copy_from_slice(&128u64.to_le_bytes());
    b[128..].copy_from_slice(tag);
    b
}

fn generate_key() -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

fn build_signed_bundle(
    root: &Path,
    version: &str,
    binary: &[u8],
    key: &Ed25519KeyPair,
) -> (PathBuf, NetworkHelperTrustPolicy, String) {
    let dir = root.join(format!(
        "bundle-{version}-{}",
        sha256_hex(binary).get(..8).unwrap()
    ));
    fs::create_dir_all(&dir).unwrap();
    let policy = NetworkHelperTrustPolicy {
        public_key: key.public_key().as_ref().try_into().unwrap(),
        expected_version: version.parse().unwrap(),
        expected_target: "linux-x86_64".into(),
        expected_helper_ipc_version: 1,
    };
    let bin_sha = sha256_hex(binary);
    fs::write(dir.join("roxiproxy-network-helper"), binary).unwrap();
    let manifest = NetworkHelperManifest {
        schema_version: 1,
        product: NETWORK_HELPER_PRODUCT.into(),
        version: version.into(),
        key_id: policy.key_id(),
        target: "linux-x86_64".into(),
        helper_ipc_version: 1,
        artifact: ArtifactEntry {
            name: "roxiproxy-network-helper".into(),
            size: binary.len() as u64,
            sha256: bin_sha.clone(),
        },
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    fs::write(dir.join("network-helper.json"), &manifest_bytes).unwrap();
    fs::write(
        dir.join("network-helper.sig"),
        hex::encode(key.sign(&manifest_bytes)),
    )
    .unwrap();
    (dir, policy, bin_sha)
}

fn test_fixture_paths(root: &Path) -> NetworkHelperInstallPaths {
    let install_root = root.join("usr-lib-roxiproxy");
    let versions_dir = install_root.join("versions");
    let live_binary = install_root.join("roxiproxy-network-helper");
    let unit_dir = root.join("systemd-units");
    let state_dir = root.join("state");
    let packaging_dir = root.join("packaging");
    let runtime_dir = root.join("run");
    let socket_path = runtime_dir.join("network-helper.sock");
    let mount_unit_name = systemd::systemd_mount_unit_name(&state_dir).unwrap();
    fs::create_dir_all(&runtime_dir).unwrap();
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o750)).unwrap();
    NetworkHelperInstallPaths {
        install_root,
        versions_dir,
        live_binary,
        unit_dir,
        service_unit_name: "roxiproxy-network-helper.service".into(),
        mount_unit_name,
        slice_unit_name: "roxiproxy.slice".into(),
        state_dir,
        packaging_dir,
        socket_path,
        runtime_dir,
        fixture: true,
        test_service_unit_override: None,
    }
}

#[derive(Default)]
struct MockState {
    reloaded: bool,
    enabled: HashMap<String, bool>,
    active: HashMap<String, bool>,
    pids: HashMap<String, u32>,
    next_pid: u32,
    mount_active: bool,
    mount_invalid: bool,
    fail_on_binary_sha256: Option<String>,
    fail_all_probes: bool,
    fail_after_switch: bool,
    inject_dropin: Option<String>,
}

struct MockController {
    unit_dir: PathBuf,
    state: Mutex<MockState>,
}

impl MockController {
    fn new(unit_dir: &Path) -> Self {
        Self {
            unit_dir: unit_dir.to_path_buf(),
            state: Mutex::new(MockState {
                next_pid: 100,
                ..Default::default()
            }),
        }
    }
}

impl HelperSystemController for MockController {
    fn daemon_reload(&self) -> ControllerFuture<'_, ()> {
        Box::pin(async move {
            self.state.lock().unwrap().reloaded = true;
            Ok(())
        })
    }

    fn inspect_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, HelperUnitState> {
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            let path = self.unit_dir.join(unit_name);
            let exists_on_disk = path.exists();
            let active = st.active.get(unit_name).copied().unwrap_or(false);
            let pid = st.pids.get(unit_name).copied().unwrap_or(0);
            let dropins = st.inject_dropin.clone().unwrap_or_default();
            Ok(HelperUnitState {
                load: if exists_on_disk {
                    "loaded".into()
                } else {
                    "not-found".into()
                },
                active: if active {
                    "active".into()
                } else {
                    "inactive".into()
                },
                fragment: if exists_on_disk {
                    path.display().to_string()
                } else {
                    String::new()
                },
                dropins,
                reload: "no".into(),
                pid,
                unit_file_state: if st.enabled.get(unit_name).copied().unwrap_or(false) {
                    "enabled".into()
                } else {
                    "disabled".into()
                },
            })
        })
    }

    fn enable_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .enabled
                .insert(unit_name.into(), true);
            Ok(())
        })
    }

    fn disable_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .enabled
                .insert(unit_name.into(), false);
            Ok(())
        })
    }

    fn start_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            st.next_pid += 1;
            let pid = st.next_pid;
            st.active.insert(unit_name.into(), true);
            st.pids.insert(unit_name.into(), pid);
            Ok(())
        })
    }

    fn restart_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        self.start_unit(unit_name)
    }

    fn stop_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            st.active.insert(unit_name.into(), false);
            st.pids.insert(unit_name.into(), 0);
            Ok(())
        })
    }

    fn reset_failed<'a>(&'a self, _unit_name: &'a str) -> ControllerFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn ensure_state_mount<'a>(
        &'a self,
        state_dir: &'a Path,
        _expected_uid: u32,
    ) -> ControllerFuture<'a, StateMountInspection> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            if st.mount_invalid {
                return Err(InstallError::StateMountInvalid);
            }
            st.mount_active = true;
            Ok(StateMountInspection {
                mount_id: 12,
                unique_mount_id: Some(1200),
                mount_point: state_dir.to_path_buf(),
                fs_type: "tmpfs".into(),
                is_dedicated_mount: true,
                is_non_propagating: true,
                is_hardened: true,
                has_unique_mount_id: true,
                propagation_tags: vec![],
                mount_options: vec![
                    "rw".into(),
                    "nosuid".into(),
                    "nodev".into(),
                    "noexec".into(),
                ],
            })
        })
    }

    fn inspect_state_mount<'a>(
        &'a self,
        state_dir: &'a Path,
        _expected_uid: u32,
    ) -> ControllerFuture<'a, StateMountInspection> {
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            Ok(StateMountInspection {
                mount_id: 12,
                unique_mount_id: Some(1200),
                mount_point: if st.mount_active {
                    state_dir.to_path_buf()
                } else {
                    Path::new("/").into()
                },
                fs_type: "tmpfs".into(),
                is_dedicated_mount: st.mount_active,
                is_non_propagating: !st.mount_invalid,
                is_hardened: st.mount_active && !st.mount_invalid,
                has_unique_mount_id: true,
                propagation_tags: if st.mount_invalid {
                    vec!["shared:1".into()]
                } else {
                    vec![]
                },
                mount_options: vec![],
            })
        })
    }

    fn unmount_state_mount<'a>(
        &'a self,
        state_dir: &'a Path,
        expected_uid: u32,
    ) -> ControllerFuture<'a, bool> {
        Box::pin(async move {
            super::super::adapters::state_inspection::require_clean_helper_state_dir(
                state_dir,
                expected_uid,
            )?;
            let mut st = self.state.lock().unwrap();
            let was = st.mount_active;
            st.mount_active = false;
            Ok(was)
        })
    }

    fn probe_service_ready<'a>(
        &'a self,
        paths: &'a NetworkHelperInstallPaths,
        unit_name: &'a str,
        _expected_service_uid: u32,
        expected_binary_sha256: &'a str,
        prior_pid: Option<u32>,
        _probe_peer: Option<(u32, u32)>,
    ) -> ControllerFuture<'a, HelperReadinessProbe> {
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            if st.fail_all_probes
                || st.fail_on_binary_sha256.as_deref() == Some(expected_binary_sha256)
            {
                return Err(InstallError::ServiceNotReady);
            }
            let pid = st.pids.get(unit_name).copied().unwrap_or(0);
            if pid == 0 || prior_pid.is_some_and(|old| old == pid) {
                return Err(InstallError::ServiceNotReady);
            }
            let disk_sha = sha256_hex(&fs::read(&paths.live_binary).unwrap());
            if disk_sha != expected_binary_sha256 {
                return Err(InstallError::ServiceNotReady);
            }
            Ok(HelperReadinessProbe {
                main_pid: pid,
                binary_sha256: disk_sha,
                routing_enabled: false,
                mutation_supported: false,
                mutation_disabled_confirmed: true,
            })
        })
    }

    fn after_switch_hook(&self) -> ControllerFuture<'_, ()> {
        Box::pin(async move {
            if self.state.lock().unwrap().fail_after_switch {
                return Err(InstallError::ServiceCommand);
            }
            Ok(())
        })
    }
}

fn write_non_empty_ownership_journal(state_dir: &Path, uid: u32) {
    #[derive(Serialize)]
    struct Payload {
        sequence: u64,
        generations: BTreeMap<u64, u64>,
        entries: BTreeMap<u64, u64>,
    }
    #[derive(Serialize)]
    struct Envelope<'a> {
        schema_version: u16,
        payload: &'a Payload,
        checksum: String,
    }
    let mut entries = BTreeMap::new();
    entries.insert(1, 999);
    let mut generations = BTreeMap::new();
    generations.insert(1, 1);
    let payload = Payload {
        sequence: 1,
        generations,
        entries,
    };
    let checksum = sha256_hex(&serde_json::to_vec(&payload).unwrap());
    let bytes = serde_json::to_vec(&Envelope {
        schema_version: 1,
        payload: &payload,
        checksum,
    })
    .unwrap();
    write_atomic_regular_file(&state_dir.join("ownership.json"), &bytes, 0o600, uid, true).unwrap();
}

#[tokio::test]
async fn production_entrypoint_requires_real_host_root() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let key = generate_key();
    let (bundle, policy, _) = build_signed_bundle(dir.path(), "0.1.0", &valid_elf(b"host"), &key);
    let err = install_network_helper(
        &bundle,
        &policy,
        &HelperInstallRequest {
            allowed_uid: 1000,
            socket_gid: 1000,
            consent_confirmed: true,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, InstallError::RootRequired));
}

#[tokio::test]
async fn transactional_install_upgrade_rollback_recovery_and_conflicts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let paths = test_fixture_paths(&root);
    let controller = MockController::new(&paths.unit_dir);
    let key = generate_key();
    let uid = rustix::process::geteuid().as_raw();

    let (b1, p1, s1) = build_signed_bundle(&root, "0.1.0", &valid_elf(b"v010"), &key);
    let (b2, p2, s2) = build_signed_bundle(&root, "0.1.1", &valid_elf(b"v011"), &key);
    let (b3, p3, s3) = build_signed_bundle(&root, "0.1.2", &valid_elf(b"v012"), &key);

    // 1. Consent required.
    let err = install_network_helper_with_controller(
        &paths,
        &b1,
        &p1,
        &HelperInstallRequest {
            allowed_uid: 1000,
            socket_gid: 1000,
            consent_confirmed: false,
        },
        &controller,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, InstallError::ConsentRequired));

    // 2. Clean install 0.1.0.
    let rep = install_network_helper_with_controller(
        &paths,
        &b1,
        &p1,
        &HelperInstallRequest {
            allowed_uid: 1000,
            socket_gid: 1000,
            consent_confirmed: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(rep.version, "0.1.0");
    assert_eq!(rep.sha256, s1);
    assert!(!rep.routing_enabled && !rep.mutation_supported);

    let status = inspect_network_helper_packaging(&paths, uid, &controller)
        .await
        .unwrap();
    assert!(status.installed);
    assert_eq!(status.active_version.as_deref(), Some("0.1.0"));
    assert!(status.state_mount_valid);
    assert!(status.pending_transaction.is_none());

    // 3. Re-install refused -> UpgradeRequired; downgrade refused -> DowngradeForbidden.
    assert!(matches!(
        install_network_helper_with_controller(
            &paths,
            &b1,
            &p1,
            &HelperInstallRequest {
                allowed_uid: 1000,
                socket_gid: 1000,
                consent_confirmed: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::UpgradeRequired)
    ));
    assert!(matches!(
        upgrade_network_helper_with_controller(
            &paths,
            &b1,
            &p1,
            &HelperUpgradeRequest {
                allowed_uid: 1000,
                socket_gid: 1000,
                consent_confirmed: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::DowngradeForbidden)
    ));

    // 4. Busy lock blocks concurrent mutating calls.
    {
        let _store = HelperPackagingStore::open(&paths.packaging_dir, uid, true).unwrap();
        assert!(matches!(
            upgrade_network_helper_with_controller(
                &paths,
                &b2,
                &p2,
                &HelperUpgradeRequest {
                    allowed_uid: 1000,
                    socket_gid: 1000,
                    consent_confirmed: true,
                },
                &controller,
            )
            .await,
            Err(InstallError::Busy)
        ));
    }

    // 5. Upgrade 0.1.0 -> 0.1.1.
    let up = upgrade_network_helper_with_controller(
        &paths,
        &b2,
        &p2,
        &HelperUpgradeRequest {
            allowed_uid: 1000,
            socket_gid: 1000,
            consent_confirmed: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(up.previous_version, "0.1.0");
    assert_eq!(up.active_version, "0.1.1");
    assert_eq!(up.sha256, s2);

    // 6. Failed upgrade 0.1.1 -> 0.1.2 automatically rolls back to 0.1.1.
    controller.state.lock().unwrap().fail_on_binary_sha256 = Some(s3.clone());
    assert!(matches!(
        upgrade_network_helper_with_controller(
            &paths,
            &b3,
            &p3,
            &HelperUpgradeRequest {
                allowed_uid: 1000,
                socket_gid: 1000,
                consent_confirmed: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::ActivationRolledBack)
    ));
    controller.state.lock().unwrap().fail_on_binary_sha256 = None;
    let status = inspect_network_helper_packaging(&paths, uid, &controller)
        .await
        .unwrap();
    assert_eq!(status.active_version.as_deref(), Some("0.1.1"));
    assert_eq!(status.active_sha256.as_deref(), Some(s2.as_str()));

    // 7. Double-failure retains RollbackFailed intent -> subsequent upgrade fenced.
    controller.state.lock().unwrap().fail_all_probes = true;
    assert!(matches!(
        upgrade_network_helper_with_controller(
            &paths,
            &b3,
            &p3,
            &HelperUpgradeRequest {
                allowed_uid: 1000,
                socket_gid: 1000,
                consent_confirmed: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::RollbackFailed)
    ));
    controller.state.lock().unwrap().fail_all_probes = false;
    assert!(matches!(
        upgrade_network_helper_with_controller(
            &paths,
            &b3,
            &p3,
            &HelperUpgradeRequest {
                allowed_uid: 1000,
                socket_gid: 1000,
                consent_confirmed: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::RecoveryRequired)
    ));
    let rec = recover_network_helper_with_controller(
        &paths,
        &HelperRecoverRequest {
            consent_confirmed: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(rec.outcome, HelperRecoveryOutcome::RestoredPreviousVersion);
    assert_eq!(rec.active_version.as_deref(), Some("0.1.1"));

    // 8. Explicit rollback 0.1.1 -> 0.1.0.
    let rb = rollback_network_helper_with_controller(
        &paths,
        &p1,
        &HelperRollbackRequest {
            target_version: "0.1.0".into(),
            allowed_uid: 1000,
            socket_gid: 1000,
            consent_confirmed: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(rb.previous_version, "0.1.1");
    assert_eq!(rb.active_version, "0.1.0");
    assert_eq!(rb.sha256, s1);

    // 9. Crash right after Switched on upgrade -> explicit recover restores 0.1.0.
    controller.state.lock().unwrap().fail_after_switch = true;
    assert!(matches!(
        upgrade_network_helper_with_controller(
            &paths,
            &b2,
            &p2,
            &HelperUpgradeRequest {
                allowed_uid: 1000,
                socket_gid: 1000,
                consent_confirmed: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::ServiceCommand)
    ));
    controller.state.lock().unwrap().fail_after_switch = false;
    let status = inspect_network_helper_packaging(&paths, uid, &controller)
        .await
        .unwrap();
    assert_eq!(
        status.pending_transaction,
        Some(HelperTransactionOp::Upgrade)
    );
    let rec = recover_network_helper_with_controller(
        &paths,
        &HelperRecoverRequest {
            consent_confirmed: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(rec.outcome, HelperRecoveryOutcome::RestoredPreviousVersion);

    // 10. Unresolved ownership journal blocks uninstall cleanly without removing units.
    write_non_empty_ownership_journal(&paths.state_dir, uid);
    assert!(matches!(
        uninstall_network_helper_with_controller(
            &paths,
            &HelperUninstallRequest {
                consent_confirmed: true,
                remove_empty_state_dir: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::RecoveryRequired)
    ));
    fs::remove_file(paths.state_dir.join("ownership.json")).unwrap();

    // 11. Unit drop-in injection blocks upgrade/uninstall.
    controller.state.lock().unwrap().inject_dropin = Some("/etc/systemd/system/d.conf".into());
    assert!(matches!(
        uninstall_network_helper_with_controller(
            &paths,
            &HelperUninstallRequest {
                consent_confirmed: true,
                remove_empty_state_dir: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::ServiceConflict)
    ));
    controller.state.lock().unwrap().inject_dropin = None;

    // 12. Clean uninstall succeeds.
    let uninst = uninstall_network_helper_with_controller(
        &paths,
        &HelperUninstallRequest {
            consent_confirmed: true,
            remove_empty_state_dir: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(uninst.removed_version, "0.1.0");
    assert!(uninst.unmounted_state_dir);
    assert!(uninst.removed_state_dir);
    assert!(!paths.live_binary.exists());
    assert!(!paths.service_unit_path().exists());

    // 13. Crash recovery of interrupted Install rolls back cleanly; journal tamper rejected.
    controller.state.lock().unwrap().fail_after_switch = true;
    assert!(matches!(
        install_network_helper_with_controller(
            &paths,
            &b1,
            &p1,
            &HelperInstallRequest {
                allowed_uid: 1000,
                socket_gid: 1000,
                consent_confirmed: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::ServiceCommand)
    ));
    controller.state.lock().unwrap().fail_after_switch = false;
    let rec = recover_network_helper_with_controller(
        &paths,
        &HelperRecoverRequest {
            consent_confirmed: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(rec.outcome, HelperRecoveryOutcome::RolledBackToClean);
    assert!(!paths.live_binary.exists());

    // Tampered transaction.json rejected on recover.
    fs::write(paths.packaging_dir.join("transaction.json"), b"{\"bad\":1}").unwrap();
    fs::set_permissions(
        paths.packaging_dir.join("transaction.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(matches!(
        recover_network_helper_with_controller(
            &paths,
            &HelperRecoverRequest {
                consent_confirmed: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::InvalidJournal)
    ));
}

#[tokio::test]
#[ignore = "Part A of qa_native_helper_packaging.sh; requires unshare --user --map-root-user --mount"]
async fn actual_private_state_mount_on_shared_parent() {
    if !rustix::process::geteuid().is_root() {
        panic!(
            "Run via scripts/qa_native_helper_packaging.sh inside unshare --user --map-root-user --mount"
        );
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let parent = base.join("shared-parent");
    let state = parent.join("helper-state");
    fs::create_dir(&parent).unwrap();
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    // Explicitly turn `parent` into a shared mount so private mount isolation is exercised.
    for args in [
        vec!["--bind", parent.to_str().unwrap(), parent.to_str().unwrap()],
        vec!["--make-private", parent.to_str().unwrap()],
        vec!["--make-shared", parent.to_str().unwrap()],
    ] {
        let status = Command::new("/usr/bin/mount").args(args).status().unwrap();
        assert!(status.success());
    }
    struct Guard(PathBuf, PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/umount")
                .args(["-l", self.1.to_str().unwrap()])
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("/usr/bin/umount")
                .args(["-l", self.0.to_str().unwrap()])
                .stderr(Stdio::null())
                .status();
        }
    }
    let _g = Guard(parent.clone(), state.clone());

    let pre = inspect_state_mount(&state, 0).unwrap();
    assert!(!pre.is_dedicated_mount);
    assert!(!pre.is_non_propagating);

    let mounted = ensure_private_state_mount(&state, 0, true).await.unwrap();
    assert!(mounted.is_valid_private_state_mount());
    assert!(mounted.unique_mount_id.is_some());

    // Idempotent re-check returns the same unique mount identity.
    let again = ensure_private_state_mount(&state, 0, true).await.unwrap();
    assert_eq!(again.unique_mount_id, mounted.unique_mount_id);

    // Reject a dedicated mount lacking private propagation / nosuid,nodev,noexec.
    let bad = parent.join("unsafe-bind");
    fs::create_dir(&bad).unwrap();
    fs::set_permissions(&bad, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        Command::new("/usr/bin/mount")
            .args(["--bind", bad.to_str().unwrap(), bad.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let bad_res = ensure_private_state_mount(&bad, 0, true).await;
    let _ = Command::new("/usr/bin/umount")
        .args([bad.to_str().unwrap()])
        .status();
    assert!(matches!(bad_res, Err(InstallError::StateMountInvalid)));

    // Bind a real nsfs namespace inside `state/provisioned-netns` and confirm
    // unmount_private_state_mount refuses while active anchor exists.
    let netns_dir = state.join("provisioned-netns");
    fs::create_dir(&netns_dir).unwrap();
    fs::set_permissions(&netns_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap()
        .trim()
        .replace('-', "")
        .to_ascii_lowercase();
    let anchor = netns_dir.join(format!("{boot}-1-1.net"));
    fs::File::create(&anchor).unwrap();
    fs::set_permissions(&anchor, fs::Permissions::from_mode(0o600)).unwrap();

    let mut keeper = Command::new("/usr/bin/unshare")
        .args(["--net", "/usr/bin/sleep", "30"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let keeper_net = format!("/proc/{}/ns/net", keeper.id());
    for _ in 0..50 {
        if fs::read_link(&keeper_net).ok() != fs::read_link("/proc/self/ns/net").ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(
        Command::new("/usr/bin/mount")
            .args(["--bind", &keeper_net, anchor.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let _ = keeper.kill();
    let _ = keeper.wait();

    // Unmount refuses while nsfs anchor exists!
    assert!(matches!(
        unmount_private_state_mount(&state, 0).await,
        Err(InstallError::RecoveryRequired)
    ));

    // Clean nsfs anchor and placeholder, then verify non-lazy unmount succeeds.
    assert!(
        Command::new("/usr/bin/umount")
            .args(["--", anchor.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    fs::remove_file(&anchor).unwrap();
    fs::remove_dir(&netns_dir).unwrap();

    assert!(unmount_private_state_mount(&state, 0).await.unwrap());
    let post = inspect_state_mount(&state, 0).unwrap();
    assert!(!post.is_dedicated_mount);
}

struct UserServiceCleanupGuard {
    unit_name: String,
    paths: NetworkHelperInstallPaths,
}

impl Drop for UserServiceCleanupGuard {
    fn drop(&mut self) {
        for args in [
            vec!["--user", "stop", &self.unit_name],
            vec!["--user", "reset-failed", &self.unit_name],
            vec!["--user", "disable", "--runtime", &self.unit_name],
        ] {
            let _ = Command::new("/usr/bin/systemctl")
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = fs::remove_file(self.paths.service_unit_path());
        let _ = fs::remove_file(self.paths.mount_unit_path());
        let _ = fs::remove_file(self.paths.slice_unit_path());
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "daemon-reload"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[tokio::test]
#[ignore = "Part B of qa_native_helper_packaging.sh; requires ROXI_QA_FIXTURE_HELPER_BIN and real user systemd"]
async fn actual_systemd_helper_packaging_lifecycle_and_sigkill() {
    if rustix::process::geteuid().is_root() {
        panic!("Run Part B as ordinary user");
    }
    let fixture_bin = PathBuf::from(
        std::env::var_os("ROXI_QA_FIXTURE_HELPER_BIN")
            .expect("ROXI_QA_FIXTURE_HELPER_BIN must be set"),
    );

    // 1. Validate the EXACT rendered production units via systemd-analyze verify.
    let analyze_dir = tempfile::tempdir().unwrap();
    let prod_units = NetworkHelperInstallPaths::production_host()
        .render_units(1000, 1000)
        .unwrap();
    let prod_svc = analyze_dir.path().join("roxiproxy-network-helper.service");
    let prod_mnt = analyze_dir
        .path()
        .join("var-lib-roxiproxy-network\\x2dhelper.mount");
    let prod_slc = analyze_dir.path().join("roxiproxy.slice");
    fs::write(&prod_svc, &prod_units.service_unit).unwrap();
    fs::write(&prod_mnt, &prod_units.mount_unit).unwrap();
    fs::write(&prod_slc, &prod_units.slice_unit).unwrap();
    let verify_out = Command::new("/usr/bin/systemd-analyze")
        .args(["verify", "--man=no"])
        .arg(&prod_mnt)
        .arg(&prod_svc)
        .arg(&prod_slc)
        .output()
        .unwrap();
    let verify_stderr = String::from_utf8_lossy(&verify_out.stderr);
    for line in verify_stderr.lines() {
        assert!(
            line.contains("Command /usr/lib/roxiproxy/roxiproxy-network-helper is not executable"),
            "Unexpected systemd-analyze warning/error: {line}"
        );
    }

    // 2. Prepare signed 0.1.0, 0.1.1 (real fixture_systemd_helper ELFs), and broken 0.1.2 (/usr/bin/false).
    let root_tmp = tempfile::Builder::new()
        .prefix("roxiproxy-rp06b03e-")
        .tempdir()
        .unwrap();
    let root = root_tmp.path().canonicalize().unwrap();
    let base_elf = fs::read(&fixture_bin).unwrap();
    let mut v010_bytes = base_elf.clone();
    v010_bytes.extend_from_slice(b"ROXI_QA_0_1_0");
    let mut v011_bytes = base_elf;
    v011_bytes.extend_from_slice(b"ROXI_QA_0_1_1");
    let broken_bytes = fs::read("/usr/bin/false").unwrap();

    let key = generate_key();
    let (b010, p010, sha010) = build_signed_bundle(&root, "0.1.0", &v010_bytes, &key);
    let (b011, p011, sha011) = build_signed_bundle(&root, "0.1.1", &v011_bytes, &key);
    let (b012, p012, _sha012) = build_signed_bundle(&root, "0.1.2", &broken_bytes, &key);

    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    let xdg_runtime = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
    let runtime_systemd = xdg_runtime.join("systemd/user");
    fs::create_dir_all(&runtime_systemd).unwrap();

    let suffix = format!(
        "roxiproxy-rp06b03e-{}",
        root.file_name().unwrap().to_str().unwrap()
    );
    let mut paths = test_fixture_paths(&root);
    paths.unit_dir = runtime_systemd;
    paths.service_unit_name = format!("{suffix}.service");
    paths.slice_unit_name = format!("{suffix}.slice");
    paths.test_service_unit_override = Some(format!(
        "[Unit]\nDescription=RoxiProxy RP-06B.06B.03E isolated helper fixture\n\n[Service]\nType=simple\nExecStart={} --socket {} --state-dir {}\nRestart=on-failure\nRestartSec=200ms\nTimeoutStopSec=5s\nNoNewPrivileges=yes\n\n[Install]\nWantedBy=default.target\n",
        paths.live_binary.display(),
        paths.socket_path.display(),
        paths.state_dir.display(),
    ));

    let _cleanup = UserServiceCleanupGuard {
        unit_name: paths.service_unit_name.clone(),
        paths: paths.clone(),
    };
    let controller = UserRuntimeSystemdController::default();

    // Missing consent fails closed.
    assert!(matches!(
        install_network_helper_with_controller(
            &paths,
            &b010,
            &p010,
            &HelperInstallRequest {
                allowed_uid: uid,
                socket_gid: gid,
                consent_confirmed: false,
            },
            &controller,
        )
        .await,
        Err(InstallError::ConsentRequired)
    ));

    // Install 0.1.0 against real systemd --user.
    let rep = install_network_helper_with_controller(
        &paths,
        &b010,
        &p010,
        &HelperInstallRequest {
            allowed_uid: uid,
            socket_gid: gid,
            consent_confirmed: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(rep.version, "0.1.0");
    assert_eq!(rep.sha256, sha010);
    let pid1 = rep.main_pid;
    assert!(pid1 > 0);

    // Real SIGKILL -> systemd automatic restart -> stale socket replaced -> live IPC healthy!
    kill_process(Pid::from_raw(pid1 as i32).unwrap(), Signal::KILL).unwrap();
    let recovered_probe = controller
        .probe_service_ready(
            &paths,
            &paths.service_unit_name,
            uid,
            &sha010,
            Some(pid1),
            None,
        )
        .await
        .unwrap();
    assert_ne!(recovered_probe.main_pid, pid1);
    assert!(!recovered_probe.routing_enabled && !recovered_probe.mutation_supported);
    let pid2 = recovered_probe.main_pid;

    // Explicit systemctl restart -> new PID.
    controller
        .restart_unit(&paths.service_unit_name)
        .await
        .unwrap();
    let restart_probe = controller
        .probe_service_ready(
            &paths,
            &paths.service_unit_name,
            uid,
            &sha010,
            Some(pid2),
            None,
        )
        .await
        .unwrap();
    assert_ne!(restart_probe.main_pid, pid2);

    // Upgrade 0.1.0 -> 0.1.1 -> verifies new PID and new /proc/<pid>/exe SHA-256!
    let up = upgrade_network_helper_with_controller(
        &paths,
        &b011,
        &p011,
        &HelperUpgradeRequest {
            allowed_uid: uid,
            socket_gid: gid,
            consent_confirmed: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(up.active_version, "0.1.1");
    assert_eq!(up.sha256, sha011);
    assert_ne!(up.main_pid, restart_probe.main_pid);

    // Failed upgrade to broken ELF 0.1.2 (/usr/bin/false) -> automatic rollback to 0.1.1!
    let fail_up = upgrade_network_helper_with_controller(
        &paths,
        &b012,
        &p012,
        &HelperUpgradeRequest {
            allowed_uid: uid,
            socket_gid: gid,
            consent_confirmed: true,
        },
        &controller,
    )
    .await;
    assert!(matches!(fail_up, Err(InstallError::ActivationRolledBack)));
    let after_rollback_probe = controller
        .probe_service_ready(&paths, &paths.service_unit_name, uid, &sha011, None, None)
        .await
        .unwrap();
    assert_eq!(after_rollback_probe.binary_sha256, sha011);

    // Explicit rollback 0.1.1 -> 0.1.0.
    let rb = rollback_network_helper_with_controller(
        &paths,
        &p010,
        &HelperRollbackRequest {
            target_version: "0.1.0".into(),
            allowed_uid: uid,
            socket_gid: gid,
            consent_confirmed: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(rb.active_version, "0.1.0");
    assert_eq!(rb.sha256, sha010);

    // Simulated mid-upgrade crash -> explicit recover restores 0.1.0 and systemd readiness.
    controller
        .crash_after_switch
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        upgrade_network_helper_with_controller(
            &paths,
            &b011,
            &p011,
            &HelperUpgradeRequest {
                allowed_uid: uid,
                socket_gid: gid,
                consent_confirmed: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::ServiceCommand)
    ));
    controller
        .crash_after_switch
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        recover_network_helper_with_controller(
            &paths,
            &HelperRecoverRequest {
                consent_confirmed: false,
            },
            &controller,
        )
        .await,
        Err(InstallError::ConsentRequired)
    ));
    let rec = recover_network_helper_with_controller(
        &paths,
        &HelperRecoverRequest {
            consent_confirmed: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(rec.outcome, HelperRecoveryOutcome::RestoredPreviousVersion);
    assert_eq!(rec.active_version.as_deref(), Some("0.1.0"));

    // Unresolved ownership journal blocks uninstall; tampered unit file blocks uninstall.
    write_non_empty_ownership_journal(&paths.state_dir, uid);
    assert!(matches!(
        uninstall_network_helper_with_controller(
            &paths,
            &HelperUninstallRequest {
                consent_confirmed: true,
                remove_empty_state_dir: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::RecoveryRequired)
    ));
    fs::remove_file(paths.state_dir.join("ownership.json")).unwrap();

    let svc_path = paths.service_unit_path();
    let orig_svc = fs::read(&svc_path).unwrap();
    let mut tampered_svc = orig_svc.clone();
    tampered_svc.extend_from_slice(b"\n# foreign\n");
    write_atomic_regular_file(&svc_path, &tampered_svc, 0o644, uid, true).unwrap();
    assert!(matches!(
        uninstall_network_helper_with_controller(
            &paths,
            &HelperUninstallRequest {
                consent_confirmed: true,
                remove_empty_state_dir: true,
            },
            &controller,
        )
        .await,
        Err(InstallError::ServiceConflict)
    ));
    write_atomic_regular_file(&svc_path, &orig_svc, 0o644, uid, true).unwrap();
    controller.daemon_reload().await.unwrap();

    // Clean uninstall removes binary, staged versions, units, state_dir, and unloads systemd unit.
    let un = uninstall_network_helper_with_controller(
        &paths,
        &HelperUninstallRequest {
            consent_confirmed: true,
            remove_empty_state_dir: true,
        },
        &controller,
    )
    .await
    .unwrap();
    assert_eq!(un.removed_version, "0.1.0");
    assert!(un.unmounted_state_dir);
    assert!(un.removed_state_dir);
    let end_state = controller
        .inspect_unit(&paths.service_unit_name)
        .await
        .unwrap();
    assert!(end_state.absent());
}
