use crate::{
    adapters::{exists, sync_dir, systemd},
    errors::InstallError,
    network_helper::{
        actions::common::ensure_unit_dir,
        adapters::{
            filesystem::{remove_managed_regular_file, sha256_hex, write_atomic_regular_file},
            journal::{read_installed_readonly, read_transaction_readonly},
            systemd_controller::HostSystemdController,
        },
        contracts::{HelperSystemController, ProbeReadyRequest},
        dto::{HelperMutationDropinReport, HelperMutationDropinRequest},
        models::NetworkHelperInstallPaths,
    },
};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

pub const MUTATION_DROPIN_FILENAME: &str = "10-mutation.conf";

pub fn dropin_dir_path(paths: &NetworkHelperInstallPaths) -> PathBuf {
    paths
        .unit_dir
        .join(format!("{}.d", paths.service_unit_name))
}

pub fn mutation_dropin_path(paths: &NetworkHelperInstallPaths) -> PathBuf {
    dropin_dir_path(paths).join(MUTATION_DROPIN_FILENAME)
}

/// Read-only check for whether the opt-in `10-mutation.conf` drop-in is present.
pub fn is_mutation_dropin_installed(paths: &NetworkHelperInstallPaths) -> bool {
    matches!(fs::symlink_metadata(mutation_dropin_path(paths)), Ok(m) if m.is_file())
}

fn require_no_foreign_dropins(dir: &Path) -> Result<(), InstallError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_name() != MUTATION_DROPIN_FILENAME {
            return Err(InstallError::ServiceConflict);
        }
    }
    Ok(())
}

fn remove_empty_dropin_dir(dir: &Path) {
    if let Ok(()) = fs::remove_dir(dir)
        && let Some(parent) = dir.parent()
    {
        let _ = sync_dir(parent);
    }
}

/// Explicitly install the opt-in `RP-06B.07` drop-in override on top of an
/// already-installed capability-free `roxiproxy-network-helper` package.
/// On any failure after writing, automatically removes the drop-in and restores
/// capability-free v1 operation.
pub async fn enable_mutation_dropin_with_controller(
    paths: &NetworkHelperInstallPaths,
    owner_uid: u32,
    request: &HelperMutationDropinRequest,
    controller: &dyn HelperSystemController,
) -> Result<HelperMutationDropinReport, InstallError> {
    if !request.consent_confirmed {
        return Err(InstallError::ConsentRequired);
    }
    if !paths.fixture && rustix::process::geteuid().as_raw() != 0 {
        return Err(InstallError::RootRequired);
    }
    paths.validate()?;
    if request.allowed_uid == 0 || request.socket_gid == 0 {
        return Err(InstallError::InvalidPaths);
    }
    if read_transaction_readonly(&paths.packaging_dir, owner_uid)?.is_some() {
        return Err(InstallError::RecoveryRequired);
    }
    let installed = read_installed_readonly(&paths.packaging_dir, owner_uid)?
        .ok_or(InstallError::ManagedReleaseInvalid)?;
    let state_mount = controller
        .inspect_state_mount(&paths.state_dir, owner_uid)
        .await?;
    if !state_mount.is_valid_private_state_mount() {
        return Err(InstallError::StateMountInvalid);
    }

    let dropin_dir = dropin_dir_path(paths);
    let dropin_path = mutation_dropin_path(paths);
    require_no_foreign_dropins(&dropin_dir)?;
    let prior_unit = controller.inspect_unit(&paths.service_unit_name).await?;
    let prior_pid = (prior_unit.pid > 0).then_some(prior_unit.pid);

    let content =
        systemd::render_network_helper_mutation_dropin(&paths.state_dir, &paths.runtime_dir)?;
    let content_sha256 = sha256_hex(content.as_bytes());
    let had_existing = exists(&dropin_path)?;
    if had_existing {
        let existing = fs::read_to_string(&dropin_path)?;
        if existing != content {
            return Err(InstallError::ServiceConflict);
        }
    }

    ensure_unit_dir(&dropin_dir, owner_uid, paths.fixture)?;
    let created_now = !had_existing;
    if created_now {
        write_atomic_regular_file(&dropin_path, content.as_bytes(), 0o644, owner_uid, false)?;
    }

    let probe_peer = (!paths.fixture).then_some((request.allowed_uid, request.socket_gid));
    let outcome = async {
        controller.daemon_reload().await?;
        controller.start_unit(&paths.slice_unit_name).await?;
        controller.restart_unit(&paths.service_unit_name).await?;
        controller
            .probe_service_ready_with_dropin(ProbeReadyRequest {
                paths,
                unit_name: &paths.service_unit_name,
                expected_service_uid: owner_uid,
                expected_binary_sha256: &installed.active_sha256,
                prior_pid,
                probe_peer,
                expected_dropin: Some(&dropin_path),
            })
            .await
    }
    .await;

    match outcome {
        Ok(probe) => Ok(HelperMutationDropinReport {
            mutation_dropin_installed: true,
            dropin_path,
            dropin_sha256: Some(content_sha256),
            main_pid: probe.main_pid,
            routing_enabled: probe.routing_enabled,
            mutation_supported: probe.mutation_supported,
            mutation_disabled_confirmed: probe.mutation_disabled_confirmed,
        }),
        Err(err) => {
            if created_now {
                let _ = remove_managed_regular_file(&dropin_path, owner_uid, 0o644, None);
                remove_empty_dropin_dir(&dropin_dir);
                let _ = controller.daemon_reload().await;
                let _ = controller.restart_unit(&paths.service_unit_name).await;
            }
            Err(err)
        }
    }
}

/// Explicitly remove the opt-in `RP-06B.07` drop-in override and restore
/// capability-free v1 status operation.
pub async fn disable_mutation_dropin_with_controller(
    paths: &NetworkHelperInstallPaths,
    owner_uid: u32,
    request: &HelperMutationDropinRequest,
    controller: &dyn HelperSystemController,
) -> Result<HelperMutationDropinReport, InstallError> {
    if !request.consent_confirmed {
        return Err(InstallError::ConsentRequired);
    }
    if !paths.fixture && rustix::process::geteuid().as_raw() != 0 {
        return Err(InstallError::RootRequired);
    }
    paths.validate()?;
    if request.allowed_uid == 0 || request.socket_gid == 0 {
        return Err(InstallError::InvalidPaths);
    }
    if read_transaction_readonly(&paths.packaging_dir, owner_uid)?.is_some() {
        return Err(InstallError::RecoveryRequired);
    }
    let installed = read_installed_readonly(&paths.packaging_dir, owner_uid)?
        .ok_or(InstallError::ManagedReleaseInvalid)?;

    let dropin_dir = dropin_dir_path(paths);
    let dropin_path = mutation_dropin_path(paths);
    require_no_foreign_dropins(&dropin_dir)?;
    let prior_unit = controller.inspect_unit(&paths.service_unit_name).await?;
    let prior_pid = (prior_unit.pid > 0).then_some(prior_unit.pid);

    let _ = remove_managed_regular_file(&dropin_path, owner_uid, 0o644, None)?;
    remove_empty_dropin_dir(&dropin_dir);

    controller.daemon_reload().await?;
    controller.restart_unit(&paths.service_unit_name).await?;
    let probe_peer = (!paths.fixture).then_some((request.allowed_uid, request.socket_gid));
    let probe = controller
        .probe_service_ready(
            paths,
            &paths.service_unit_name,
            owner_uid,
            &installed.active_sha256,
            prior_pid,
            probe_peer,
        )
        .await?;

    Ok(HelperMutationDropinReport {
        mutation_dropin_installed: false,
        dropin_path,
        dropin_sha256: None,
        main_pid: probe.main_pid,
        routing_enabled: probe.routing_enabled,
        mutation_supported: probe.mutation_supported,
        mutation_disabled_confirmed: probe.mutation_disabled_confirmed,
    })
}

pub async fn enable_mutation_dropin(
    request: &HelperMutationDropinRequest,
) -> Result<HelperMutationDropinReport, InstallError> {
    enable_mutation_dropin_with_controller(
        &NetworkHelperInstallPaths::production_host(),
        0,
        request,
        &HostSystemdController,
    )
    .await
}

pub async fn disable_mutation_dropin(
    request: &HelperMutationDropinRequest,
) -> Result<HelperMutationDropinReport, InstallError> {
    disable_mutation_dropin_with_controller(
        &NetworkHelperInstallPaths::production_host(),
        0,
        request,
        &HostSystemdController,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_helper::{
        adapters::journal::HelperPackagingStore,
        contracts::{ControllerFuture, HelperReadinessProbe, HelperUnitState},
        models::{HELPER_TRANSACTION_SCHEMA_VERSION, InstalledHelperRecord, StateMountInspection},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    struct MockController {
        fail_probe: Arc<AtomicBool>,
        restarts: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl HelperSystemController for MockController {
        fn daemon_reload(&self) -> ControllerFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }
        fn inspect_unit<'a>(&'a self, _: &'a str) -> ControllerFuture<'a, HelperUnitState> {
            Box::pin(async {
                Ok(HelperUnitState {
                    load: "loaded".into(),
                    active: "active".into(),
                    fragment: "/tmp/test.service".into(),
                    dropins: String::new(),
                    reload: "no".into(),
                    pid: 100,
                    unit_file_state: "enabled".into(),
                })
            })
        }
        fn enable_unit<'a>(&'a self, _: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn disable_unit<'a>(&'a self, _: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn start_unit<'a>(&'a self, _: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn restart_unit<'a>(&'a self, _: &'a str) -> ControllerFuture<'a, ()> {
            self.restarts.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
        fn stop_unit<'a>(&'a self, _: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn reset_failed<'a>(&'a self, _: &'a str) -> ControllerFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn ensure_state_mount<'a>(
            &'a self,
            _: &'a Path,
            _: u32,
        ) -> ControllerFuture<'a, StateMountInspection> {
            unreachable!()
        }
        fn inspect_state_mount<'a>(
            &'a self,
            _: &'a Path,
            _: u32,
        ) -> ControllerFuture<'a, StateMountInspection> {
            Box::pin(async {
                Ok(StateMountInspection {
                    mount_id: 1,
                    unique_mount_id: Some(1),
                    mount_point: "/tmp/state".into(),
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
        fn unmount_state_mount<'a>(&'a self, _: &'a Path, _: u32) -> ControllerFuture<'a, bool> {
            unreachable!()
        }
        fn probe_service_ready<'a>(
            &'a self,
            _: &'a NetworkHelperInstallPaths,
            _: &'a str,
            _: u32,
            sha: &'a str,
            _: Option<u32>,
            _: Option<(u32, u32)>,
        ) -> ControllerFuture<'a, HelperReadinessProbe> {
            let fail = self.fail_probe.load(Ordering::SeqCst);
            let sha = sha.to_owned();
            Box::pin(async move {
                if fail {
                    return Err(InstallError::ServiceNotReady);
                }
                Ok(HelperReadinessProbe {
                    main_pid: 202,
                    binary_sha256: sha,
                    routing_enabled: false,
                    mutation_supported: false,
                    mutation_disabled_confirmed: true,
                })
            })
        }
    }

    fn fixture_paths(root: &Path) -> NetworkHelperInstallPaths {
        let install_root = root.join("lib");
        let unit_dir = root.join("units");
        let state_dir = root.join("state");
        let packaging_dir = root.join("packaging");
        let runtime_dir = root.join("runtime");
        for d in [
            &install_root,
            &unit_dir,
            &state_dir,
            &packaging_dir,
            &runtime_dir,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let mount_unit_name = systemd::systemd_mount_unit_name(&state_dir).unwrap();
        NetworkHelperInstallPaths {
            versions_dir: install_root.join("versions"),
            live_binary: install_root.join("roxiproxy-network-helper"),
            install_root,
            unit_dir,
            service_unit_name: "roxiproxy-network-helper.service".into(),
            mount_unit_name,
            slice_unit_name: "roxiproxy.slice".into(),
            state_dir,
            packaging_dir,
            socket_path: runtime_dir.join("network-helper.sock"),
            runtime_dir,
            fixture: true,
            test_service_unit_override: None,
        }
    }

    #[tokio::test]
    async fn enable_rolls_back_on_probe_failure_and_roundtrips_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let paths = fixture_paths(&root);
        let uid = rustix::process::geteuid().as_raw();
        let rec = InstalledHelperRecord {
            schema_version: HELPER_TRANSACTION_SCHEMA_VERSION,
            generation: 1,
            active_version: "0.1.1".into(),
            active_sha256: "aa".repeat(32),
            allowed_uid: 1000,
            socket_gid: 1000,
            service_unit_sha256: "bb".repeat(32),
            mount_unit_sha256: "cc".repeat(32),
            slice_unit_sha256: "dd".repeat(32),
            state_dir: paths.state_dir.clone(),
            socket_path: paths.socket_path.clone(),
        };
        fs::set_permissions(
            &paths.packaging_dir,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        HelperPackagingStore::open(&paths.packaging_dir, uid, true)
            .unwrap()
            .save_installed(&rec)
            .unwrap();

        let req = HelperMutationDropinRequest {
            allowed_uid: 1000,
            socket_gid: 1000,
            consent_confirmed: true,
        };
        let fail_probe = Arc::new(AtomicBool::new(true));
        let restarts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ctrl = MockController {
            fail_probe: fail_probe.clone(),
            restarts: restarts.clone(),
        };

        // Failed readiness probe removes 10-mutation.conf and restores v1.
        let err = enable_mutation_dropin_with_controller(&paths, uid, &req, &ctrl)
            .await
            .unwrap_err();
        assert!(matches!(err, InstallError::ServiceNotReady));
        assert!(!is_mutation_dropin_installed(&paths));
        assert!(!dropin_dir_path(&paths).exists());
        assert_eq!(restarts.load(Ordering::SeqCst), 2);

        // Foreign drop-in refuses cleanly without touching it.
        let dropin_dir = dropin_dir_path(&paths);
        fs::create_dir_all(&dropin_dir).unwrap();
        fs::write(dropin_dir.join("99-foreign.conf"), "[Service]\n").unwrap();
        let err = enable_mutation_dropin_with_controller(&paths, uid, &req, &ctrl)
            .await
            .unwrap_err();
        assert!(matches!(err, InstallError::ServiceConflict));
        fs::remove_file(dropin_dir.join("99-foreign.conf")).unwrap();
        fs::remove_dir(&dropin_dir).unwrap();

        // Successful enable then disable round-trip.
        fail_probe.store(false, Ordering::SeqCst);
        let enabled = enable_mutation_dropin_with_controller(&paths, uid, &req, &ctrl)
            .await
            .unwrap();
        assert!(enabled.mutation_dropin_installed);
        assert!(enabled.mutation_disabled_confirmed);
        assert!(is_mutation_dropin_installed(&paths));

        let disabled = disable_mutation_dropin_with_controller(&paths, uid, &req, &ctrl)
            .await
            .unwrap();
        assert!(!disabled.mutation_dropin_installed);
        assert!(disabled.mutation_disabled_confirmed);
        assert!(!is_mutation_dropin_installed(&paths));
        assert!(!dropin_dir_path(&paths).exists());
    }
}
