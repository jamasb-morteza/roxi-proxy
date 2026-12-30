use super::common::{
    cleanup_failed_install, ensure_unit_dir, unit_hashes, verify_absent_before_install,
    write_managed_units,
};
use crate::{
    errors::InstallError,
    network_helper::{
        adapters::{
            filesystem::{
                ensure_trusted_helper_directory, require_privileged_controller,
                stage_helper_version, write_atomic_regular_file,
            },
            journal::HelperPackagingStore,
        },
        contracts::HelperSystemController,
        dto::{HelperInstallReport, HelperInstallRequest},
        models::{
            HELPER_TRANSACTION_SCHEMA_VERSION, HelperTransactionIntent, HelperTransactionOp,
            HelperTransactionPhase, InstalledHelperRecord, NetworkHelperInstallPaths,
        },
    },
};
use roxiproxy_release::{actions::verify_network_helper, models::NetworkHelperTrustPolicy};
use std::path::Path;

/// Production entrypoint for consented host-root `roxiproxy-network-helper` installation.
pub async fn install_network_helper(
    release_dir: &Path,
    policy: &NetworkHelperTrustPolicy,
    request: &HelperInstallRequest,
) -> Result<HelperInstallReport, InstallError> {
    install_network_helper_with_controller(
        &NetworkHelperInstallPaths::production_host(),
        release_dir,
        policy,
        request,
        &crate::network_helper::adapters::systemd_controller::HostSystemdController,
    )
    .await
}

/// Transactional, fail-closed installation over any `HelperSystemController`.
pub async fn install_network_helper_with_controller(
    paths: &NetworkHelperInstallPaths,
    release_dir: &Path,
    policy: &NetworkHelperTrustPolicy,
    request: &HelperInstallRequest,
    controller: &dyn HelperSystemController,
) -> Result<HelperInstallReport, InstallError> {
    if !request.consent_confirmed {
        return Err(InstallError::ConsentRequired);
    }
    if request.allowed_uid == 0 || request.socket_gid == 0 {
        return Err(InstallError::InvalidPaths);
    }
    let owner_uid = require_privileged_controller(paths.fixture)?;
    paths.validate()?;

    let verified = verify_network_helper(release_dir, policy)?;
    let units = paths.render_units(request.allowed_uid, request.socket_gid)?;
    let hashes = unit_hashes(&units);

    let store = HelperPackagingStore::open(&paths.packaging_dir, owner_uid, paths.fixture)?;
    store.require_no_transaction()?;
    if store.read_installed()?.is_some() {
        return Err(InstallError::UpgradeRequired);
    }

    verify_absent_before_install(paths, controller).await?;
    ensure_trusted_helper_directory(&paths.install_root, owner_uid, 0o755, paths.fixture)?;
    ensure_trusted_helper_directory(&paths.versions_dir, owner_uid, 0o755, paths.fixture)?;
    ensure_unit_dir(&paths.unit_dir, owner_uid, paths.fixture)?;
    ensure_trusted_helper_directory(&paths.state_dir, owner_uid, 0o700, paths.fixture)?;

    let _staged_dir =
        stage_helper_version(&paths.versions_dir, &verified, owner_uid, paths.fixture)?;

    let mount_before = controller
        .inspect_state_mount(&paths.state_dir, owner_uid)
        .await?;
    if mount_before.is_dedicated_mount && !mount_before.is_valid_private_state_mount() {
        return Err(InstallError::StateMountInvalid);
    }

    let mut intent = HelperTransactionIntent {
        schema_version: HELPER_TRANSACTION_SCHEMA_VERSION,
        operation: HelperTransactionOp::Install,
        phase: HelperTransactionPhase::Staged,
        generation: 1,
        previous_version: None,
        target_version: Some(verified.version.clone()),
        previous_sha256: None,
        target_sha256: Some(verified.sha256.clone()),
        allowed_uid: request.allowed_uid,
        socket_gid: request.socket_gid,
        mounted_by_transaction: !mount_before.is_dedicated_mount,
        previous_service_unit_sha256: None,
        previous_mount_unit_sha256: None,
        previous_slice_unit_sha256: None,
        target_service_unit_sha256: Some(hashes.service.clone()),
        target_mount_unit_sha256: Some(hashes.mount.clone()),
        target_slice_unit_sha256: Some(hashes.slice.clone()),
    };
    store.begin_transaction(&intent)?;

    let prepare_res: Result<(), InstallError> = async {
        let mount = controller
            .ensure_state_mount(&paths.state_dir, owner_uid)
            .await?;
        if !mount.is_valid_private_state_mount() {
            return Err(InstallError::StateMountInvalid);
        }

        write_managed_units(paths, &units, owner_uid, false)?;
        intent.phase = HelperTransactionPhase::UnitsPublished;
        store.update_transaction(&intent)?;

        write_atomic_regular_file(
            &paths.live_binary,
            &verified.binary,
            0o755,
            owner_uid,
            false,
        )?;
        intent.phase = HelperTransactionPhase::Switched;
        store.update_transaction(&intent)?;
        Ok(())
    }
    .await;

    if let Err(err) = prepare_res {
        if cleanup_failed_install(paths, owner_uid, intent.mounted_by_transaction, controller)
            .await
            .is_err()
        {
            intent.phase = HelperTransactionPhase::RollbackFailed;
            let _ = store.update_transaction(&intent);
            return Err(InstallError::RollbackFailed);
        }
        let _ = store.clear_transaction(&intent);
        return Err(err);
    }

    // Crash hook simulates controller loss right after switching live artifacts.
    controller.after_switch_hook().await?;

    let activate_res: Result<_, InstallError> = async {
        controller.daemon_reload().await?;
        controller.enable_unit(&paths.mount_unit_name).await?;
        controller.enable_unit(&paths.service_unit_name).await?;
        controller.start_unit(&paths.service_unit_name).await?;

        controller
            .probe_service_ready(
                paths,
                &paths.service_unit_name,
                owner_uid,
                &verified.sha256,
                None,
                if paths.fixture {
                    None
                } else {
                    Some((request.allowed_uid, request.socket_gid))
                },
            )
            .await
    }
    .await;

    match activate_res {
        Ok(probe) => {
            let record = InstalledHelperRecord {
                schema_version: HELPER_TRANSACTION_SCHEMA_VERSION,
                generation: 1,
                active_version: verified.version.clone(),
                active_sha256: verified.sha256.clone(),
                allowed_uid: request.allowed_uid,
                socket_gid: request.socket_gid,
                service_unit_sha256: hashes.service,
                mount_unit_sha256: hashes.mount,
                slice_unit_sha256: hashes.slice,
                state_dir: paths.state_dir.clone(),
                socket_path: paths.socket_path.clone(),
            };
            store.save_installed(&record)?;
            store.clear_transaction(&intent)?;
            Ok(HelperInstallReport {
                version: verified.version,
                sha256: verified.sha256,
                main_pid: probe.main_pid,
                service_unit: paths.service_unit_name.clone(),
                mount_unit: paths.mount_unit_name.clone(),
                routing_enabled: probe.routing_enabled,
                mutation_supported: probe.mutation_supported,
            })
        }
        Err(err) => {
            if cleanup_failed_install(paths, owner_uid, intent.mounted_by_transaction, controller)
                .await
                .is_err()
            {
                intent.phase = HelperTransactionPhase::RollbackFailed;
                let _ = store.update_transaction(&intent);
                return Err(InstallError::RollbackFailed);
            }
            let _ = store.clear_transaction(&intent);
            Err(err)
        }
    }
}
