use super::common::{unit_hashes, verify_installed_artifacts, write_managed_units};
use crate::{
    errors::InstallError,
    network_helper::{
        adapters::{
            filesystem::{
                load_staged_version_binary, require_privileged_controller, stage_helper_version,
                write_atomic_regular_file,
            },
            journal::HelperPackagingStore,
            state_inspection::require_clean_helper_state_dir,
        },
        contracts::HelperSystemController,
        dto::{HelperUpgradeReport, HelperUpgradeRequest},
        models::{
            HELPER_TRANSACTION_SCHEMA_VERSION, HelperTransactionIntent, HelperTransactionOp,
            HelperTransactionPhase, InstalledHelperRecord, NetworkHelperInstallPaths,
        },
    },
};
use roxiproxy_release::{actions::verify_network_helper, models::NetworkHelperTrustPolicy};
use std::path::Path;

/// Production entrypoint for consented `roxiproxy-network-helper` upgrade.
pub async fn upgrade_network_helper(
    release_dir: &Path,
    policy: &NetworkHelperTrustPolicy,
    request: &HelperUpgradeRequest,
) -> Result<HelperUpgradeReport, InstallError> {
    upgrade_network_helper_with_controller(
        &NetworkHelperInstallPaths::production_host(),
        release_dir,
        policy,
        request,
        &crate::network_helper::adapters::systemd_controller::HostSystemdController,
    )
    .await
}

/// Transactional helper upgrade with automatic fallback to previous version if readiness fails.
pub async fn upgrade_network_helper_with_controller(
    paths: &NetworkHelperInstallPaths,
    release_dir: &Path,
    policy: &NetworkHelperTrustPolicy,
    request: &HelperUpgradeRequest,
    controller: &dyn HelperSystemController,
) -> Result<HelperUpgradeReport, InstallError> {
    if !request.consent_confirmed {
        return Err(InstallError::ConsentRequired);
    }
    if request.allowed_uid == 0 || request.socket_gid == 0 {
        return Err(InstallError::InvalidPaths);
    }
    let owner_uid = require_privileged_controller(paths.fixture)?;
    paths.validate()?;

    let verified = verify_network_helper(release_dir, policy)?;
    let target_ver = semver::Version::parse(&verified.version)
        .map_err(|_| InstallError::ManagedReleaseInvalid)?;

    let store = HelperPackagingStore::open(&paths.packaging_dir, owner_uid, paths.fixture)?;
    store.require_no_transaction()?;
    let record = store
        .read_installed()?
        .ok_or(InstallError::ManagedReleaseInvalid)?;

    let active_ver =
        semver::Version::parse(&record.active_version).map_err(|_| InstallError::InvalidJournal)?;
    if target_ver <= active_ver {
        return Err(InstallError::DowngradeForbidden);
    }

    verify_installed_artifacts(paths, &record, owner_uid, controller).await?;
    let previous_binary = load_staged_version_binary(
        &paths.versions_dir,
        &record.active_version,
        &record.active_sha256,
        owner_uid,
    )?;
    require_clean_helper_state_dir(&paths.state_dir, owner_uid)?;

    let state_mount = controller
        .inspect_state_mount(&paths.state_dir, owner_uid)
        .await?;
    if !state_mount.is_valid_private_state_mount() {
        return Err(InstallError::StateMountInvalid);
    }

    let prev_units = paths.render_units(record.allowed_uid, record.socket_gid)?;
    let prev_hashes = unit_hashes(&prev_units);
    if prev_hashes.service != record.service_unit_sha256
        || prev_hashes.mount != record.mount_unit_sha256
        || prev_hashes.slice != record.slice_unit_sha256
    {
        return Err(InstallError::ServiceConflict);
    }

    let target_units = paths.render_units(request.allowed_uid, request.socket_gid)?;
    let target_hashes = unit_hashes(&target_units);
    let prior_pid = {
        let u = controller.inspect_unit(&paths.service_unit_name).await?;
        (u.pid > 0).then_some(u.pid)
    };

    let _staged_dir =
        stage_helper_version(&paths.versions_dir, &verified, owner_uid, paths.fixture)?;

    let mut intent = HelperTransactionIntent {
        schema_version: HELPER_TRANSACTION_SCHEMA_VERSION,
        operation: HelperTransactionOp::Upgrade,
        phase: HelperTransactionPhase::Staged,
        generation: record.generation + 1,
        previous_version: Some(record.active_version.clone()),
        target_version: Some(verified.version.clone()),
        previous_sha256: Some(record.active_sha256.clone()),
        target_sha256: Some(verified.sha256.clone()),
        allowed_uid: request.allowed_uid,
        socket_gid: request.socket_gid,
        mounted_by_transaction: false,
        previous_service_unit_sha256: Some(record.service_unit_sha256.clone()),
        previous_mount_unit_sha256: Some(record.mount_unit_sha256.clone()),
        previous_slice_unit_sha256: Some(record.slice_unit_sha256.clone()),
        target_service_unit_sha256: Some(target_hashes.service.clone()),
        target_mount_unit_sha256: Some(target_hashes.mount.clone()),
        target_slice_unit_sha256: Some(target_hashes.slice.clone()),
    };
    store.begin_transaction(&intent)?;

    write_managed_units(paths, &target_units, owner_uid, true)?;
    intent.phase = HelperTransactionPhase::UnitsPublished;
    store.update_transaction(&intent)?;

    write_atomic_regular_file(&paths.live_binary, &verified.binary, 0o755, owner_uid, true)?;
    intent.phase = HelperTransactionPhase::Switched;
    store.update_transaction(&intent)?;

    // Crash hook simulates power/controller loss immediately after switching live artifacts.
    controller.after_switch_hook().await?;

    let probe_res: Result<_, InstallError> = async {
        controller.daemon_reload().await?;
        controller.restart_unit(&paths.service_unit_name).await?;
        controller
            .probe_service_ready(
                paths,
                &paths.service_unit_name,
                owner_uid,
                &verified.sha256,
                prior_pid,
                if paths.fixture {
                    None
                } else {
                    Some((request.allowed_uid, request.socket_gid))
                },
            )
            .await
    }
    .await;

    match probe_res {
        Ok(probe) => {
            let new_record = InstalledHelperRecord {
                schema_version: HELPER_TRANSACTION_SCHEMA_VERSION,
                generation: intent.generation,
                active_version: verified.version.clone(),
                active_sha256: verified.sha256.clone(),
                allowed_uid: request.allowed_uid,
                socket_gid: request.socket_gid,
                service_unit_sha256: target_hashes.service,
                mount_unit_sha256: target_hashes.mount,
                slice_unit_sha256: target_hashes.slice,
                state_dir: paths.state_dir.clone(),
                socket_path: paths.socket_path.clone(),
            };
            store.save_installed(&new_record)?;
            store.clear_transaction(&intent)?;
            Ok(HelperUpgradeReport {
                previous_version: record.active_version,
                active_version: verified.version,
                sha256: verified.sha256,
                main_pid: probe.main_pid,
                routing_enabled: probe.routing_enabled,
                mutation_supported: probe.mutation_supported,
            })
        }
        Err(_) => {
            let rollback_res: Result<(), InstallError> = async {
                write_managed_units(paths, &prev_units, owner_uid, true)?;
                write_atomic_regular_file(
                    &paths.live_binary,
                    &previous_binary,
                    0o755,
                    owner_uid,
                    true,
                )?;
                controller.daemon_reload().await?;
                controller.restart_unit(&paths.service_unit_name).await?;
                let _ = controller
                    .probe_service_ready(
                        paths,
                        &paths.service_unit_name,
                        owner_uid,
                        &record.active_sha256,
                        None,
                        if paths.fixture {
                            None
                        } else {
                            Some((record.allowed_uid, record.socket_gid))
                        },
                    )
                    .await?;
                Ok(())
            }
            .await;

            match rollback_res {
                Ok(()) => {
                    store.clear_transaction(&intent)?;
                    Err(InstallError::ActivationRolledBack)
                }
                Err(_) => {
                    intent.phase = HelperTransactionPhase::RollbackFailed;
                    let _ = store.update_transaction(&intent);
                    Err(InstallError::RollbackFailed)
                }
            }
        }
    }
}
