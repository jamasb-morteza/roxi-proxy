use super::common::{
    cleanup_failed_install, remove_managed_units_best_effort, unit_hashes, write_managed_units,
};
use crate::{
    errors::InstallError,
    network_helper::{
        adapters::{
            filesystem::{
                cleanup_managed_versions_dir, load_staged_version_binary,
                remove_managed_regular_file, require_privileged_controller,
                write_atomic_regular_file,
            },
            journal::HelperPackagingStore,
            state_inspection::require_clean_helper_state_dir,
        },
        contracts::HelperSystemController,
        dto::{HelperRecoverRequest, HelperRecoveryOutcome, HelperRecoveryReport},
        models::{HelperTransactionOp, HelperTransactionPhase, NetworkHelperInstallPaths},
    },
};

/// Production entrypoint for recovering an interrupted privileged helper packaging transaction.
pub async fn recover_network_helper(
    request: &HelperRecoverRequest,
) -> Result<HelperRecoveryReport, InstallError> {
    recover_network_helper_with_controller(
        &NetworkHelperInstallPaths::production_host(),
        request,
        &crate::network_helper::adapters::systemd_controller::HostSystemdController,
    )
    .await
}

pub async fn recover_network_helper_with_controller(
    paths: &NetworkHelperInstallPaths,
    request: &HelperRecoverRequest,
    controller: &dyn HelperSystemController,
) -> Result<HelperRecoveryReport, InstallError> {
    if !request.consent_confirmed {
        return Err(InstallError::ConsentRequired);
    }
    let owner_uid = require_privileged_controller(paths.fixture)?;
    paths.validate()?;

    let store = HelperPackagingStore::open(&paths.packaging_dir, owner_uid, paths.fixture)?;
    let Some(mut intent) = store.read_transaction()? else {
        return Ok(HelperRecoveryReport {
            outcome: HelperRecoveryOutcome::NoRecoveryNeeded,
            recovered_operation: None,
            active_version: store.read_installed()?.map(|r| r.active_version),
            main_pid: None,
        });
    };

    match intent.operation {
        HelperTransactionOp::Install => {
            if let Err(err) =
                cleanup_failed_install(paths, owner_uid, intent.mounted_by_transaction, controller)
                    .await
            {
                intent.phase = HelperTransactionPhase::RollbackFailed;
                let _ = store.update_transaction(&intent);
                return Err(err);
            }
            let _ = cleanup_managed_versions_dir(&paths.versions_dir, owner_uid);
            store.clear_transaction(&intent)?;
            Ok(HelperRecoveryReport {
                outcome: HelperRecoveryOutcome::RolledBackToClean,
                recovered_operation: Some(HelperTransactionOp::Install),
                active_version: None,
                main_pid: None,
            })
        }
        HelperTransactionOp::Upgrade | HelperTransactionOp::Rollback => {
            let record = store
                .read_installed()?
                .ok_or(InstallError::InvalidJournal)?;
            let prev_version = intent
                .previous_version
                .clone()
                .ok_or(InstallError::InvalidJournal)?;
            let prev_sha = intent
                .previous_sha256
                .clone()
                .ok_or(InstallError::InvalidJournal)?;
            if prev_version != record.active_version || prev_sha != record.active_sha256 {
                return Err(InstallError::InvalidJournal);
            }

            let prev_binary = load_staged_version_binary(
                &paths.versions_dir,
                &prev_version,
                &prev_sha,
                owner_uid,
            )?;
            let prev_units = paths.render_units(record.allowed_uid, record.socket_gid)?;
            let prev_hashes = unit_hashes(&prev_units);
            if Some(&prev_hashes.service) != intent.previous_service_unit_sha256.as_ref()
                || Some(&prev_hashes.mount) != intent.previous_mount_unit_sha256.as_ref()
                || Some(&prev_hashes.slice) != intent.previous_slice_unit_sha256.as_ref()
            {
                return Err(InstallError::InvalidJournal);
            }

            let restore_res = async {
                write_managed_units(paths, &prev_units, owner_uid, true)?;
                write_atomic_regular_file(
                    &paths.live_binary,
                    &prev_binary,
                    0o755,
                    owner_uid,
                    true,
                )?;
                controller.daemon_reload().await?;
                controller.restart_unit(&paths.service_unit_name).await?;
                controller
                    .probe_service_ready(
                        paths,
                        &paths.service_unit_name,
                        owner_uid,
                        &prev_sha,
                        None,
                        if paths.fixture {
                            None
                        } else {
                            Some((intent.allowed_uid, intent.socket_gid))
                        },
                    )
                    .await
            }
            .await;

            match restore_res {
                Ok(probe) => {
                    store.clear_transaction(&intent)?;
                    Ok(HelperRecoveryReport {
                        outcome: HelperRecoveryOutcome::RestoredPreviousVersion,
                        recovered_operation: Some(intent.operation),
                        active_version: Some(prev_version),
                        main_pid: Some(probe.main_pid),
                    })
                }
                Err(_) => {
                    intent.phase = HelperTransactionPhase::RollbackFailed;
                    let _ = store.update_transaction(&intent);
                    Err(InstallError::RollbackFailed)
                }
            }
        }
        HelperTransactionOp::Uninstall => {
            let step: Result<(), InstallError> = async {
                require_clean_helper_state_dir(&paths.state_dir, owner_uid)?;
                let _ = controller.stop_unit(&paths.service_unit_name).await;
                let _ = controller.disable_unit(&paths.service_unit_name).await;
                let _ = controller.disable_unit(&paths.mount_unit_name).await;
                let _ = controller.reset_failed(&paths.service_unit_name).await;
                controller
                    .unmount_state_mount(&paths.state_dir, owner_uid)
                    .await?;
                remove_managed_units_best_effort(paths, owner_uid)?;
                controller.daemon_reload().await?;
                let _ = remove_managed_regular_file(&paths.live_binary, owner_uid, 0o755, None)?;
                cleanup_managed_versions_dir(&paths.versions_dir, owner_uid)?;
                store.clear_installed()?;
                Ok(())
            }
            .await;

            match step {
                Ok(()) => {
                    store.clear_transaction(&intent)?;
                    Ok(HelperRecoveryReport {
                        outcome: HelperRecoveryOutcome::CompletedUninstall,
                        recovered_operation: Some(HelperTransactionOp::Uninstall),
                        active_version: None,
                        main_pid: None,
                    })
                }
                Err(err) => {
                    intent.phase = HelperTransactionPhase::RollbackFailed;
                    let _ = store.update_transaction(&intent);
                    Err(err)
                }
            }
        }
    }
}
