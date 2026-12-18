use super::common::{remove_managed_units_best_effort, verify_installed_artifacts};
use crate::{
    errors::InstallError,
    network_helper::{
        adapters::{
            filesystem::{
                cleanup_managed_versions_dir, remove_managed_regular_file,
                require_privileged_controller,
            },
            journal::HelperPackagingStore,
            state_inspection::{remove_empty_clean_state_dir, require_clean_helper_state_dir},
        },
        contracts::HelperSystemController,
        dto::{HelperUninstallReport, HelperUninstallRequest},
        models::{
            HELPER_TRANSACTION_SCHEMA_VERSION, HelperTransactionIntent, HelperTransactionOp,
            HelperTransactionPhase, NetworkHelperInstallPaths,
        },
    },
};

/// Production entrypoint for consented uninstallation of the managed helper binary and units.
pub async fn uninstall_network_helper(
    request: &HelperUninstallRequest,
) -> Result<HelperUninstallReport, InstallError> {
    uninstall_network_helper_with_controller(
        &NetworkHelperInstallPaths::production_host(),
        request,
        &crate::network_helper::adapters::systemd_controller::HostSystemdController,
    )
    .await
}

pub async fn uninstall_network_helper_with_controller(
    paths: &NetworkHelperInstallPaths,
    request: &HelperUninstallRequest,
    controller: &dyn HelperSystemController,
) -> Result<HelperUninstallReport, InstallError> {
    if !request.consent_confirmed {
        return Err(InstallError::ConsentRequired);
    }
    let owner_uid = require_privileged_controller(paths.fixture)?;
    paths.validate()?;

    let store = HelperPackagingStore::open(&paths.packaging_dir, owner_uid, paths.fixture)?;
    store.require_no_transaction()?;
    let record = store
        .read_installed()?
        .ok_or(InstallError::ManagedReleaseInvalid)?;

    verify_installed_artifacts(paths, &record, owner_uid, controller).await?;
    require_clean_helper_state_dir(&paths.state_dir, owner_uid)?;

    let mut intent = HelperTransactionIntent {
        schema_version: HELPER_TRANSACTION_SCHEMA_VERSION,
        operation: HelperTransactionOp::Uninstall,
        phase: HelperTransactionPhase::Staged,
        generation: record.generation + 1,
        previous_version: Some(record.active_version.clone()),
        target_version: None,
        previous_sha256: Some(record.active_sha256.clone()),
        target_sha256: None,
        allowed_uid: record.allowed_uid,
        socket_gid: record.socket_gid,
        mounted_by_transaction: false,
        previous_service_unit_sha256: Some(record.service_unit_sha256.clone()),
        previous_mount_unit_sha256: Some(record.mount_unit_sha256.clone()),
        previous_slice_unit_sha256: Some(record.slice_unit_sha256.clone()),
        target_service_unit_sha256: None,
        target_mount_unit_sha256: None,
        target_slice_unit_sha256: None,
    };
    store.begin_transaction(&intent)?;

    let unmount_res: Result<bool, InstallError> = async {
        let _ = controller.stop_unit(&paths.service_unit_name).await;
        let _ = controller.disable_unit(&paths.service_unit_name).await;
        let _ = controller.disable_unit(&paths.mount_unit_name).await;
        let _ = controller.reset_failed(&paths.service_unit_name).await;
        controller
            .unmount_state_mount(&paths.state_dir, owner_uid)
            .await
    }
    .await;

    let unmounted = match unmount_res {
        Ok(u) => u,
        Err(err) => {
            intent.phase = HelperTransactionPhase::RollbackFailed;
            let _ = store.update_transaction(&intent);
            return Err(err);
        }
    };

    remove_managed_units_best_effort(paths, owner_uid)?;
    intent.phase = HelperTransactionPhase::UnitsPublished;
    store.update_transaction(&intent)?;

    controller.daemon_reload().await?;
    let unit_after = controller.inspect_unit(&paths.service_unit_name).await?;
    if !unit_after.absent() {
        intent.phase = HelperTransactionPhase::RollbackFailed;
        let _ = store.update_transaction(&intent);
        return Err(InstallError::ServiceConflict);
    }

    let _ = remove_managed_regular_file(
        &paths.live_binary,
        owner_uid,
        0o755,
        Some(&record.active_sha256),
    )?;
    intent.phase = HelperTransactionPhase::Switched;
    store.update_transaction(&intent)?;

    cleanup_managed_versions_dir(&paths.versions_dir, owner_uid)?;

    let removed_state_dir = if request.remove_empty_state_dir {
        remove_empty_clean_state_dir(&paths.state_dir, owner_uid)?
    } else {
        false
    };

    store.clear_installed()?;
    store.clear_transaction(&intent)?;
    Ok(HelperUninstallReport {
        removed_version: record.active_version,
        unmounted_state_dir: unmounted,
        removed_state_dir,
    })
}
