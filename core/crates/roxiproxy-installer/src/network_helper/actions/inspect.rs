use crate::{
    errors::InstallError,
    network_helper::{
        adapters::{
            filesystem::inspect_live_binary_sha256,
            journal::{read_installed_readonly, read_transaction_readonly},
        },
        contracts::HelperSystemController,
        dto::HelperPackagingStatusReport,
        models::NetworkHelperInstallPaths,
    },
};

/// Read-only inspection of network-helper packaging state without creating files or mutating systemd.
pub async fn inspect_network_helper_packaging(
    paths: &NetworkHelperInstallPaths,
    expected_uid: u32,
    controller: &dyn HelperSystemController,
) -> Result<HelperPackagingStatusReport, InstallError> {
    paths.validate()?;
    let installed = read_installed_readonly(&paths.packaging_dir, expected_uid)?;
    let tx = read_transaction_readonly(&paths.packaging_dir, expected_uid)?;
    let active_sha256 = inspect_live_binary_sha256(&paths.live_binary, expected_uid)?;
    let unit = controller.inspect_unit(&paths.service_unit_name).await?;
    let state_mount_valid = match controller
        .inspect_state_mount(&paths.state_dir, expected_uid)
        .await
    {
        Ok(m) => m.is_valid_private_state_mount(),
        Err(_) => false,
    };
    Ok(HelperPackagingStatusReport {
        installed: installed.is_some(),
        active_version: installed.as_ref().map(|r| r.active_version.clone()),
        active_sha256,
        live_binary_path: paths.live_binary.clone(),
        service_unit_name: paths.service_unit_name.clone(),
        mount_unit_name: paths.mount_unit_name.clone(),
        pending_transaction: tx.map(|t| t.operation),
        unit_load_state: unit.load,
        unit_active_state: unit.active,
        main_pid: unit.pid,
        state_mount_valid,
        mutation_dropin_installed: super::mutation_dropin::is_mutation_dropin_installed(paths),
    })
}

/// Read-only inspection of the production host network-helper installation.
pub async fn inspect_network_helper_host() -> Result<HelperPackagingStatusReport, InstallError> {
    inspect_network_helper_packaging(
        &NetworkHelperInstallPaths::production_host(),
        0,
        &crate::network_helper::adapters::systemd_controller::HostSystemdController,
    )
    .await
}
