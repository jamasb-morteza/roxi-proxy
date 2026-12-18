use crate::{
    adapters::{exists, sync_dir},
    errors::InstallError,
    network_helper::{
        adapters::filesystem::{
            read_verified_file_bytes, remove_managed_regular_file, sha256_hex,
            verify_existing_helper_directory, write_atomic_regular_file,
        },
        contracts::HelperSystemController,
        models::{InstalledHelperRecord, NetworkHelperInstallPaths, RenderedHelperUnits},
    },
};
use roxiproxy_release::MAX_ARTIFACT_BYTES;
use std::{fs, os::unix::fs::DirBuilderExt, path::Path};

pub const MAX_UNIT_BYTES: u64 = 16 * 1024;

pub struct UnitHashes {
    pub service: String,
    pub mount: String,
    pub slice: String,
}

pub fn unit_hashes(units: &RenderedHelperUnits) -> UnitHashes {
    UnitHashes {
        service: sha256_hex(units.service_unit.as_bytes()),
        mount: sha256_hex(units.mount_unit.as_bytes()),
        slice: sha256_hex(units.slice_unit.as_bytes()),
    }
}

pub fn ensure_unit_dir(path: &Path, expected_uid: u32, fixture: bool) -> Result<(), InstallError> {
    if verify_existing_helper_directory(path, expected_uid, None, fixture)? {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        let _ = verify_existing_helper_directory(parent, expected_uid, None, fixture)?;
    }
    match fs::DirBuilder::new().mode(0o755).create(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                sync_dir(parent)?;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err.into()),
    }
    let verified = verify_existing_helper_directory(path, expected_uid, None, fixture)?;
    if !verified {
        return Err(InstallError::UnsafeDirectory);
    }
    Ok(())
}

pub async fn verify_absent_before_install(
    paths: &NetworkHelperInstallPaths,
    controller: &dyn HelperSystemController,
) -> Result<(), InstallError> {
    if exists(&paths.live_binary)? {
        return Err(InstallError::Conflict(
            paths.live_binary.display().to_string(),
        ));
    }
    for unit_path in [
        paths.service_unit_path(),
        paths.mount_unit_path(),
        paths.slice_unit_path(),
    ] {
        if exists(&unit_path)? {
            return Err(InstallError::ServiceConflict);
        }
    }
    let state = controller.inspect_unit(&paths.service_unit_name).await?;
    if !state.absent() {
        return Err(InstallError::ServiceConflict);
    }
    Ok(())
}

pub async fn verify_installed_artifacts(
    paths: &NetworkHelperInstallPaths,
    record: &InstalledHelperRecord,
    owner_uid: u32,
    controller: &dyn HelperSystemController,
) -> Result<(), InstallError> {
    let bin_bytes =
        read_verified_file_bytes(&paths.live_binary, MAX_ARTIFACT_BYTES, owner_uid, 0o755)?;
    if sha256_hex(&bin_bytes) != record.active_sha256 {
        return Err(InstallError::VersionConflict);
    }

    for (unit_path, expected_hash) in [
        (paths.service_unit_path(), &record.service_unit_sha256),
        (paths.mount_unit_path(), &record.mount_unit_sha256),
        (paths.slice_unit_path(), &record.slice_unit_sha256),
    ] {
        if !exists(&unit_path)? {
            return Err(InstallError::ServiceConflict);
        }
        let unit_bytes = read_verified_file_bytes(&unit_path, MAX_UNIT_BYTES, owner_uid, 0o644)?;
        if &sha256_hex(&unit_bytes) != expected_hash {
            return Err(InstallError::ServiceConflict);
        }
    }

    let unit_state = controller.inspect_unit(&paths.service_unit_name).await?;
    unit_state.require_owned_at(&paths.service_unit_path())?;
    Ok(())
}

pub fn write_managed_units(
    paths: &NetworkHelperInstallPaths,
    units: &RenderedHelperUnits,
    owner_uid: u32,
    replace: bool,
) -> Result<(), InstallError> {
    write_atomic_regular_file(
        &paths.slice_unit_path(),
        units.slice_unit.as_bytes(),
        0o644,
        owner_uid,
        replace,
    )?;
    write_atomic_regular_file(
        &paths.mount_unit_path(),
        units.mount_unit.as_bytes(),
        0o644,
        owner_uid,
        replace,
    )?;
    write_atomic_regular_file(
        &paths.service_unit_path(),
        units.service_unit.as_bytes(),
        0o644,
        owner_uid,
        replace,
    )?;
    Ok(())
}

pub fn remove_managed_units_best_effort(
    paths: &NetworkHelperInstallPaths,
    owner_uid: u32,
) -> Result<(), InstallError> {
    for unit_path in [
        paths.service_unit_path(),
        paths.mount_unit_path(),
        paths.slice_unit_path(),
    ] {
        let _ = remove_managed_regular_file(&unit_path, owner_uid, 0o644, None)?;
    }
    Ok(())
}

pub async fn cleanup_failed_install(
    paths: &NetworkHelperInstallPaths,
    owner_uid: u32,
    mounted_by_tx: bool,
    controller: &dyn HelperSystemController,
) -> Result<(), InstallError> {
    let _ = controller.stop_unit(&paths.service_unit_name).await;
    let _ = controller.disable_unit(&paths.service_unit_name).await;
    let _ = controller.disable_unit(&paths.mount_unit_name).await;
    let _ = controller.reset_failed(&paths.service_unit_name).await;
    if mounted_by_tx {
        controller
            .unmount_state_mount(&paths.state_dir, owner_uid)
            .await?;
    }
    let _ = remove_managed_regular_file(&paths.live_binary, owner_uid, 0o755, None)?;
    remove_managed_units_best_effort(paths, owner_uid)?;
    controller.daemon_reload().await?;
    let state = controller.inspect_unit(&paths.service_unit_name).await?;
    if !state.absent() {
        return Err(InstallError::RollbackFailed);
    }
    Ok(())
}
