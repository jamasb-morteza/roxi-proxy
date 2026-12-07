use crate::{
    adapters::{exists, sync_dir},
    errors::InstallError,
    models::ActivationIntent,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

const NAME: &str = "activation.json";
pub const REPAIR_PAYLOAD: &str = ".repair-payload";

pub fn pending_activation(data: &Path) -> Result<bool, InstallError> {
    exists(&data.join(NAME))
}

pub fn require_no_activation(data: &Path) -> Result<(), InstallError> {
    if pending_activation(data)? {
        return Err(InstallError::RecoveryRequired);
    }
    Ok(())
}

pub fn read_intent(data: &Path) -> Result<Option<ActivationIntent>, InstallError> {
    let path = data.join(NAME);
    if !exists(&path)? {
        return Ok(None);
    }
    let m = fs::symlink_metadata(&path)?;
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o600
    {
        return Err(InstallError::InvalidJournal);
    }
    let bytes = roxiproxy_release::adapters::read_bounded(&path, 8192)
        .map_err(|_| InstallError::InvalidJournal)?;
    let intent: ActivationIntent =
        serde_json::from_slice(&bytes).map_err(|_| InstallError::InvalidJournal)?;
    intent.versions()?;
    Ok(Some(intent))
}

/// Durable write-ahead intent. No destructive operation before this returns.
pub fn write_intent(data: &Path, intent: &ActivationIntent) -> Result<(), InstallError> {
    intent.versions()?;
    require_no_activation(data)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".journal-")
        .tempfile_in(data)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    serde_json::to_writer(&mut tmp, intent).map_err(|_| InstallError::InvalidJournal)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(data.join(NAME))
        .map_err(|e| InstallError::Io(e.error))?;
    sync_dir(data)
}

/// Only clear exactly the expected intent after verified readiness (or restored readiness).
pub fn clear_intent(data: &Path, intent: &ActivationIntent) -> Result<(), InstallError> {
    if read_intent(data)?.as_ref() != Some(intent) {
        return Err(InstallError::InvalidJournal);
    }
    fs::remove_file(data.join(NAME))?;
    sync_dir(data)
}

/// Only remove a known, fully verified repair staging directory. Never delete quarantines.
pub fn cleanup_repair_payload(
    versions: &Path,
    release: &roxiproxy_release::models::VerifiedRelease,
) -> Result<(), InstallError> {
    let path = versions.join(REPAIR_PAYLOAD);
    if !exists(&path)? {
        return Ok(());
    }
    crate::adapters::validate_version(&path, release)?;
    let scratch = tempfile::Builder::new()
        .prefix(".stage-")
        .tempdir_in(versions)?;
    let scratch_path = scratch.keep();
    fs::remove_dir(&scratch_path)?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &path,
        rustix::fs::CWD,
        &scratch_path,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|e| InstallError::Io(e.into()))?;
    sync_dir(versions)?;
    for name in [
        "roxiproxy",
        "roxiproxy-daemon",
        "release.json",
        "release.sig",
    ] {
        fs::remove_file(scratch_path.join(name))?;
    }
    fs::remove_dir(scratch_path)?;
    sync_dir(versions)
}
