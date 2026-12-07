use crate::{
    adapters::{exists, stage_version, sync_dir, validate_version, verify_link},
    errors::InstallError,
};
use roxiproxy_release::models::VerifiedRelease;
use rustix::fs::{CWD, RenameFlags, renameat_with};
use std::{
    fs,
    os::unix::fs::{MetadataExt, symlink},
    path::{Path, PathBuf},
};

/// Caller holds install lock; atomically replace only the expected managed pointer.
pub fn switch_current(data: &Path, from: &Path, to: &Path) -> Result<(), InstallError> {
    let current = data.join("current");
    if !verify_link(&current, from)? {
        return Err(InstallError::VersionConflict);
    }
    let stage = tempfile::Builder::new()
        .prefix(".activate-")
        .tempdir_in(data)?;
    let link = stage.path().join("current");
    symlink(to, &link)?;
    fs::rename(link, current)?;
    sync_dir(data)
}

/// Repair the same signed version by replacing its directory atomically. Preserve corrupt files
/// in a quarantine directory; never traverse or delete an unknown/symlink destination.
pub fn repair_version(
    versions: &Path,
    release: &VerifiedRelease,
) -> Result<Option<PathBuf>, InstallError> {
    let dest = versions.join(release.version());
    if !exists(&dest)? {
        stage_version(versions, &dest, release)?;
        return Ok(None);
    }
    let m = fs::symlink_metadata(&dest)?;
    if !m.is_dir() || m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o7777 != 0o700 {
        return Err(InstallError::VersionConflict);
    }
    if validate_version(&dest, release).is_ok() {
        return Ok(None);
    }
    let backup = tempfile::Builder::new()
        .prefix(".repair-")
        .tempdir_in(versions)?;
    let path = backup.path().join("previous");
    stage_version(versions, &path, release)?;
    // Retain the directory BEFORE exchange: a failed fsync must not delete old bytes.
    let retained = backup.keep();
    let path = retained.join("previous");
    if let Err(e) = renameat_with(CWD, &path, CWD, &dest, RenameFlags::EXCHANGE) {
        return Err(InstallError::Io(e.into()));
    }
    sync_dir(&retained)?;
    sync_dir(versions)?;
    Ok(Some(path))
}
