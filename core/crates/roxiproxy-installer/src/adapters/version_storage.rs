use crate::{
    adapters::{exists, sync_dir},
    errors::InstallError,
};
use roxiproxy_release::{adapters::read_bounded, models::VerifiedRelease};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

fn entries(release: &VerifiedRelease) -> Vec<(&str, &[u8], u32)> {
    let mut files: Vec<_> = release
        .artifacts()
        .iter()
        .map(|a| (a.name(), a.bytes(), 0o700))
        .collect();
    files.extend([
        ("release.json", release.manifest_bytes(), 0o600),
        ("release.sig", release.signature_bytes(), 0o600),
    ]);
    files
}

pub fn validate_version(dir: &Path, release: &VerifiedRelease) -> Result<(), InstallError> {
    let meta = fs::symlink_metadata(dir)?;
    let uid = rustix::process::geteuid().as_raw();
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err(InstallError::VersionConflict);
    }
    if fs::read_dir(dir)?.count() != 4 {
        return Err(InstallError::VersionConflict);
    }
    for (name, bytes, mode) in entries(release) {
        let path = dir.join(name);
        let m = fs::symlink_metadata(&path).map_err(|_| InstallError::VersionConflict)?;
        if !m.is_file()
            || m.uid() != uid
            || m.mode() & 0o7777 != mode
            || m.nlink() != 1
            || m.len() != bytes.len() as u64
        {
            return Err(InstallError::VersionConflict);
        }
        if read_bounded(&path, bytes.len() as u64).map_err(|_| InstallError::VersionConflict)?
            != bytes
        {
            return Err(InstallError::VersionConflict);
        }
    }
    Ok(())
}

/// Stage in the same filesystem and publish without replacing any existing path.
pub fn stage_version(
    versions: &Path,
    dest: &Path,
    release: &VerifiedRelease,
) -> Result<bool, InstallError> {
    if exists(dest)? {
        validate_version(dest, release)?;
        return Ok(false);
    }
    let staged = tempfile::Builder::new()
        .prefix(".stage-")
        .tempdir_in(versions)?;
    fs::set_permissions(staged.path(), fs::Permissions::from_mode(0o700))?;
    for (name, bytes, mode) in entries(release) {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(staged.path().join(name))?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    validate_version(staged.path(), release)?;
    sync_dir(staged.path())?;
    renameat_with(CWD, staged.path(), CWD, dest, RenameFlags::NOREPLACE)
        .map_err(|e| InstallError::Io(e.into()))?;
    sync_dir(versions)?;
    Ok(true)
}
