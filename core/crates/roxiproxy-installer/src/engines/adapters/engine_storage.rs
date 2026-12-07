use crate::{
    adapters::{exists, sync_dir},
    errors::InstallError,
};
use roxiproxy_release::{adapters::read_bounded, models::VerifiedEngine};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

/// Read-only path check, refuses symlinks, foreign/writable parents and unsafe final dirs.
pub fn inspect_directory(path: &Path) -> Result<bool, InstallError> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(InstallError::InvalidPaths);
    }
    let uid = rustix::process::geteuid().as_raw();
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        let m = match fs::symlink_metadata(&prefix) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let final_dir = prefix == path;
        let sticky_root = !final_dir && m.uid() == 0 && m.mode() & 0o1000 != 0;
        if !m.is_dir()
            || (m.uid() != uid && (final_dir || m.uid() != 0))
            || (m.mode() & 0o022 != 0 && !sticky_root)
            || (final_dir && m.mode() & 0o7777 != 0o700)
        {
            return Err(InstallError::UnsafeDirectory);
        }
    }
    Ok(true)
}
pub fn validate_version(dir: &Path, release: &VerifiedEngine) -> Result<(), InstallError> {
    if !inspect_directory(dir)? || fs::read_dir(dir)?.take(4).count() != 3 {
        return Err(InstallError::VersionConflict);
    }
    let uid = rustix::process::geteuid().as_raw();
    for (name, bytes, mode) in release.files() {
        let path = dir.join(name);
        let m = fs::symlink_metadata(&path).map_err(|_| InstallError::VersionConflict)?;
        if !m.is_file()
            || m.uid() != uid
            || m.nlink() != 1
            || m.mode() & 0o7777 != mode
            || m.len() != bytes.len() as u64
            || read_bounded(&path, bytes.len() as u64).map_err(|_| InstallError::VersionConflict)?
                != bytes
        {
            return Err(InstallError::VersionConflict);
        }
    }
    Ok(())
}
pub fn publish_version(
    versions: &Path,
    dest: &Path,
    release: &VerifiedEngine,
) -> Result<bool, InstallError> {
    if exists(dest)? {
        validate_version(dest, release)?;
        return Ok(false);
    }
    let stage = tempfile::Builder::new()
        .prefix(".stage-")
        .tempdir_in(versions)?;
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o700))?;
    for (name, bytes, mode) in release.files() {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(stage.path().join(name))?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    validate_version(stage.path(), release)?;
    sync_dir(stage.path())?;
    renameat_with(CWD, stage.path(), CWD, dest, RenameFlags::NOREPLACE)
        .map_err(|e| InstallError::Io(e.into()))?;
    sync_dir(versions)?;
    Ok(true)
}
