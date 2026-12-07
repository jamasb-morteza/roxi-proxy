use crate::errors::InstallError;
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, MetadataExt, symlink},
    path::{Component, Path},
};

/// Check each path component; no symlink or writable foreign ancestor except sticky system dirs
/// (e.g. /tmp). Final directory must be owned by this user, not group/world writable.
pub fn ensure_directory(path: &Path) -> Result<(), InstallError> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(InstallError::InvalidPaths);
    }
    let uid = rustix::process::geteuid().as_raw();
    let mut prefix = std::path::PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        match fs::symlink_metadata(&prefix) {
            Ok(_) => (),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                match fs::DirBuilder::new().mode(0o700).create(&prefix) {
                    Ok(()) => (),
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(e.into()),
                }
            }
            Err(e) => return Err(e.into()),
        }
        let m = fs::symlink_metadata(&prefix)?;
        let final_dir = prefix == path;
        let sticky_root = !final_dir && m.uid() == 0 && m.mode() & 0o1000 != 0;
        if !m.is_dir()
            || (m.uid() != uid && (final_dir || m.uid() != 0))
            || (m.mode() & 0o022 != 0 && !sticky_root)
        {
            return Err(InstallError::UnsafeDirectory);
        }
    }
    Ok(())
}

pub fn sync_dir(path: &Path) -> Result<(), InstallError> {
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

pub fn exists(path: &Path) -> Result<bool, InstallError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// A missing link is distinct from a dangling link; never replace a foreign entrypoint.
pub fn verify_link(path: &Path, target: &Path) -> Result<bool, InstallError> {
    if !exists(path)? {
        return Ok(false);
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_symlink()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || fs::read_link(path)? != target
    {
        return Err(InstallError::Conflict(path.display().to_string()));
    }
    Ok(true)
}

pub fn create_link(path: &Path, target: &Path) -> Result<bool, InstallError> {
    if verify_link(path, target)? {
        return Ok(false);
    }
    symlink(target, path)?;
    Ok(true)
}
