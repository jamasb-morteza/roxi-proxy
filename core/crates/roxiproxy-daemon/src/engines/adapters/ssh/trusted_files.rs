use crate::engines::errors::SupervisorError;
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Component, Path, PathBuf},
};

fn safe_path(path: &Path) -> bool {
    path.is_absolute()
        && path.as_os_str().as_encoded_bytes().len() <= 512
        && path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(b))
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}
fn parents(path: &Path) -> Result<(), SupervisorError> {
    if !safe_path(path) {
        return Err(SupervisorError::Invalid);
    }
    let uid = rustix::process::geteuid().as_raw();
    for p in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(p).map_err(|_| SupervisorError::Invalid)?;
        if !m.is_dir()
            || !(m.uid() == 0 || m.uid() == uid)
            || m.mode() & 0o022 != 0 && !(m.uid() == 0 && m.mode() & 0o1000 != 0)
        {
            return Err(SupervisorError::Invalid);
        }
    }
    Ok(())
}
pub(super) fn private_key(path: &Path) -> Result<(), SupervisorError> {
    parents(path)?;
    let m = fs::symlink_metadata(path).map_err(|_| SupervisorError::Invalid)?;
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.nlink() != 1
        || !matches!(m.mode() & 0o7777, 0o400 | 0o600)
        || m.len() == 0
        || m.len() > 65536
    {
        return Err(SupervisorError::Invalid);
    }
    Ok(())
}
pub(super) fn agent_socket(path: &Path) -> Result<(), SupervisorError> {
    parents(path)?;
    let m = fs::symlink_metadata(path).map_err(|_| SupervisorError::Invalid)?;
    if !m.file_type().is_socket()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.mode() & 0o077 != 0
    {
        return Err(SupervisorError::Invalid);
    }
    Ok(())
}
pub(crate) fn system_ssh() -> Result<PathBuf, SupervisorError> {
    let path = PathBuf::from("/usr/bin/ssh");
    for p in path.ancestors() {
        let m = fs::symlink_metadata(p).map_err(|_| SupervisorError::Invalid)?;
        if m.uid() != 0
            || m.mode() & 0o022 != 0
            || if p == path {
                !m.is_file() || m.mode() & 0o7111 != 0o111
            } else {
                !m.is_dir()
            }
        {
            return Err(SupervisorError::Invalid);
        }
    }
    Ok(path)
}
