use crate::providers::errors::ProviderError;
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

pub(crate) fn secure_directory(path: &Path) -> Result<(), ProviderError> {
    validate_directory(path, true)
}
pub(crate) fn existing_directory(path: &Path) -> Result<(), ProviderError> {
    validate_directory(path, false)
}
fn validate_directory(path: &Path, create: bool) -> Result<(), ProviderError> {
    if rustix::process::geteuid().is_root()
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ProviderError::Storage);
    }
    let uid = rustix::process::geteuid().as_raw();
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        if let Err(e) = fs::symlink_metadata(&prefix) {
            if e.kind() != ErrorKind::NotFound || !create {
                return Err(ProviderError::Storage);
            }
            match fs::DirBuilder::new().mode(0o700).create(&prefix) {
                Ok(()) => (),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
                Err(_) => return Err(ProviderError::Storage),
            }
        }
        let m = fs::symlink_metadata(&prefix).map_err(|_| ProviderError::Storage)?;
        let final_dir = prefix == path;
        let sticky_root = !final_dir && m.uid() == 0 && m.mode() & 0o1000 != 0;
        if !m.is_dir()
            || (m.uid() != uid && (final_dir || m.uid() != 0))
            || (m.mode() & 0o022 != 0 && !sticky_root)
            || (final_dir && m.mode() & 0o7777 != 0o700)
        {
            return Err(ProviderError::Storage);
        }
    }
    Ok(())
}
pub(crate) fn check_file(path: &Path) -> Result<bool, ProviderError> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(ProviderError::Storage),
    };
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o600
    {
        return Err(ProviderError::Storage);
    }
    Ok(true)
}
pub(crate) fn read_private(path: &Path) -> Result<fs::File, ProviderError> {
    use rustix::fs::{Mode, OFlags, open};
    let file = fs::File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| ProviderError::Storage)?,
    );
    let m = file.metadata().map_err(|_| ProviderError::Storage)?;
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o600
    {
        return Err(ProviderError::Storage);
    }
    Ok(file)
}
pub(crate) fn create_private(path: &Path) -> Result<fs::File, ProviderError> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| ProviderError::Storage)
}
pub(crate) fn sync_dir(path: &Path) -> Result<(), ProviderError> {
    fs::File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|_| ProviderError::Storage)
}
