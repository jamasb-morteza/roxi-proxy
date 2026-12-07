use crate::errors::DaemonError;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};

fn verify(path: &Path) -> Result<(), DaemonError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o7777 != 0o700
    {
        return Err(DaemonError::UnsafeRuntime);
    }
    Ok(())
}

/// Never change permissions of preexisting directories or follow a symlink.
pub fn prepare_runtime(path: &Path) -> Result<(), DaemonError> {
    if !path.is_absolute() || path.file_name().and_then(|x| x.to_str()) != Some("roxiproxy") {
        return Err(DaemonError::UnsafeRuntime);
    }
    let base = path.parent().ok_or(DaemonError::UnsafeRuntime)?;
    verify(base)?;
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    verify(path)
}
