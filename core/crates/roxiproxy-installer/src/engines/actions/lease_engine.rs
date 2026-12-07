use super::{
    super::{adapters::validate_version, models::EngineLease},
    inspect_engine::{inspect_store, version_path},
};
use crate::errors::InstallError;
use roxiproxy_release::{actions::verify_engine, models::EngineTrust};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use std::{fs::File, os::unix::fs::MetadataExt, path::Path};

pub fn lease_engine(root: &Path, trust: &EngineTrust) -> Result<EngineLease, InstallError> {
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if !cfg!(target_arch = "x86_64") {
        return Err(InstallError::InvalidPolicy);
    }
    if !inspect_store(root, trust)? {
        return Err(InstallError::ManagedReleaseInvalid);
    }
    let dest = version_path(root, trust)?;
    let fd = open(
        root.join(trust.engine.name()).join("install.lock"),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| InstallError::Io(e.into()))?;
    let lock = File::from(fd);
    let meta = lock.metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(InstallError::UnsafeDirectory);
    }
    flock(&lock, FlockOperation::NonBlockingLockShared).map_err(|e| {
        if e == rustix::io::Errno::WOULDBLOCK {
            InstallError::Busy
        } else {
            InstallError::Io(e.into())
        }
    })?;
    if !inspect_store(root, trust)? {
        return Err(InstallError::ManagedReleaseInvalid);
    }
    let release = verify_engine(&dest, trust)?;
    validate_version(&dest, &release)?;
    Ok(EngineLease {
        _lock: lock,
        binary: dest.join(trust.engine.name()),
        engine: trust.engine,
        version: trust.version.to_string(),
    })
}
