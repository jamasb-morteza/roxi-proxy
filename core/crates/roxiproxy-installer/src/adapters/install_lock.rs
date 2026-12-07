use crate::errors::InstallError;
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use std::{fs::File, os::unix::fs::MetadataExt, path::Path};

pub struct InstallLock {
    _file: File,
}
impl InstallLock {
    pub fn acquire(path: &Path) -> Result<Self, InstallError> {
        let fd = open(
            path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| InstallError::Io(e.into()))?;
        let file = File::from(fd);
        let m = file.metadata()?;
        if !m.is_file()
            || m.uid() != rustix::process::geteuid().as_raw()
            || m.mode() & 0o7777 != 0o600
            || m.nlink() != 1
        {
            return Err(InstallError::UnsafeDirectory);
        }
        flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|e| {
            if e == rustix::io::Errno::WOULDBLOCK {
                InstallError::Busy
            } else {
                InstallError::Io(e.into())
            }
        })?;
        Ok(Self { _file: file })
    }
}
