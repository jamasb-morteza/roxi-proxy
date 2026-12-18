use crate::errors::DaemonError;
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use std::{fs::File, os::unix::fs::MetadataExt, path::Path};

/// The file remains on disk; the kernel releases the lock on process exit.
pub struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    pub fn acquire(runtime: &Path) -> Result<Self, DaemonError> {
        let path = runtime.join("daemon.lock");
        let fd = open(
            &path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| {
            if e == rustix::io::Errno::LOOP {
                DaemonError::UnsafeLock
            } else {
                DaemonError::Io(e.into())
            }
        })?;
        let file = File::from(fd);
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
        {
            return Err(DaemonError::UnsafeLock);
        }
        flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|e| {
            if e == rustix::io::Errno::WOULDBLOCK {
                DaemonError::AlreadyRunning
            } else {
                DaemonError::Io(e.into())
            }
        })?;
        Ok(Self { _file: file })
    }

    pub fn lock_identity(&self) -> Result<(u64, u64), DaemonError> {
        let meta = self._file.metadata()?;
        Ok((meta.dev(), meta.ino()))
    }
}
