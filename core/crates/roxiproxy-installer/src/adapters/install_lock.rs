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

impl Drop for InstallLock {
    fn drop(&mut self) {
        // flock belongs to the open file description, which another thread's
        // fork can temporarily inherit even with CLOEXEC. Explicit release
        // ends ownership at the RAII boundary, rather than at final fd close.
        let _ = flock(&self._file, FlockOperation::Unlock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusive_drop_releases_even_if_open_description_is_duplicated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("install.lock");
        let lock = InstallLock::acquire(&path).unwrap();
        let inherited = lock._file.try_clone().unwrap();
        assert!(matches!(
            InstallLock::acquire(&path),
            Err(InstallError::Busy)
        ));
        drop(lock);
        let fresh = InstallLock::acquire(&path)
            .expect("owner release must not depend on inherited descriptor lifetime");
        drop(fresh);
        drop(inherited);
    }
}
