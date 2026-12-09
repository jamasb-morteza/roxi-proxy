//! A pinned executable observation, not an execution permission.
use crate::providers::errors::ProviderError;
use rustix::fs::{Mode, OFlags, open};
use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq)]
struct Stamp(u64, u64, u64, i64, i64, i64, i64, u32, u32);
impl Stamp {
    fn from(m: &Metadata) -> Self {
        Self(
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
            m.mode(),
            m.uid(),
        )
    }
}
/// Non-cloneable, non-serializable. The descriptor pins the observed inode.
/// It does not prevent in-place writes or prove executable authenticity.
pub struct ReviewedExecutable {
    path: PathBuf,
    file: File,
    stamp: Stamp,
}
impl ReviewedExecutable {
    pub(crate) fn capture(path: &Path) -> Result<Self, ProviderError> {
        let invalid = || ProviderError::InvalidField("reviewed_executable");
        if !path.is_absolute() {
            return Err(invalid());
        }
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| invalid())?;
        let mut file = File::from(fd);
        let m = file.metadata().map_err(|_| invalid())?;
        // Reject special files, set-ID, group/other-writable binaries, and
        // files owned by an unrelated user. Script/interpreter execution
        // needs a separate reviewed interpreter/argv contract.
        if !m.is_file()
            || m.mode() & 0o111 == 0
            || m.mode() & 0o6022 != 0
            || (m.uid() != 0 && m.uid() != rustix::process::geteuid().as_raw())
        {
            return Err(invalid());
        }
        let mut magic = [0; 4];
        file.read_exact(&mut magic).map_err(|_| invalid())?;
        if &magic != b"\x7fELF" {
            return Err(invalid());
        }
        let value = Self {
            path: path.to_owned(),
            file,
            stamp: Stamp::from(&m),
        };
        value.verify()?;
        Ok(value)
    }
    pub fn verify(&self) -> Result<(), ProviderError> {
        let current = fs::symlink_metadata(&self.path).map_err(|_| ProviderError::Conflict)?;
        let pinned = self.file.metadata().map_err(|_| ProviderError::Conflict)?;
        if !current.is_file()
            || Stamp::from(&current) != self.stamp
            || Stamp::from(&pinned) != self.stamp
        {
            return Err(ProviderError::Conflict);
        }
        Ok(())
    }
    /// Compare the observed process image with the reviewed executable,
    /// rather than trusting argv, process name or a caller-supplied path.
    /// This is only a file identity check, not process authorization.
    pub fn matches_process_image(&self, pid: u32) -> Result<(), ProviderError> {
        self.verify()?;
        let actual =
            fs::metadata(format!("/proc/{pid}/exe")).map_err(|_| ProviderError::Conflict)?;
        if Stamp::from(&actual) != self.stamp {
            return Err(ProviderError::Conflict);
        }
        self.verify()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn rejects_replacement_scripts_symlinks_and_unsafe_modes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app");
        let exe = std::env::current_exe().unwrap();
        fs::copy(&exe, &path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = ReviewedExecutable::capture(&path).unwrap();
        assert!(pinned.matches_process_image(std::process::id()).is_err());
        fs::rename(&path, dir.path().join("old")).unwrap();
        fs::copy(&exe, &path).unwrap();
        assert!(pinned.verify().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ReviewedExecutable::capture(&path).is_err());
        fs::write(&path, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ReviewedExecutable::capture(&path).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&exe, &link).unwrap();
        assert!(ReviewedExecutable::capture(&link).is_err());
    }
}
