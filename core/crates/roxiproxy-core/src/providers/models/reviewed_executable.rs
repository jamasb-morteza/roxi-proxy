//! A pinned executable observation, not an execution permission.
use crate::providers::{errors::ProviderError, models::FileIdentityStamp};
use rustix::fs::{Mode, OFlags, open};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

fn validate_executable_metadata(m: &fs::Metadata, allowed_owner_uid: u32) -> bool {
    m.is_file()
        && m.mode() & 0o111 != 0
        && m.mode() & 0o6022 == 0
        && (m.uid() == 0 || m.uid() == allowed_owner_uid)
}

/// Pin a regular, non-symlink executable script or launcher against its reviewed stamp.
/// This pins observed file identity only; it is not an authorization or sandbox.
pub fn pin_regular_executable_file(
    path: &Path,
    allowed_owner_uid: u32,
    expected_stamp: &FileIdentityStamp,
) -> Result<File, ProviderError> {
    let invalid = || ProviderError::InvalidField("reviewed_executable");
    if !path.is_absolute() {
        return Err(invalid());
    }
    let sym = fs::symlink_metadata(path).map_err(|_| ProviderError::Conflict)?;
    if !validate_executable_metadata(&sym, allowed_owner_uid)
        || FileIdentityStamp::from_metadata(&sym) != *expected_stamp
    {
        return Err(ProviderError::Conflict);
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ProviderError::Conflict)?;
    let file = File::from(fd);
    let pinned = file.metadata().map_err(|_| ProviderError::Conflict)?;
    if !validate_executable_metadata(&pinned, allowed_owner_uid)
        || FileIdentityStamp::from_metadata(&pinned) != *expected_stamp
    {
        return Err(ProviderError::Conflict);
    }
    Ok(file)
}

/// Non-cloneable, non-serializable. The descriptor pins the observed inode.
/// It does not prevent in-place writes or prove executable authenticity.
pub struct ReviewedExecutable {
    path: PathBuf,
    file: File,
    stamp: FileIdentityStamp,
}
impl ReviewedExecutable {
    pub(crate) fn capture(path: &Path) -> Result<Self, ProviderError> {
        Self::capture_for_owner(path, rustix::process::geteuid().as_raw(), None)
    }

    pub fn capture_for_owner(
        path: &Path,
        allowed_owner_uid: u32,
        expected_stamp: Option<&FileIdentityStamp>,
    ) -> Result<Self, ProviderError> {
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
        if !validate_executable_metadata(&m, allowed_owner_uid) {
            return Err(invalid());
        }
        let stamp = FileIdentityStamp::from_metadata(&m);
        if let Some(expected) = expected_stamp
            && &stamp != expected
        {
            return Err(ProviderError::Conflict);
        }
        let mut magic = [0; 4];
        file.read_exact(&mut magic).map_err(|_| invalid())?;
        if &magic != b"\x7fELF" {
            return Err(invalid());
        }
        let value = Self {
            path: path.to_owned(),
            file,
            stamp,
        };
        value.verify()?;
        Ok(value)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stamp(&self) -> FileIdentityStamp {
        self.stamp.clone()
    }

    pub fn verify(&self) -> Result<(), ProviderError> {
        let current = fs::symlink_metadata(&self.path).map_err(|_| ProviderError::Conflict)?;
        let pinned = self.file.metadata().map_err(|_| ProviderError::Conflict)?;
        if !current.is_file()
            || FileIdentityStamp::from_metadata(&current) != self.stamp
            || FileIdentityStamp::from_metadata(&pinned) != self.stamp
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
        if FileIdentityStamp::from_metadata(&actual) != self.stamp {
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
        let expected_stamp = pinned.stamp();
        let uid = rustix::process::geteuid().as_raw();
        assert!(ReviewedExecutable::capture_for_owner(&path, uid, Some(&expected_stamp)).is_ok());

        let script = dir.path().join("launcher.sh");
        fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        let script_stamp = FileIdentityStamp::from_metadata(&fs::metadata(&script).unwrap());
        assert!(pin_regular_executable_file(&script, uid, &script_stamp).is_ok());
        assert!(
            pin_regular_executable_file(&script, uid.wrapping_add(1).max(1), &script_stamp)
                .is_err()
                || uid == 0
        );
        let mut wrong_stamp = script_stamp.clone();
        wrong_stamp.size += 1;
        assert!(pin_regular_executable_file(&script, uid, &wrong_stamp).is_err());
        fs::set_permissions(&script, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(pin_regular_executable_file(&script, uid, &script_stamp).is_err());

        fs::rename(&path, dir.path().join("old")).unwrap();
        fs::copy(&exe, &path).unwrap();
        assert!(pinned.verify().is_err());
        assert!(ReviewedExecutable::capture_for_owner(&path, uid, Some(&expected_stamp)).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ReviewedExecutable::capture(&path).is_err());
        fs::write(&path, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ReviewedExecutable::capture(&path).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&exe, &link).unwrap();
        assert!(ReviewedExecutable::capture(&link).is_err());
        assert!(pin_regular_executable_file(&link, uid, &script_stamp).is_err());
    }
}
