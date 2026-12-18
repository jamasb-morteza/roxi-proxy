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

fn is_mapped_non_root_userns() -> bool {
    let Ok(map) = fs::read_to_string("/proc/self/uid_map") else {
        return false;
    };
    let fields: Vec<_> = map.split_whitespace().collect();
    if fields.len() != 3 || fields[0] != "0" || fields[2] != "1" {
        return false;
    }
    fields[1]
        .parse::<u32>()
        .is_ok_and(|uid| uid != 0 && uid != u32::MAX)
}

fn read_overflow_uid() -> Option<u32> {
    fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()?
        .trim()
        .parse()
        .ok()
}

pub(crate) fn existing_directory_for_owner(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<(), ProviderError> {
    if expected_owner_uid == u32::MAX {
        return Err(ProviderError::Storage);
    }
    let euid = rustix::process::geteuid().as_raw();
    if expected_owner_uid == 0 {
        #[cfg(not(feature = "qa-fixtures"))]
        {
            let _ = euid;
            return Err(ProviderError::Storage);
        }
        #[cfg(feature = "qa-fixtures")]
        {
            if euid != 0 || !is_mapped_non_root_userns() {
                return Err(ProviderError::Storage);
            }
            return validate_directory_for_owner(path, false, 0, true);
        }
    }
    if euid != 0 && euid != expected_owner_uid {
        return Err(ProviderError::Storage);
    }
    if euid == 0 && is_mapped_non_root_userns() {
        return Err(ProviderError::Storage);
    }
    validate_directory_for_owner(path, false, expected_owner_uid, false)
}

fn validate_directory(path: &Path, create: bool) -> Result<(), ProviderError> {
    if rustix::process::geteuid().is_root() {
        #[cfg(not(feature = "qa-fixtures"))]
        {
            return Err(ProviderError::Storage);
        }
        #[cfg(feature = "qa-fixtures")]
        {
            if !is_mapped_non_root_userns() {
                return Err(ProviderError::Storage);
            }
            return validate_directory_for_owner(path, create, 0, true);
        }
    }
    validate_directory_for_owner(path, create, rustix::process::geteuid().as_raw(), false)
}

fn validate_directory_for_owner(
    path: &Path,
    create: bool,
    expected_owner_uid: u32,
    allow_mapped_qa: bool,
) -> Result<(), ProviderError> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ProviderError::Storage);
    }
    let overflow_uid = if allow_mapped_qa && is_mapped_non_root_userns() {
        read_overflow_uid()
    } else {
        None
    };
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
        let is_system_ancestor = !final_dir && (m.uid() == 0 || overflow_uid == Some(m.uid()));
        let sticky_system = is_system_ancestor && m.mode() & 0o1000 != 0;
        if !m.is_dir()
            || (m.uid() != expected_owner_uid && !is_system_ancestor)
            || (m.mode() & 0o022 != 0 && !sticky_system)
            || (final_dir && (m.uid() != expected_owner_uid || m.mode() & 0o7777 != 0o700))
        {
            return Err(ProviderError::Storage);
        }
    }
    Ok(())
}

pub(crate) fn check_file(path: &Path) -> Result<bool, ProviderError> {
    check_file_for_owner(path, rustix::process::geteuid().as_raw())
}

pub(crate) fn check_file_for_owner(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<bool, ProviderError> {
    if expected_owner_uid == u32::MAX {
        return Err(ProviderError::Storage);
    }
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(ProviderError::Storage),
    };
    if !m.is_file() || m.uid() != expected_owner_uid || m.nlink() != 1 || m.mode() & 0o7777 != 0o600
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
