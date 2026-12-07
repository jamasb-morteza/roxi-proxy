use crate::{adapters::sync_dir, errors::InstallError};
use semver::Version;
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

pub fn selected(engine: &Path) -> Result<Option<Version>, InstallError> {
    let file = engine.join("selected-version");
    let m = match fs::symlink_metadata(&file) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o600
        || m.len() > 80
    {
        return Err(InstallError::VersionConflict);
    }
    let bytes = roxiproxy_release::adapters::read_bounded(&file, 80)?;
    let raw = std::str::from_utf8(&bytes).map_err(|_| InstallError::VersionConflict)?;
    let version = Version::parse(raw).map_err(|_| InstallError::VersionConflict)?;
    if version.to_string() != raw {
        return Err(InstallError::VersionConflict);
    }
    Ok(Some(version))
}
pub fn select(engine: &Path, version: &Version) -> Result<(), InstallError> {
    selected(engine)?;
    let mut temp = tempfile::NamedTempFile::new_in(engine)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    temp.write_all(version.to_string().as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist(engine.join("selected-version"))
        .map_err(|e| InstallError::Io(e.error))?;
    sync_dir(engine)
}
