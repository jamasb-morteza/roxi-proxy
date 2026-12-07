use crate::{
    adapters::{sync_dir, validate_version},
    errors::InstallError,
};
use roxiproxy_release::models::VerifiedRelease;
use rustix::fs::{CWD, RenameFlags, renameat_with};
use std::{fs, path::Path};

/// Detach a verified directory before removing its four known files. An interruption
/// leaves only recognized staging scratch, never a partially deleted version.
pub fn remove_verified_version(
    versions: &Path,
    release: &VerifiedRelease,
) -> Result<(), InstallError> {
    let source = versions.join(release.version());
    validate_version(&source, release)?;
    let temp = tempfile::Builder::new()
        .prefix(".stage-")
        .tempdir_in(versions)?
        .keep();
    fs::remove_dir(&temp)?;
    renameat_with(CWD, &source, CWD, &temp, RenameFlags::NOREPLACE)
        .map_err(|e| InstallError::Io(e.into()))?;
    sync_dir(versions)?;
    for name in [
        "roxiproxy",
        "roxiproxy-daemon",
        "release.json",
        "release.sig",
    ] {
        fs::remove_file(temp.join(name))?;
    }
    fs::remove_dir(temp)?;
    sync_dir(versions)
}
