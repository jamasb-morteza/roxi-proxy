use crate::{
    adapters::{exists, validate_version, verify_link},
    errors::InstallError,
    models::InstallPaths,
};
use roxiproxy_release::{
    actions::verify_release,
    models::{TrustPolicy, VerifiedRelease},
};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub fn active_version(paths: &InstallPaths) -> Result<semver::Version, InstallError> {
    let current = paths.data.join("current");
    let m = fs::symlink_metadata(&current)?;
    if !m.file_type().is_symlink() || m.uid() != rustix::process::geteuid().as_raw() {
        return Err(InstallError::VersionConflict);
    }
    let target = fs::read_link(current)?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(InstallError::VersionConflict)?;
    let version = semver::Version::parse(name).map_err(|_| InstallError::VersionConflict)?;
    if target != PathBuf::from("versions").join(version.to_string()) {
        return Err(InstallError::VersionConflict);
    }
    Ok(version)
}

pub fn verify_managed_version(
    paths: &InstallPaths,
    trust: &TrustPolicy,
    version: &semver::Version,
) -> Result<VerifiedRelease, InstallError> {
    let directory = paths.data.join("versions").join(version.to_string());
    let meta = fs::symlink_metadata(&directory)?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o7777 != 0o700
    {
        return Err(InstallError::VersionConflict);
    }
    let mut policy = trust.clone();
    policy.expected_version = version.clone();
    let release = verify_release(&directory, &policy)?;
    validate_version(&directory, &release)?;
    Ok(release)
}

pub fn verify_entrypoints(paths: &InstallPaths) -> Result<(), InstallError> {
    check_entrypoints(paths, false)
}

pub fn check_entrypoints(paths: &InstallPaths, allow_missing: bool) -> Result<(), InstallError> {
    for name in ["roxiproxy", "roxiproxy-daemon"] {
        let link = paths.bin.join(name);
        if !verify_link(&link, &paths.data.join("current").join(name))? && !allow_missing {
            return Err(InstallError::VersionConflict);
        }
        for dir in &paths.external_bins {
            if !dir.is_absolute() || dir.canonicalize().ok() == paths.bin.canonicalize().ok() {
                continue;
            }
            if exists(&dir.join(name))? {
                return Err(InstallError::Conflict(dir.join(name).display().to_string()));
            }
        }
    }
    Ok(())
}

pub fn version_target(version: &semver::Version) -> PathBuf {
    Path::new("versions").join(version.to_string())
}
