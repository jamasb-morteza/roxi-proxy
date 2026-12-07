use crate::{
    adapters::{
        InstallLock, create_link, ensure_directory, exists, stage_version, sync_dir,
        validate_version, verify_link,
    },
    dto::InstallReport,
    errors::InstallError,
    models::InstallPaths,
};
use roxiproxy_release::models::VerifiedRelease;
use std::{fs, path::PathBuf};

const NAMES: [&str; 2] = ["roxiproxy", "roxiproxy-daemon"];

/// Initial activation only. Never replace a different current version or unmanaged file.
pub fn install_core(
    paths: &InstallPaths,
    release: &VerifiedRelease,
) -> Result<InstallReport, InstallError> {
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if paths.data == paths.bin
        || paths.data.starts_with(&paths.bin)
        || paths.bin.starts_with(&paths.data)
        || paths.data.file_name().and_then(|n| n.to_str()) != Some("roxiproxy")
    {
        return Err(InstallError::InvalidPaths);
    }
    ensure_directory(&paths.data)?;
    let _lock = InstallLock::acquire(&paths.data.join("install.lock"))?;
    crate::adapters::require_no_activation(&paths.data)?;
    ensure_directory(&paths.bin)?;
    let versions = paths.data.join("versions");
    ensure_directory(&versions)?;
    let version = release.version();
    let target = PathBuf::from("versions").join(version);
    let version_dir = paths.data.join(&target);
    let current = paths.data.join("current");
    let active = match verify_link(&current, &target) {
        Ok(active) => active,
        Err(InstallError::Conflict(_))
            if fs::symlink_metadata(&current).is_ok_and(|m| m.file_type().is_symlink()) =>
        {
            return Err(InstallError::UpgradeRequired);
        }
        Err(error) => return Err(error),
    };
    let links: Vec<_> = NAMES
        .iter()
        .map(|name| (paths.bin.join(name), current.join(name)))
        .collect();
    for (link, target) in &links {
        verify_link(link, target)?;
    }
    reject_external(paths, &links)?;
    // An already active but missing/corrupt version is not silently repaired.
    if active {
        validate_version(&version_dir, release)?;
    }
    let published = stage_version(&versions, &version_dir, release)?;
    let mut created = Vec::new();
    let result = (|| {
        for (link, target) in &links {
            if create_link(link, target)? {
                created.push((link, target));
            }
        }
        sync_dir(&paths.bin)?;
        // Both stable links resolve together at initial current symlink creation.
        create_link(&current, &target)?;
        Ok::<_, InstallError>(())
    })();
    if let Err(error) = result {
        for (link, target) in created.into_iter().rev() {
            if verify_link(link, target).unwrap_or(false) {
                let _ = fs::remove_file(link);
            }
        }
        let _ = sync_dir(&paths.bin);
        // Keep a fully verified inactive version for retry; never remove existing versions.
        return Err(error);
    }
    // A sync failure after activation means activation is visible but durability uncertain.
    sync_dir(&paths.data)?;
    Ok(InstallReport {
        version: version.into(),
        state: if active && !published {
            "already_installed"
        } else {
            "installed"
        },
        current,
        version_dir,
        entrypoints: links.into_iter().map(|(p, _)| p).collect(),
        service_started: false,
    })
}

fn reject_external(paths: &InstallPaths, links: &[(PathBuf, PathBuf)]) -> Result<(), InstallError> {
    let bin = paths.bin.canonicalize()?;
    for dir in &paths.external_bins {
        if !dir.is_absolute() {
            continue;
        }
        if dir.canonicalize().is_ok_and(|p| p == bin) {
            continue;
        }
        for name in NAMES {
            let path = dir.join(name);
            if !exists(&path)? {
                continue;
            }
            // A PATH alias to our exact installed entrypoint is allowed only if it resolves
            // to our managed link itself (directory aliases handled above). Other links fail closed.
            if links.iter().any(|(link, _)| path == *link) {
                continue;
            }
            return Err(InstallError::Conflict(path.display().to_string()));
        }
    }
    Ok(())
}
