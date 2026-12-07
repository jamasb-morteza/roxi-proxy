use super::{
    super::{
        adapters::{inspect_directory, publish_version, validate_version},
        dto::EngineReport,
    },
    inspect_engine::{inspect_store, report, version_path},
};
use crate::{
    adapters::{InstallLock, ensure_directory, exists, sync_dir},
    errors::InstallError,
};
use roxiproxy_release::{actions::verify_engine, models::EngineTrust};
use std::path::Path;

/// Preflight is read-only and never authorizes or executes a discovered executable.
pub fn plan_engine(
    root: &Path,
    bundle: &Path,
    trust: &EngineTrust,
) -> Result<EngineReport, InstallError> {
    let dest = version_path(root, trust)?;
    let release = verify_engine(bundle, trust)?;
    if inspect_store(root, trust)? {
        validate_version(&dest, &release)?;
        return Ok(report(trust, "already_installed", Some(release.size())));
    }
    Ok(report(trust, "available_verified", Some(release.size())))
}
pub fn install_engine(
    root: &Path,
    bundle: &Path,
    trust: &EngineTrust,
    consent: bool,
    mut progress: impl FnMut(&'static str),
) -> Result<EngineReport, InstallError> {
    if !consent {
        return Err(InstallError::ConsentRequired);
    }
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if !cfg!(target_arch = "x86_64") {
        return Err(InstallError::InvalidPolicy);
    }
    let dest = version_path(root, trust)?;
    progress("verifying");
    let release = verify_engine(bundle, trust)?;
    let engine = root.join(trust.engine.name());
    let versions = engine.join("versions");
    // Validate all existing ancestors before any writes, including a conflicting destination.
    for path in [root, engine.as_path(), versions.as_path(), dest.as_path()] {
        inspect_directory(path)?;
    }
    ensure_directory(root)?;
    ensure_directory(&engine)?;
    if !inspect_directory(&engine)? {
        return Err(InstallError::UnsafeDirectory);
    }
    let _lock = InstallLock::acquire(&engine.join("install.lock"))?;
    ensure_directory(&versions)?;
    if !inspect_directory(&versions)? {
        return Err(InstallError::UnsafeDirectory);
    }
    if exists(&dest)? {
        validate_version(&dest, &release)?;
        return Ok(report(trust, "already_installed", Some(release.size())));
    }
    // Prevent unbounded version accumulation without implicit deletion.
    if std::fs::read_dir(&versions)?.take(32).count() >= 32 {
        return Err(InstallError::VersionConflict);
    }
    progress("installing");
    publish_version(&versions, &dest, &release)?;
    sync_dir(&engine)?;
    progress("installed");
    Ok(report(trust, "installed_verified", Some(release.size())))
}
