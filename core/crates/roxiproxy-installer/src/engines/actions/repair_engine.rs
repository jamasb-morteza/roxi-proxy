use super::{
    super::{
        adapters::{publish_version, validate_version},
        dto::EngineMaintenanceReport,
        models::require_no_runtime_fences,
    },
    inspect_engine::{inspect_store, version_path},
};
use crate::{
    adapters::{InstallLock, sync_dir},
    errors::InstallError,
};
use roxiproxy_release::{actions::verify_engine, models::EngineTrust};
use std::{os::unix::fs::PermissionsExt, path::Path};

/// Only replace an existing private version directory; preserve all old bytes
/// by an atomic exchange with a verified release on the same filesystem.
pub fn repair_engine(
    root: &Path,
    bundle: &Path,
    trust: &EngineTrust,
    consent: bool,
) -> Result<EngineMaintenanceReport, InstallError> {
    if !consent {
        return Err(InstallError::ConsentRequired);
    }
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if !cfg!(target_arch = "x86_64") {
        return Err(InstallError::InvalidPolicy);
    }
    if !inspect_store(root, trust)? {
        return Err(InstallError::ManagedReleaseInvalid);
    }
    let engine = root.join(trust.engine.name());
    let dest = version_path(root, trust)?;
    let release = verify_engine(bundle, trust)?;
    let _lock = InstallLock::acquire(&engine.join("install.lock"))?;
    require_no_runtime_fences(&engine)?;
    if !inspect_store(root, trust)? {
        return Err(InstallError::ManagedReleaseInvalid);
    }
    let mut preserved = false;
    if validate_version(&dest, &release).is_err() {
        let quarantine = tempfile::Builder::new()
            .prefix(".repair-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&engine)?;
        let replacement = quarantine.path().join("previous");
        publish_version(quarantine.path(), &replacement, &release)?;
        let quarantine = quarantine.keep();
        sync_dir(&engine)?;
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            &replacement,
            rustix::fs::CWD,
            &dest,
            rustix::fs::RenameFlags::EXCHANGE,
        )
        .map_err(|e| InstallError::Io(e.into()))?;
        sync_dir(&quarantine)?;
        sync_dir(dest.parent().ok_or(InstallError::InvalidPaths)?)?;
        validate_version(&dest, &release)?;
        preserved = true;
    }
    Ok(EngineMaintenanceReport {
        engine: trust.engine,
        version: trust.version.to_string(),
        state: "repaired",
        process_started: false,
        preserved_quarantine: preserved,
    })
}
