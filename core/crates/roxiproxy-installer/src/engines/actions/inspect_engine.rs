use super::super::{
    adapters::{inspect_directory, validate_version},
    dto::EngineReport,
};
use crate::errors::InstallError;
use roxiproxy_release::{actions::verify_engine, models::EngineTrust};
use std::path::{Path, PathBuf};

pub(super) fn version_path(root: &Path, trust: &EngineTrust) -> Result<PathBuf, InstallError> {
    let version = trust.version.to_string();
    if version.len() > 80 || root.file_name().and_then(|n| n.to_str()) != Some("providers") {
        return Err(InstallError::InvalidPaths);
    }
    Ok(root
        .join(trust.engine.name())
        .join("versions")
        .join(version))
}
pub(super) fn report(trust: &EngineTrust, state: &'static str, size: Option<u64>) -> EngineReport {
    EngineReport {
        engine: trust.engine,
        version: trust.version.to_string(),
        state,
        verified_size: size,
        runnable: false,
        process_started: false,
    }
}
pub(super) fn inspect_store(root: &Path, trust: &EngineTrust) -> Result<bool, InstallError> {
    let dest = version_path(root, trust)?;
    let engine = root.join(trust.engine.name());
    let versions = engine.join("versions");
    for path in [root, engine.as_path(), versions.as_path(), dest.as_path()] {
        if !inspect_directory(path)? {
            return Ok(false);
        }
    }
    Ok(true)
}
pub fn inspect_engine(root: &Path, trust: &EngineTrust) -> Result<EngineReport, InstallError> {
    let dest = version_path(root, trust)?;
    if !inspect_store(root, trust)? {
        return Ok(report(trust, "not_installed", None));
    }
    let release = verify_engine(&dest, trust)?;
    validate_version(&dest, &release)?;
    Ok(report(trust, "installed_verified", Some(release.size())))
}
