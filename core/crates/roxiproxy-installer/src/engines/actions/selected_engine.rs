use super::super::adapters::{inspect_directory, selected};
use crate::errors::InstallError;
use roxiproxy_release::models::{EngineKind, EngineTrust};
use std::path::Path;
pub fn selected_engine(root: &Path, kind: EngineKind) -> Result<EngineTrust, InstallError> {
    if root.file_name().and_then(|n| n.to_str()) != Some("providers") {
        return Err(InstallError::InvalidPaths);
    }
    let engine = root.join(kind.name());
    if !inspect_directory(root)? || !inspect_directory(&engine)? {
        return Err(InstallError::ManagedReleaseInvalid);
    }
    let version = selected(&engine)?.ok_or(InstallError::ManagedReleaseInvalid)?;
    super::super::models::engine_policy(kind, &version.to_string())
}
pub fn require_selected(root: &Path, trust: &EngineTrust) -> Result<(), InstallError> {
    if selected(&root.join(trust.engine.name()))?.as_ref() != Some(&trust.version) {
        return Err(InstallError::VersionConflict);
    }
    Ok(())
}
