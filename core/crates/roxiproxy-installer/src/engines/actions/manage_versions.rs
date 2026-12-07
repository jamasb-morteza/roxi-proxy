use super::{
    super::{
        adapters::{inspect_directory, select, selected, validate_version},
        dto::{EngineMaintenanceReport, EngineVersionEntry, EngineVersions},
    },
    inspect_engine::{inspect_store, version_path},
};
use crate::{
    adapters::{InstallLock, sync_dir},
    errors::InstallError,
};
use roxiproxy_release::{
    actions::verify_engine,
    models::{EngineKind, EngineTrust},
};
use semver::Version;
use std::{fs, path::Path};

pub fn list_versions(
    root: &Path,
    kind: EngineKind,
    key: [u8; 32],
) -> Result<EngineVersions, InstallError> {
    if root.file_name().and_then(|s| s.to_str()) != Some("providers") {
        return Err(InstallError::InvalidPaths);
    }
    let engine = root.join(kind.name());
    let versions = engine.join("versions");
    let mut result = EngineVersions {
        schema_version: 1,
        engine: kind,
        selected: None,
        entries: vec![],
        unknown_entries: 0,
    };
    for path in [root, engine.as_path(), versions.as_path()] {
        if !inspect_directory(path)? {
            return Ok(result);
        }
    }
    result.selected = selected(&engine)?.map(|v| v.to_string());
    let mut entries = fs::read_dir(&versions)?;
    for item in entries.by_ref().take(32) {
        let item = item?;
        let name = item.file_name();
        let Some(name) = name.to_str() else {
            result.unknown_entries += 1;
            continue;
        };
        let Ok(version) = Version::parse(name) else {
            result.unknown_entries += 1;
            continue;
        };
        if name.len() > 80 || version.to_string() != name {
            result.unknown_entries += 1;
            continue;
        }
        let trust = EngineTrust {
            engine: kind,
            version,
            public_key: key,
        };
        let report = super::inspect_engine(root, &trust);
        let (verified, size, detail) = match report {
            Ok(r) if r.state == "installed_verified" => (true, r.verified_size, None),
            Ok(_) => (false, None, Some("MANAGED_RELEASE_INVALID")),
            Err(e) => (false, None, Some(e.code())),
        };
        result.entries.push(EngineVersionEntry {
            version: name.into(),
            verified,
            verified_size: size,
            detail,
        });
    }
    if entries.next().is_some() {
        return Err(InstallError::VersionConflict);
    }
    result.entries.sort_by(|a, b| {
        Version::parse(&b.version)
            .unwrap()
            .cmp(&Version::parse(&a.version).unwrap())
    });
    Ok(result)
}
#[derive(Clone, Copy)]
pub enum VersionOperation {
    Select,
    Unselect,
    Uninstall,
}
pub fn manage_version(
    root: &Path,
    trust: &EngineTrust,
    operation: VersionOperation,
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
    let _lock = InstallLock::acquire(&engine.join("install.lock"))?;
    if !inspect_store(root, trust)? {
        return Err(InstallError::ManagedReleaseInvalid);
    }
    super::super::models::require_no_runtime_fences(&engine)?;
    let release = verify_engine(&dest, trust)?;
    validate_version(&dest, &release)?;
    let current = selected(&engine)?;
    let state = match operation {
        VersionOperation::Select => {
            select(&engine, &trust.version)?;
            "selected"
        }
        VersionOperation::Unselect => {
            if current.as_ref() != Some(&trust.version) {
                return Err(InstallError::VersionConflict);
            }
            fs::remove_file(engine.join("selected-version"))?;
            sync_dir(&engine)?;
            "unselected"
        }
        VersionOperation::Uninstall => {
            if current.as_ref() == Some(&trust.version) {
                return Err(InstallError::VersionConflict);
            }
            // Rename exact verified contents out of the version list before removal.
            // An interruption leaves a private quarantine, not a partially installed version.
            let quarantine = tempfile::Builder::new()
                .prefix(".removed-")
                .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .tempdir_in(&engine)?;
            let quarantine = quarantine.keep();
            let target = quarantine.join("release");
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                &dest,
                rustix::fs::CWD,
                &target,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(|e| InstallError::Io(e.into()))?;
            let saved = target;
            sync_dir(&quarantine)?;
            sync_dir(dest.parent().ok_or(InstallError::InvalidPaths)?)?;
            sync_dir(&engine)?;
            validate_version(&saved, &release)?;
            for (name, _, _) in release.files() {
                fs::remove_file(saved.join(name))?;
            }
            fs::remove_dir(&saved)?;
            sync_dir(&quarantine)?;
            fs::remove_dir(saved.parent().ok_or(InstallError::InvalidPaths)?)?;
            sync_dir(&engine)?;
            "uninstalled"
        }
    };
    Ok(EngineMaintenanceReport {
        engine: trust.engine,
        version: trust.version.to_string(),
        state,
        process_started: false,
        preserved_quarantine: false,
    })
}
