use super::lifecycle_service::{require_owned, stop_owned};
use crate::{
    adapters::{
        self, InstallLock, ensure_directory, exists,
        systemd::{self, ServiceTarget},
    },
    dto::UninstallReport,
    errors::InstallError,
    models::{InstallPaths, active_version, verify_managed_version, version_target},
};
use roxiproxy_core::paths::AppPaths;
use roxiproxy_ipc::{
    adapters::{RuntimeInspection, inspect_runtime, probe},
    errors::IpcError,
};
use roxiproxy_release::models::TrustPolicy;
use std::{fs, io::ErrorKind, time::Duration};

pub async fn uninstall_core(
    paths: &AppPaths,
    install: &InstallPaths,
    trust: &TrustPolicy,
    consent: bool,
) -> Result<UninstallReport, InstallError> {
    uninstall_with_service(paths, install, trust, consent, &ServiceTarget::production()).await
}

pub(super) async fn uninstall_with_service(
    paths: &AppPaths,
    install: &InstallPaths,
    trust: &TrustPolicy,
    consent: bool,
    service: &ServiceTarget,
) -> Result<UninstallReport, InstallError> {
    if !consent {
        return Err(InstallError::ConsentRequired);
    }
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if install.data != paths.data_dir() || install.bin != paths.bin_dir() {
        return Err(InstallError::InvalidPaths);
    }
    let file = service.file(paths);
    let unit = systemd::render_unit(paths)?;
    if !exists(&install.data)? {
        if exists(&file)? || !service.inspect().await?.absent() {
            return Err(InstallError::ServiceConflict);
        }
        return Ok(UninstallReport {
            state: "not_installed",
            removed_versions: vec![],
            retained_entries: 0,
            configuration_preserved: true,
        });
    }
    ensure_directory(&install.data)?;
    let _lock = InstallLock::acquire(&install.data.join("install.lock"))?;
    adapters::require_no_activation(&install.data)?;
    let versions = install.data.join("versions");
    ensure_directory(&versions)?;
    let current = install.data.join("current");
    let active = if exists(&current)? {
        let version = active_version(install)?;
        verify_managed_version(install, trust, &version)?;
        Some(version)
    } else {
        None
    };
    // Only our exact symlinks may be removed; never touch another package's executables.
    let mut links = Vec::new();
    if exists(&install.bin)? {
        ensure_directory(&install.bin)?;
        for name in ["roxiproxy", "roxiproxy-daemon"] {
            let link = install.bin.join(name);
            if adapters::verify_link(&link, &current.join(name))? {
                links.push(link);
            }
        }
    }
    let mut verified = Vec::new();
    let mut retained = 0;
    for entry in fs::read_dir(&versions)? {
        let entry = entry?;
        let name = entry.file_name();
        let version = name.to_str().and_then(|n| semver::Version::parse(n).ok());
        if let Some(version) = version
            && verify_managed_version(install, trust, &version).is_ok()
        {
            verified.push(version);
        } else {
            retained += 1;
        }
    }
    let unit_exists = systemd::unit_matches(&file, &unit)?;
    if active.is_none() && verified.is_empty() && (!links.is_empty() || unit_exists) {
        return Err(InstallError::ManagedReleaseInvalid);
    }
    if unit_exists {
        require_owned(service, &file, &unit).await?;
        stop_owned(service, &file, &unit).await?;
        service.disable().await?;
    } else if !service.inspect().await?.absent() {
        return Err(InstallError::ServiceConflict);
    }
    // Never delete files under an independently running daemon.
    match inspect_runtime(paths) {
        RuntimeInspection::NoSocket => (),
        RuntimeInspection::Socket(socket) => match probe(&socket, Duration::from_millis(500)).await
        {
            Err(IpcError::Io(e))
                if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {}
            _ => return Err(InstallError::ServiceConflict),
        },
        _ => return Err(InstallError::ServiceConflict),
    }
    if unit_exists {
        if !systemd::unit_matches(&file, &unit)? {
            return Err(InstallError::ServiceConflict);
        }
        fs::remove_file(&file)?;
        adapters::sync_dir(file.parent().ok_or(InstallError::InvalidPaths)?)?;
        systemd::reload_manager().await?;
        if !service.inspect().await?.absent() {
            return Err(InstallError::ServiceConflict);
        }
    }
    for link in &links {
        fs::remove_file(link)?;
    }
    if !links.is_empty() {
        adapters::sync_dir(&install.bin)?;
    }
    if let Some(version) = active {
        if !adapters::verify_link(&current, &version_target(&version))? {
            return Err(InstallError::VersionConflict);
        }
        fs::remove_file(&current)?;
        adapters::sync_dir(&install.data)?;
    }
    let mut removed = Vec::new();
    for version in verified {
        let release = verify_managed_version(install, trust, &version)?;
        adapters::remove_verified_version(&versions, &release)?;
        removed.push(version.to_string());
    }
    removed.sort();
    Ok(UninstallReport {
        state: if removed.is_empty() && links.is_empty() && !unit_exists {
            "not_installed"
        } else {
            "uninstalled"
        },
        removed_versions: removed,
        retained_entries: retained,
        configuration_preserved: true,
    })
}
