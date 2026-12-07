use crate::{
    adapters::{
        InstallLock, create_link, ensure_directory, repair_version, stage_version, switch_current,
        sync_dir, systemd, verify_link,
    },
    dto::ActivationReport,
    errors::InstallError,
    models::{
        InstallPaths, active_version, check_entrypoints, verify_entrypoints,
        verify_managed_version, version_target,
    },
};
use roxiproxy_core::paths::AppPaths;
use roxiproxy_release::{actions::verify_release, models::TrustPolicy};
use std::path::Path;

pub enum ActivationOperation<'a> {
    Update(&'a Path),
    Repair(&'a Path),
    Rollback(semver::Version),
}

/// Serialized managed lifecycle only. No package-managed or arbitrary daemon operations.
pub async fn activate_version(
    paths: &AppPaths,
    install: &InstallPaths,
    trust: &TrustPolicy,
    operation: ActivationOperation<'_>,
) -> Result<ActivationReport, InstallError> {
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if install.data != paths.data_dir() || install.bin != paths.bin_dir() {
        return Err(InstallError::InvalidPaths);
    }
    ensure_directory(&install.data)?;
    let _lock = InstallLock::acquire(&install.data.join("install.lock"))?;
    let versions = install.data.join("versions");
    ensure_directory(&versions)?;
    ensure_directory(&install.bin)?;
    let old = active_version(install)?;
    let repair = matches!(operation, ActivationOperation::Repair(_));
    let (release, next, state) = match operation {
        ActivationOperation::Update(bundle) => {
            if trust.expected_version.cmp_precedence(&old).is_le() {
                return Err(InstallError::DowngradeForbidden);
            }
            (
                verify_release(bundle, trust)?,
                trust.expected_version.clone(),
                "updated",
            )
        }
        ActivationOperation::Repair(bundle) => {
            if trust.expected_version != old {
                return Err(InstallError::VersionConflict);
            }
            (verify_release(bundle, trust)?, old.clone(), "repaired")
        }
        ActivationOperation::Rollback(version) => {
            if version.cmp_precedence(&old).is_ge() {
                return Err(InstallError::DowngradeForbidden);
            }
            (
                verify_managed_version(install, trust, &version)?,
                version,
                "rolled_back",
            )
        }
    };
    let file = paths.user_service_file();
    let unit = systemd::render_unit(paths)?;
    // A repair may recreate missing managed links but never replace foreign entries.
    if repair {
        check_entrypoints(install, true)?;
    } else {
        verify_entrypoints(install)?;
        verify_managed_version(install, trust, &old)?;
        stage_version(&versions, &versions.join(next.to_string()), &release)?;
    }
    prepare_unit(paths, &file, &unit).await?;
    stop_owned(&file, &unit).await?;
    if repair {
        let quarantine = repair_version(&versions, &release)?;
        for name in ["roxiproxy", "roxiproxy-daemon"] {
            create_link(
                &install.bin.join(name),
                &install.data.join("current").join(name),
            )?;
        }
        sync_dir(&install.bin)?;
        verify_entrypoints(install)?;
        let started = async {
            start_owned(&file, &unit).await?;
            wait_ready(paths, &file, &unit, &next).await
        }
        .await;
        if let Err(e) = started {
            let _ = stop_owned(&file, &unit).await;
            return Err(e);
        }
        systemd::enable_service().await?;
        return Ok(ActivationReport {
            state,
            previous_version: old.to_string(),
            version: next.to_string(),
            ready: true,
            quarantine,
        });
    }
    let from = version_target(&old);
    let to = version_target(&next);
    let activation = async {
        switch_current(&install.data, &from, &to)?;
        start_owned(&file, &unit).await?;
        wait_ready(paths, &file, &unit, &next).await?;
        Ok::<_, InstallError>(())
    }
    .await;
    if activation.is_err() {
        // Never switch under an unconfirmed running service; report rollback failure.
        if stop_owned(&file, &unit).await.is_err() {
            return Err(InstallError::RollbackFailed);
        }
        let restored = async {
            if verify_link(&install.data.join("current"), &to).unwrap_or(false) {
                switch_current(&install.data, &to, &from)?;
            } else if !verify_link(&install.data.join("current"), &from)? {
                return Err(InstallError::RollbackFailed);
            }
            start_owned(&file, &unit).await?;
            wait_ready(paths, &file, &unit, &old).await
        }
        .await;
        return Err(if restored.is_ok() {
            InstallError::ActivationRolledBack
        } else {
            InstallError::RollbackFailed
        });
    }
    systemd::enable_service().await?;
    Ok(ActivationReport {
        state,
        previous_version: old.to_string(),
        version: next.to_string(),
        ready: true,
        quarantine: None,
    })
}

async fn prepare_unit(paths: &AppPaths, file: &Path, unit: &str) -> Result<(), InstallError> {
    use roxiproxy_ipc::{
        adapters::{RuntimeInspection, inspect_runtime, probe, probe_service},
        errors::IpcError,
    };
    use std::{io::ErrorKind, time::Duration};
    let exists = systemd::unit_matches(file, unit)?;
    let mut state = systemd::inspect_service().await?;
    if exists {
        if state.absent() {
            systemd::reload_manager().await?;
            state = systemd::inspect_service().await?;
        }
        state.require_owned(file)?;
    } else if !state.absent() {
        return Err(InstallError::ServiceConflict);
    }
    match inspect_runtime(paths) {
        RuntimeInspection::NoSocket => (),
        RuntimeInspection::Socket(socket) if state.pid == 0 => {
            match probe(&socket, Duration::from_millis(500)).await {
                Err(IpcError::Io(e))
                    if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {}
                _ => return Err(InstallError::ServiceConflict),
            }
        }
        RuntimeInspection::Socket(socket) => {
            probe_service(&socket, Duration::from_millis(1000), state.pid)
                .await
                .map_err(|_| InstallError::ServiceConflict)?;
        }
        _ => return Err(InstallError::ServiceConflict),
    }
    if !exists {
        systemd::create_unit(file, unit)?;
        systemd::reload_manager().await?;
    }
    require_owned(file, unit).await
}

async fn require_owned(file: &Path, unit: &str) -> Result<(), InstallError> {
    if !systemd::unit_matches(file, unit)? {
        return Err(InstallError::ServiceConflict);
    }
    systemd::inspect_service().await?.require_owned(file)
}
async fn stop_owned(file: &Path, unit: &str) -> Result<(), InstallError> {
    require_owned(file, unit).await?;
    systemd::stop_service().await?;
    let state = systemd::inspect_service().await?;
    state.require_owned(file)?;
    if state.pid != 0 || state.active != "inactive" {
        return Err(InstallError::ServiceNotReady);
    }
    Ok(())
}
async fn start_owned(file: &Path, unit: &str) -> Result<(), InstallError> {
    require_owned(file, unit).await?;
    systemd::start_service().await
}
async fn wait_ready(
    paths: &AppPaths,
    file: &Path,
    unit: &str,
    version: &semver::Version,
) -> Result<(), InstallError> {
    use roxiproxy_ipc::adapters::{RuntimeInspection, inspect_runtime, probe_service};
    use std::time::Duration;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            require_owned(file, unit).await?;
            let state = systemd::inspect_service().await?;
            if state.active == "active"
                && state.pid != 0
                && let RuntimeInspection::Socket(socket) = inspect_runtime(paths)
                && let Ok(peer) =
                    probe_service(&socket, Duration::from_millis(500), state.pid).await
                && peer.core_version == version.to_string()
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| InstallError::ServiceNotReady)?
}
