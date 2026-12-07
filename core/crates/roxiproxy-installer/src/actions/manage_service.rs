use crate::{
    adapters::{InstallLock, ensure_directory, systemd, verify_link},
    dto::{ServiceOperation, ServiceReport},
    errors::InstallError,
    models::{
        BootstrapPolicy, InstallPaths, active_version, verify_entrypoints, verify_managed_version,
    },
};
use roxiproxy_core::paths::AppPaths;
use roxiproxy_ipc::{
    adapters::{RuntimeInspection, inspect_runtime, probe_service},
    errors::IpcError,
};
use std::{io::ErrorKind, path::PathBuf, time::Duration};
use tokio::time::sleep;

pub async fn manage_service(
    paths: &AppPaths,
    install: &InstallPaths,
    policy: &BootstrapPolicy,
    operation: ServiceOperation,
    consent: bool,
) -> Result<ServiceReport, InstallError> {
    if !consent {
        return Err(InstallError::ConsentRequired);
    }
    if rustix::process::geteuid().is_root() {
        return Err(InstallError::RootForbidden);
    }
    if install.data != paths.data_dir() || install.bin != paths.bin_dir() {
        return Err(InstallError::InvalidPaths);
    }
    let active = active_version(install)?;
    let version = active.to_string();
    let current = install.data.join("current");
    let target = PathBuf::from("versions").join(&version);
    // Never create a managed service for a missing installation.
    if !verify_link(&current, &target)? {
        return Err(InstallError::ManagedReleaseInvalid);
    }
    ensure_directory(&install.data)?;
    let _lock = InstallLock::acquire(&install.data.join("install.lock"))?;
    crate::adapters::require_no_activation(&install.data)?;
    if !verify_link(&current, &target)? {
        return Err(InstallError::ManagedReleaseInvalid);
    }
    let file = paths.user_service_file();
    let unit = systemd::render_unit(paths)?;
    let exists = systemd::unit_matches(&file, &unit)?;
    let mut state = systemd::inspect_service().await?;
    if exists {
        if state.absent() {
            systemd::reload_manager().await?;
            state = systemd::inspect_service().await?;
        }
        state.require_owned(&file)?;
    } else if !state.absent() {
        return Err(InstallError::ServiceConflict);
    }
    if operation == ServiceOperation::Stop {
        if !exists {
            return Err(InstallError::ServiceConflict);
        }
        systemd::stop_service().await?;
        let stopped = systemd::inspect_service().await?;
        stopped.require_owned(&file)?;
        if stopped.pid != 0 || stopped.active != "inactive" {
            return Err(InstallError::ServiceNotReady);
        }
        return Ok(ServiceReport {
            state: "stopped",
            ready: false,
            version: Some(version),
            main_pid: None,
        });
    }
    // Verify exact installed bytes and ownership before asking systemd to execute anything.
    ensure_directory(&install.data.join("versions"))?;
    verify_managed_version(install, &policy.trust, &active)?;
    ensure_directory(&install.bin)?;
    verify_entrypoints(install)?;
    match inspect_runtime(paths) {
        RuntimeInspection::Socket(socket) => {
            if state.pid == 0 {
                // Refuse to start over a foreign live daemon. Only a refused stale socket is allowed.
                match roxiproxy_ipc::adapters::probe(&socket, Duration::from_millis(500)).await {
                    Err(IpcError::Io(e))
                        if matches!(
                            e.kind(),
                            ErrorKind::NotFound | ErrorKind::ConnectionRefused
                        ) => {}
                    _ => return Err(InstallError::ServiceConflict),
                }
            } else {
                probe_service(&socket, Duration::from_millis(1000), state.pid)
                    .await
                    .map_err(|_| InstallError::ServiceConflict)?;
            }
        }
        RuntimeInspection::NoSocket => (),
        _ => return Err(InstallError::ServiceConflict),
    }
    if !exists {
        systemd::create_unit(&file, &unit)?;
        systemd::reload_manager().await?;
        systemd::inspect_service().await?.require_owned(&file)?;
    }
    if operation == ServiceOperation::Restart {
        systemd::stop_service().await?;
    }
    let readiness = tokio::time::timeout(Duration::from_secs(10), async {
        systemd::start_service().await?;
        loop {
            let state = systemd::inspect_service().await?;
            state.require_owned(&file)?;
            if state.active == "active"
                && state.pid != 0
                && let RuntimeInspection::Socket(socket) = inspect_runtime(paths)
                && let Ok(peer) =
                    probe_service(&socket, Duration::from_millis(500), state.pid).await
                && peer.core_version == version
            {
                return Ok::<u32, InstallError>(state.pid);
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    if let Ok(Ok(pid)) = readiness {
        systemd::inspect_service().await?.require_owned(&file)?;
        systemd::enable_service().await?;
        return Ok(ServiceReport {
            state: "running",
            ready: true,
            version: Some(version),
            main_pid: Some(pid),
        });
    }
    // Stop only the exact managed service; never signal a discovered unrelated process.
    if systemd::inspect_service()
        .await?
        .require_owned(&file)
        .is_ok()
    {
        systemd::stop_service().await?;
    }
    Err(InstallError::ServiceNotReady)
}
