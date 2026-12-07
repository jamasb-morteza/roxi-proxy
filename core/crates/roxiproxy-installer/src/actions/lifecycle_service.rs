use crate::{
    adapters::systemd::{self, ServiceTarget},
    errors::InstallError,
};
use roxiproxy_core::paths::AppPaths;
use std::path::Path;
pub(super) async fn prepare_unit(
    service: &ServiceTarget,
    paths: &AppPaths,
    file: &Path,
    unit: &str,
) -> Result<(), InstallError> {
    use roxiproxy_ipc::{
        adapters::{RuntimeInspection, inspect_runtime, probe, probe_service},
        errors::IpcError,
    };
    use std::{io::ErrorKind, time::Duration};
    let exists = systemd::unit_matches(file, unit)?;
    let mut state = service.inspect().await?;
    if exists {
        if state.absent() {
            systemd::reload_manager().await?;
            state = service.inspect().await?;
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
    require_owned(service, file, unit).await
}

pub(super) async fn require_owned(
    service: &ServiceTarget,
    file: &Path,
    unit: &str,
) -> Result<(), InstallError> {
    if !systemd::unit_matches(file, unit)? {
        return Err(InstallError::ServiceConflict);
    }
    service.inspect().await?.require_owned(file)
}
pub(super) async fn stop_owned(
    service: &ServiceTarget,
    file: &Path,
    unit: &str,
) -> Result<(), InstallError> {
    require_owned(service, file, unit).await?;
    service.stop().await?;
    let mut state = service.inspect().await?;
    state.require_owned(file)?;
    if state.pid == 0 && state.active == "failed" {
        service.reset_failed().await?;
        state = service.inspect().await?;
        state.require_owned(file)?;
    }
    if state.pid != 0 || state.active != "inactive" {
        #[cfg(test)]
        eprintln!("stop did not settle: {state:?}");
        return Err(InstallError::ServiceNotReady);
    }
    Ok(())
}
pub(super) async fn start_owned(
    service: &ServiceTarget,
    paths: &AppPaths,
    file: &Path,
    unit: &str,
) -> Result<(), InstallError> {
    require_owned(service, file, unit).await?;
    // Separate from the installer lock: unrelated blocked lifecycle commands cannot
    // authorize a boot or restart while the durable intent remains.
    let _permit =
        crate::adapters::InstallLock::acquire(&paths.data_dir().join("start-permit.lock"))?;
    service.start().await
}
pub(super) async fn wait_ready(
    service: &ServiceTarget,
    paths: &AppPaths,
    file: &Path,
    unit: &str,
    version: &semver::Version,
) -> Result<(), InstallError> {
    use roxiproxy_ipc::adapters::{RuntimeInspection, inspect_runtime, probe_service};
    use std::time::Duration;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            require_owned(service, file, unit).await?;
            let state = service.inspect().await?;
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
