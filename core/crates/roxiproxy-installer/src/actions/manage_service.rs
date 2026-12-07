use super::lifecycle_service::{prepare_unit, require_owned, start_owned, stop_owned, wait_ready};
use crate::{
    adapters::{
        InstallLock, ensure_directory,
        systemd::{self, ServiceTarget},
    },
    dto::{ServiceOperation, ServiceReport},
    errors::InstallError,
    models::{
        BootstrapPolicy, InstallPaths, active_version, verify_entrypoints, verify_managed_version,
    },
};
use roxiproxy_core::paths::AppPaths;

pub async fn manage_service(
    paths: &AppPaths,
    install: &InstallPaths,
    policy: &BootstrapPolicy,
    operation: ServiceOperation,
    consent: bool,
) -> Result<ServiceReport, InstallError> {
    manage_with_service(
        paths,
        install,
        policy,
        operation,
        consent,
        &ServiceTarget::production(),
    )
    .await
}

pub(super) async fn manage_with_service(
    paths: &AppPaths,
    install: &InstallPaths,
    policy: &BootstrapPolicy,
    operation: ServiceOperation,
    consent: bool,
    service: &ServiceTarget,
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
    if !crate::adapters::exists(&install.data)? {
        return Err(InstallError::ManagedReleaseInvalid);
    }
    ensure_directory(&install.data)?;
    let _lock = InstallLock::acquire(&install.data.join("install.lock"))?;
    crate::adapters::require_no_activation(&install.data)?;
    let version = active_version(install)?;
    let file = service.file(paths);
    let unit = systemd::render_unit(paths)?;
    if matches!(
        operation,
        ServiceOperation::Stop | ServiceOperation::Disable
    ) {
        require_owned(service, &file, &unit).await?;
        if operation == ServiceOperation::Stop {
            stop_owned(service, &file, &unit).await?;
        } else {
            service.disable().await?;
        }
        let state = service.inspect().await?;
        state.require_owned(&file)?;
        let ready =
            if operation == ServiceOperation::Disable && state.pid != 0 && state.active == "active"
            {
                wait_ready(service, paths, &file, &unit, &version)
                    .await
                    .is_ok()
            } else {
                false
            };
        return Ok(ServiceReport {
            state: if operation == ServiceOperation::Stop {
                "stopped"
            } else {
                "disabled"
            },
            ready,
            version: Some(version.to_string()),
            main_pid: (state.pid != 0).then_some(state.pid),
            enabled: service.enabled().await?,
        });
    }
    ensure_directory(&install.data.join("versions"))?;
    ensure_directory(&install.bin)?;
    verify_entrypoints(install)?;
    verify_managed_version(install, &policy.trust, &version)?;
    prepare_unit(service, paths, &file, &unit).await?;
    if operation == ServiceOperation::Enable {
        service.enable().await?;
        let state = service.inspect().await?;
        let ready = state.pid != 0
            && state.active == "active"
            && wait_ready(service, paths, &file, &unit, &version)
                .await
                .is_ok();
        return Ok(ServiceReport {
            state: "enabled",
            ready,
            version: Some(version.to_string()),
            main_pid: (state.pid != 0).then_some(state.pid),
            enabled: true,
        });
    }
    if operation == ServiceOperation::Restart {
        stop_owned(service, &file, &unit).await?;
    }
    let started = async {
        start_owned(service, paths, &file, &unit).await?;
        wait_ready(service, paths, &file, &unit, &version).await
    }
    .await;
    if let Err(error) = started {
        let _ = stop_owned(service, &file, &unit).await;
        return Err(error);
    }
    let state = service.inspect().await?;
    state.require_owned(&file)?;
    Ok(ServiceReport {
        state: "running",
        ready: true,
        version: Some(version.to_string()),
        main_pid: Some(state.pid),
        enabled: service.enabled().await?,
    })
}
