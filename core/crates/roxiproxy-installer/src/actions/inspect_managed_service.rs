use crate::{
    adapters::{
        self,
        systemd::{self, ServiceTarget},
    },
    dto::{BootstrapState, ServiceStatus},
    models::{
        BootstrapPolicy, InstallPaths, active_version, verify_entrypoints, verify_managed_version,
    },
};
use roxiproxy_core::paths::AppPaths;
use roxiproxy_ipc::adapters::{RuntimeInspection, inspect_runtime, probe_service};
use std::time::Duration;

pub async fn inspect_managed_service(
    paths: &AppPaths,
    install: &InstallPaths,
    state: BootstrapState,
    policy: Option<&BootstrapPolicy>,
) -> ServiceStatus {
    tokio::time::timeout(
        Duration::from_secs(5),
        inspect_with_service(paths, install, state, policy, &ServiceTarget::production()),
    )
    .await
    .unwrap_or_else(|_| ServiceStatus::unavailable("unknown", "SERVICE_COMMAND_FAILED"))
}

pub(super) async fn inspect_with_service(
    paths: &AppPaths,
    install: &InstallPaths,
    state: BootstrapState,
    policy: Option<&BootstrapPolicy>,
    service: &ServiceTarget,
) -> ServiceStatus {
    let unavailable = ServiceStatus::unavailable;
    if !matches!(
        state,
        BootstrapState::Ready | BootstrapState::InstalledUnverified | BootstrapState::Unresponsive
    ) {
        return unavailable("unknown", "CORE_STATE_BLOCKED");
    }
    let file = service.file(paths);
    let Ok(unit) = systemd::render_unit(paths) else {
        return unavailable("unknown", "INVALID_PATHS");
    };
    let Ok(exists) = systemd::unit_matches(&file, &unit) else {
        return unavailable("foreign", "SERVICE_CONFLICT");
    };
    let Ok(observed) = service.inspect().await else {
        return unavailable("unknown", "SERVICE_COMMAND_FAILED");
    };
    if exists && observed.require_owned(&file).is_err() || !exists && !observed.absent() {
        return unavailable("foreign", "SERVICE_CONFLICT");
    }
    if !exists && state != BootstrapState::InstalledUnverified {
        return unavailable("external", "EXTERNAL_CORE");
    }
    let mut report = ServiceStatus {
        ownership: if exists { "managed" } else { "absent" },
        active: Some(observed.active.clone()),
        main_pid: (observed.pid != 0).then_some(observed.pid),
        enabled: None,
        version: None,
        ipc_protocol: None,
        ready: false,
        actions: vec![],
        detail: None,
    };
    if exists {
        let Ok(enabled) = service.enabled().await else {
            report.detail = Some("SERVICE_CONFLICT");
            return report;
        };
        report.enabled = Some(enabled);
    }
    let Ok(version) = active_version(install) else {
        report.detail = Some("MANAGED_RELEASE_INVALID");
        return report;
    };
    report.version = Some(version.to_string());
    if observed.pid != 0
        && observed.active == "active"
        && let RuntimeInspection::Socket(socket) = inspect_runtime(paths)
        && let Ok(peer) = probe_service(&socket, Duration::from_millis(800), observed.pid).await
        && peer.core_version == version.to_string()
    {
        report.ipc_protocol = Some(peer.version);
        report.ready = true;
    }
    let Some(policy) = policy else {
        report.detail = Some("TRUST_NOT_CONFIGURED");
        return report;
    };
    if rustix::process::geteuid().is_root()
        || verify_entrypoints(install).is_err()
        || verify_managed_version(install, &policy.trust, &version).is_err()
    {
        report.detail = Some("MANAGED_RELEASE_INVALID");
        return report;
    }
    if adapters::pending_activation(&install.data).unwrap_or(true) {
        report.detail = Some("RECOVERY_REQUIRED");
        return report;
    }
    if observed.active == "active" && report.ready {
        report.actions.extend(["stop", "restart"]);
    } else if observed.pid == 0
        && matches!(observed.active.as_str(), "inactive" | "failed")
        && state == BootstrapState::InstalledUnverified
    {
        report.actions.push("start");
    } else {
        report.detail = Some("SERVICE_NOT_READY");
        return report;
    }
    if exists {
        report.actions.push(if report.enabled == Some(true) {
            "disable"
        } else {
            "enable"
        });
    }
    report
}
