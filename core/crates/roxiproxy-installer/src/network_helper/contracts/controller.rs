use crate::{
    errors::InstallError,
    network_helper::models::{NetworkHelperInstallPaths, StateMountInspection},
};
use std::{future::Future, path::Path, pin::Pin};

pub type ControllerFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, InstallError>> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperUnitState {
    pub load: String,
    pub active: String,
    pub fragment: String,
    pub dropins: String,
    pub reload: String,
    pub pid: u32,
    pub unit_file_state: String,
}

impl HelperUnitState {
    pub fn absent(&self) -> bool {
        self.load == "not-found"
            && self.active == "inactive"
            && self.fragment.is_empty()
            && self.dropins.is_empty()
            && self.pid == 0
    }

    pub fn require_owned_at(&self, unit_path: &Path) -> Result<(), InstallError> {
        if self.load != "loaded"
            || Path::new(&self.fragment) != unit_path
            || !self.dropins.is_empty()
            || self.reload != "no"
        {
            return Err(InstallError::ServiceConflict);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperReadinessProbe {
    pub main_pid: u32,
    pub binary_sha256: String,
    pub routing_enabled: bool,
    pub mutation_supported: bool,
    pub mutation_disabled_confirmed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ProbeReadyRequest<'a> {
    pub paths: &'a NetworkHelperInstallPaths,
    pub unit_name: &'a str,
    pub expected_service_uid: u32,
    pub expected_binary_sha256: &'a str,
    pub prior_pid: Option<u32>,
    pub probe_peer: Option<(u32, u32)>,
    pub expected_dropin: Option<&'a Path>,
}

/// Systemd + mount + live-IPC control contract implemented by `HostSystemdController`
/// for production and by isolated `UserRuntimeSystemdController` / mocks in verification.
pub trait HelperSystemController: Send + Sync {
    fn daemon_reload(&self) -> ControllerFuture<'_, ()>;

    fn inspect_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, HelperUnitState>;

    fn enable_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()>;

    fn disable_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()>;

    fn start_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()>;

    fn restart_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()>;

    fn stop_unit<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()>;

    fn reset_failed<'a>(&'a self, unit_name: &'a str) -> ControllerFuture<'a, ()>;

    fn ensure_state_mount<'a>(
        &'a self,
        state_dir: &'a Path,
        expected_uid: u32,
    ) -> ControllerFuture<'a, StateMountInspection>;

    fn inspect_state_mount<'a>(
        &'a self,
        state_dir: &'a Path,
        expected_uid: u32,
    ) -> ControllerFuture<'a, StateMountInspection>;

    fn unmount_state_mount<'a>(
        &'a self,
        state_dir: &'a Path,
        expected_uid: u32,
    ) -> ControllerFuture<'a, bool>;

    fn probe_service_ready<'a>(
        &'a self,
        paths: &'a NetworkHelperInstallPaths,
        unit_name: &'a str,
        expected_service_uid: u32,
        expected_binary_sha256: &'a str,
        prior_pid: Option<u32>,
        probe_peer: Option<(u32, u32)>,
    ) -> ControllerFuture<'a, HelperReadinessProbe>;

    /// Readiness probe permitting exactly one explicitly consented drop-in path.
    fn probe_service_ready_with_dropin<'a>(
        &'a self,
        req: ProbeReadyRequest<'a>,
    ) -> ControllerFuture<'a, HelperReadinessProbe> {
        self.probe_service_ready(
            req.paths,
            req.unit_name,
            req.expected_service_uid,
            req.expected_binary_sha256,
            req.prior_pid,
            req.probe_peer,
        )
    }

    /// Test-only hook after switching `live_binary` and checkpointing `Switched`.
    fn after_switch_hook(&self) -> ControllerFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}
