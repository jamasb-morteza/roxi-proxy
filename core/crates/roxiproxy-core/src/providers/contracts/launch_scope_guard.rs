use crate::providers::{
    errors::ProviderError,
    models::{ConfinedLaunchSpec, GuardReleaseReason, ScopeGuardLease, ScopeGuardStartRequest},
};
use std::process::{Child, Command, Stdio};

/// Platform contract for starting an owned execution scope and installing a
/// fail-closed pre-exec network guard before application execution begins.
pub trait LaunchScopeGuard {
    fn start_scope_and_guard(
        &self,
        request: &ScopeGuardStartRequest,
    ) -> Result<ScopeGuardLease, ProviderError>;

    fn verify_guard_active(&self, lease: &ScopeGuardLease) -> Result<(), ProviderError>;

    fn spawn_confined(
        &self,
        _lease: &ScopeGuardLease,
        spec: &ConfinedLaunchSpec,
    ) -> Result<Child, ProviderError> {
        let mut cmd = Command::new(&spec.program);
        cmd.env_clear()
            .envs(&spec.env)
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(ref wd) = spec.working_directory
            && wd.is_dir()
        {
            cmd.current_dir(wd);
        }
        cmd.spawn().map_err(|_| ProviderError::Storage)
    }

    fn attest_launched_process(
        &self,
        _lease: &ScopeGuardLease,
        _pid: u32,
        _start_ticks: u64,
        _spec: &ConfinedLaunchSpec,
    ) -> Result<(), ProviderError> {
        Ok(())
    }

    fn revoke_and_release(
        &self,
        lease: ScopeGuardLease,
        reason: GuardReleaseReason,
    ) -> Result<(), ProviderError>;
}

/// Default production guard while `RP-06B` host routing & root packaging remain gated.
/// Always fails closed without launching external applications or mutating routes.
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledProductionScopeGuard;

impl LaunchScopeGuard for DisabledProductionScopeGuard {
    fn start_scope_and_guard(
        &self,
        _request: &ScopeGuardStartRequest,
    ) -> Result<ScopeGuardLease, ProviderError> {
        Err(ProviderError::UnsupportedOperation)
    }

    fn verify_guard_active(&self, _lease: &ScopeGuardLease) -> Result<(), ProviderError> {
        Err(ProviderError::UnsupportedOperation)
    }

    fn spawn_confined(
        &self,
        _lease: &ScopeGuardLease,
        _spec: &ConfinedLaunchSpec,
    ) -> Result<Child, ProviderError> {
        Err(ProviderError::UnsupportedOperation)
    }

    fn attest_launched_process(
        &self,
        _lease: &ScopeGuardLease,
        _pid: u32,
        _start_ticks: u64,
        _spec: &ConfinedLaunchSpec,
    ) -> Result<(), ProviderError> {
        Err(ProviderError::UnsupportedOperation)
    }

    fn revoke_and_release(
        &self,
        _lease: ScopeGuardLease,
        _reason: GuardReleaseReason,
    ) -> Result<(), ProviderError> {
        Ok(())
    }
}
