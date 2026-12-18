use crate::providers::{
    errors::ProviderError,
    models::{GuardReleaseReason, ScopeGuardLease, ScopeGuardStartRequest},
};

/// Platform contract for starting an owned execution scope and installing a
/// fail-closed pre-exec network guard before application execution begins.
pub trait LaunchScopeGuard {
    fn start_scope_and_guard(
        &self,
        request: &ScopeGuardStartRequest,
    ) -> Result<ScopeGuardLease, ProviderError>;

    fn verify_guard_active(&self, lease: &ScopeGuardLease) -> Result<(), ProviderError>;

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

    fn revoke_and_release(
        &self,
        _lease: ScopeGuardLease,
        _reason: GuardReleaseReason,
    ) -> Result<(), ProviderError> {
        Ok(())
    }
}
