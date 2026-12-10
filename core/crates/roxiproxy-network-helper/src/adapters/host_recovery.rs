//! Host restart backend. Only safe old-boot release and attested namespace
//! quarantine are implemented. No active routing grant or arbitrary cleanup.
use super::host_attestation::{HostScope, boot_id, require_host_controller, trusted_directory};
use crate::{
    contracts::{BackendError, RecoveryOutcome, RouteBackend},
    models::RouteSpec,
};
use std::path::{Path, PathBuf};

pub(crate) struct HostRecoveryBackend {
    state: PathBuf,
    allowed_uid: u32,
    boot: [u8; 16],
    _provision_ledger: Option<super::provision_ledger::ProvisionLedger>,
}

impl HostRecoveryBackend {
    pub(crate) fn new(state: &Path, allowed_uid: u32) -> Result<Self, BackendError> {
        require_host_controller()?;
        trusted_directory(state)?;
        if allowed_uid == 0 || allowed_uid == u32::MAX {
            return Err(BackendError);
        }
        let ledger = super::provision_ledger::ProvisionLedger::open(state)?;
        ledger.retire_prior_boots()?;
        ledger.require_clear()?;
        Ok(Self {
            state: state.into(),
            allowed_uid,
            boot: boot_id()?,
            _provision_ledger: Some(ledger),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_tests(state: &Path, allowed_uid: u32) -> Self {
        Self {
            state: state.into(),
            allowed_uid,
            boot: boot_id().unwrap(),
            _provision_ledger: None,
        }
    }

    fn prior_boot(&self, spec: &RouteSpec) -> Result<bool, BackendError> {
        if spec.owner.peer.uid != self.allowed_uid
            || spec.owner.boot_id == [0; 16]
            || boot_id()? != self.boot
        {
            return Err(BackendError);
        }
        Ok(spec.owner.boot_id != self.boot)
    }
}

impl RouteBackend for HostRecoveryBackend {
    fn block(&mut self, _spec: &RouteSpec) -> Result<(), BackendError> {
        Err(BackendError)
    }
    fn install(&mut self, _spec: &RouteSpec) -> Result<(), BackendError> {
        Err(BackendError)
    }
    fn activate(&mut self, _spec: &RouteSpec) -> Result<(), BackendError> {
        Err(BackendError)
    }
    fn remove_route(&mut self, _spec: &RouteSpec) -> Result<(), BackendError> {
        Err(BackendError)
    }
    fn release_block_if_empty(&mut self, _spec: &RouteSpec) -> Result<(), BackendError> {
        Err(BackendError)
    }

    fn reconcile_after_restart(
        &mut self,
        spec: &RouteSpec,
    ) -> Result<RecoveryOutcome, BackendError> {
        if self.prior_boot(spec)? {
            // Kernel boot-local cgroups, netns, nftables and routes cannot
            // survive a reboot. Never delete same-named new-boot resources.
            // No persistent firewall/route restore is part of this backend.
            return Ok(RecoveryOutcome::Released);
        }
        let scope = HostScope::capture(&self.state, *spec)?;
        scope.verify()?;
        scope.network.quarantine(&spec.ownership_marker())?;
        scope.verify()?;
        // A deny-only guard is not proof of route removal or empty scope.
        // Keep the durable recovery intent and refuse service readiness.
        Err(BackendError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Owner, RevisionFence, RouteKey, RouteOwner};

    fn spec(boot: [u8; 16], uid: u32) -> RouteSpec {
        RouteSpec {
            key: RouteKey {
                slot: 1,
                generation: 1,
            },
            owner: RouteOwner {
                peer: Owner { uid, pid: 12 },
                start_ticks: 1,
                scope_device: 1,
                scope_inode: 2,
                net_device: 3,
                net_inode: 4,
                user_device: 5,
                user_inode: 6,
                boot_id: boot,
            },
            revisions: RevisionFence {
                application: 1,
                profile: 1,
                group: None,
            },
        }
    }

    #[test]
    fn old_boot_releases_without_touching_current_kernel_same_boot_refuses() {
        let current = boot_id().unwrap();
        let mut old = current;
        old[0] ^= 0x80;
        let mut backend = HostRecoveryBackend {
            state: "/nonexistent".into(),
            allowed_uid: 1000,
            boot: current,
            _provision_ledger: None,
        };
        assert_eq!(
            backend.reconcile_after_restart(&spec(old, 1000)),
            Ok(RecoveryOutcome::Released)
        );
        assert!(backend.reconcile_after_restart(&spec(old, 1001)).is_err());
        assert!(
            backend
                .reconcile_after_restart(&spec(current, 1000))
                .is_err()
        );
        assert!(
            backend
                .reconcile_after_restart(&spec([0; 16], 1000))
                .is_err()
        );
        assert!(backend.activate(&spec(current, 1000)).is_err());
    }
}
