//! Host restart backend. Only safe old-boot release and attested namespace
//! quarantine are implemented. No active routing grant or arbitrary cleanup.
#[cfg(test)]
use super::{
    host_attestation::mapped_parent_uid, provision_ledger::private_directory,
    provisioned_namespace::ProvisionedNamespace,
};
use super::{
    host_attestation::{HostScope, boot_id, require_host_status_controller, trusted_directory},
    provision_ledger::ProvisionLedger,
    provisioned_namespace::provision_marker,
};
use crate::{
    contracts::{BackendError, RecoveryOutcome, RouteBackend},
    models::{ProvisionPhase, RouteSpec},
};
use std::path::{Path, PathBuf};

pub(crate) struct HostRecoveryBackend {
    state: PathBuf,
    cgroup_parent: PathBuf,
    allowed_uid: u32,
    boot: [u8; 16],
    fixture: bool,
    provision_ledger: Option<ProvisionLedger>,
}

impl HostRecoveryBackend {
    pub(crate) fn new(state: &Path, allowed_uid: u32) -> Result<Self, BackendError> {
        require_host_status_controller()?;
        trusted_directory(state)?;
        if allowed_uid == 0 || allowed_uid == u32::MAX {
            return Err(BackendError);
        }
        let ledger = ProvisionLedger::open(state)?;
        ledger.retire_prior_boots()?;
        Ok(Self {
            state: state.into(),
            cgroup_parent: PathBuf::from("/sys/fs/cgroup/roxiproxy.slice"),
            allowed_uid,
            boot: boot_id()?,
            fixture: false,
            provision_ledger: Some(ledger),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_tests(state: &Path, allowed_uid: u32) -> Self {
        let ledger = ProvisionLedger::open(state).unwrap();
        ledger.retire_prior_boots().unwrap();
        Self {
            state: state.into(),
            cgroup_parent: PathBuf::from("/sys/fs/cgroup/roxiproxy.slice"),
            allowed_uid,
            boot: boot_id().unwrap(),
            fixture: false,
            provision_ledger: Some(ledger),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_fixture(
        state: &Path,
        cgroup_parent: &Path,
        allowed_uid: u32,
    ) -> Result<Self, BackendError> {
        crate::actions::native_fixture_launcher::check_fixture_context()?;
        private_directory(state)?;
        if cgroup_parent != ProvisionedNamespace::fixture_parent()?
            || allowed_uid == 0
            || allowed_uid == u32::MAX
            || allowed_uid != mapped_parent_uid()?
        {
            return Err(BackendError);
        }
        let ledger = ProvisionLedger::open(state)?;
        ledger.retire_prior_boots()?;
        Ok(Self {
            state: state.into(),
            cgroup_parent: cgroup_parent.into(),
            allowed_uid,
            boot: boot_id()?,
            fixture: true,
            provision_ledger: Some(ledger),
        })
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
            // Never retire a prior-boot journal entry if the provisioning
            // ledger has an active same-boot record for the same slot/gen.
            if self.provision_ledger.as_ref().is_some_and(|ledger| {
                ledger
                    .find(spec.key)
                    .ok()
                    .flatten()
                    .is_some_and(|record| record.boot_id == self.boot)
            }) {
                return Err(BackendError);
            }
            // Kernel boot-local cgroups, netns, nftables and routes cannot
            // survive a reboot. Never delete same-named new-boot resources.
            // No persistent firewall/route restore is part of this backend.
            return Ok(RecoveryOutcome::Released);
        }
        let ledger = self.provision_ledger.as_ref().ok_or(BackendError)?;
        let record = ledger.find(spec.key)?.ok_or(BackendError)?;
        if !matches!(
            record.phase,
            ProvisionPhase::RouteAssociated | ProvisionPhase::Releasing
        ) {
            return Err(BackendError);
        }
        let scope = HostScope::capture_at(
            &self.state,
            &self.cgroup_parent,
            *spec,
            record,
            self.fixture,
        )?;
        scope.verify()?;
        scope.network.quarantine(&provision_marker(record))?;
        scope.network.quarantine(&spec.ownership_marker())?;
        scope.verify()?;
        // A deny-only guard is not proof of route removal or empty scope.
        // Keep the durable recovery intent and refuse service readiness.
        Err(BackendError)
    }

    fn finish_restart_reconciliation(&mut self) -> Result<(), BackendError> {
        if let Some(ledger) = &self.provision_ledger {
            ledger.require_clear()?;
        }
        Ok(())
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
                group: None,
                profile: 1,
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
            cgroup_parent: PathBuf::from("/sys/fs/cgroup/roxiproxy.slice"),
            allowed_uid: 1000,
            boot: current,
            fixture: false,
            provision_ledger: None,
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
