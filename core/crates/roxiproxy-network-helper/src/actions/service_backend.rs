use crate::{
    contracts::{BackendError, RecoveryOutcome, RouteBackend},
    models::RouteSpec,
};

/// Temporary production adapter. It intentionally has no host mutation
/// implementation; non-empty journals therefore stop service startup.
pub(crate) struct DisabledHostBackend;

impl RouteBackend for DisabledHostBackend {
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
        _spec: &RouteSpec,
    ) -> Result<RecoveryOutcome, BackendError> {
        Err(BackendError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        actions::ownership_journal::{JournalEntry, JournalIntent, JournalPayload},
        actions::{OwnershipJournal, RouteLifecycle},
        models::{Owner, RevisionFence, RouteKey, RouteOwner, RoutePhase},
    };
    use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt};

    fn private_dir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    fn spec() -> RouteSpec {
        RouteSpec {
            key: RouteKey {
                slot: 7,
                generation: 1,
            },
            owner: RouteOwner {
                peer: Owner {
                    uid: 1000,
                    pid: 1234,
                },
                start_ticks: 10,
                scope_device: 11,
                scope_inode: 12,
                net_device: 13,
                net_inode: 14,
                user_device: 15,
                user_inode: 16,
                boot_id: [1; 16],
            },
            revisions: RevisionFence {
                application: 1,
                group: None,
                profile: 1,
            },
        }
    }

    #[test]
    fn service_opens_a_durable_empty_journal_without_enabling_mutation() {
        let directory = private_dir();
        let journal = OwnershipJournal::open(directory.path()).unwrap();
        let manager = RouteLifecycle::open(DisabledHostBackend, journal).unwrap();
        assert_eq!(manager.next_generation(7), Some(1));
        assert!(manager.recovered_entries().is_empty());
    }

    #[test]
    fn service_fails_closed_and_keeps_unresolved_ownership_records() {
        let directory = private_dir();
        let route = spec();
        {
            let mut journal = OwnershipJournal::open(directory.path()).unwrap();
            let mut payload = JournalPayload::default();
            payload
                .generations
                .insert(route.key.slot, route.key.generation);
            payload.entries = BTreeMap::from([(
                route.key.slot,
                JournalEntry {
                    spec: route,
                    phase: RoutePhase::Active,
                    intent: JournalIntent::None,
                },
            )]);
            journal.commit(payload).unwrap();
        }

        let journal = OwnershipJournal::open(directory.path()).unwrap();
        assert!(matches!(
            RouteLifecycle::open(DisabledHostBackend, journal),
            Err(crate::actions::LifecycleError::RecoveryRequired)
        ));

        let journal = OwnershipJournal::open(directory.path()).unwrap();
        let record = journal.payload().entries.get(&route.key.slot).unwrap();
        assert_eq!(record.intent, JournalIntent::Recover);
        assert_eq!(record.phase, RoutePhase::RecoveryRequired);
    }
}
