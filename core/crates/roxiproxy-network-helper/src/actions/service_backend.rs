//! Durable journal integration against the actual host recovery adapter.
use super::{
    LifecycleError, RouteLifecycle,
    ownership_journal::{JournalEntry, JournalIntent, JournalPayload, OwnershipJournal},
};
use crate::{
    adapters::host_recovery::HostRecoveryBackend,
    models::{Owner, RevisionFence, RouteKey, RouteOwner, RoutePhase, RouteSpec},
};
use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path};

fn directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn spec(old: bool, uid: u32) -> RouteSpec {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let mut boot = [0; 16];
    hex::decode_to_slice(raw.trim().replace('-', ""), &mut boot).unwrap();
    if old {
        boot[0] ^= 0x80;
    }
    RouteSpec {
        key: RouteKey {
            slot: 7,
            generation: 1,
        },
        owner: RouteOwner {
            peer: Owner { uid, pid: 1234 },
            start_ticks: 10,
            scope_device: 11,
            scope_inode: 12,
            net_device: 13,
            net_inode: 14,
            user_device: 15,
            user_inode: 16,
            boot_id: boot,
        },
        revisions: RevisionFence {
            application: 1,
            group: None,
            profile: 1,
        },
    }
}

fn seed(path: &Path, route: RouteSpec) {
    let mut journal = OwnershipJournal::open(path).unwrap();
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

#[test]
fn empty_journal_opens_without_mutation_grant() {
    let dir = directory();
    let backend = HostRecoveryBackend::for_tests(dir.path(), 1000);
    let manager =
        RouteLifecycle::open(backend, OwnershipJournal::open(dir.path()).unwrap()).unwrap();
    assert_eq!(manager.next_generation(7), Some(1));
}

#[test]
fn prior_boot_removes_only_journal_entry_and_keeps_generation() {
    let dir = directory();
    let route = spec(true, 1000);
    seed(dir.path(), route);
    let backend = HostRecoveryBackend::for_tests(dir.path(), 1000);
    let manager =
        RouteLifecycle::open(backend, OwnershipJournal::open(dir.path()).unwrap()).unwrap();
    assert_eq!(manager.next_generation(7), Some(2));
    assert!(manager.recovered_entries().is_empty());
    drop(manager);
    let journal = OwnershipJournal::open(dir.path()).unwrap();
    assert!(journal.payload().entries.is_empty());
    assert_eq!(journal.payload().generations.get(&7), Some(&1));
}

#[test]
fn unresolved_same_boot_and_wrong_user_preserve_recovery_intent() {
    for route in [spec(false, 1000), spec(true, 1001)] {
        let dir = directory();
        seed(dir.path(), route);
        let backend = HostRecoveryBackend::for_tests(dir.path(), 1000);
        let result = RouteLifecycle::open(backend, OwnershipJournal::open(dir.path()).unwrap());
        assert!(matches!(result, Err(LifecycleError::RecoveryRequired)));
        let journal = OwnershipJournal::open(dir.path()).unwrap();
        let entry = journal.payload().entries.get(&7).unwrap();
        assert_eq!(entry.intent, JournalIntent::Recover);
        assert_eq!(entry.phase, RoutePhase::RecoveryRequired);
        assert_eq!(entry.spec, route);
    }
}

fn seed_associated_provision(path: &Path, route: RouteSpec) {
    use crate::{
        adapters::provision_ledger::ProvisionLedger,
        models::{AnchorIdentity, ProvisionPhase, ProvisionRecord, RouteAssociation},
    };
    let ledger = ProvisionLedger::open(path).unwrap();
    let record = ProvisionRecord {
        version: 1,
        key: route.key,
        boot_id: route.owner.boot_id,
        phase: ProvisionPhase::RouteAssociated,
        scope: Some((route.owner.scope_device, route.owner.scope_inode)),
        network: Some((route.owner.net_device, route.owner.net_inode)),
        anchor: Some(AnchorIdentity {
            directory: (50, 60),
            placeholder: (50, 61),
            mount_namespace: (30, 62),
            parent_mount: 63,
            mount: Some(64),
        }),
        route_association: Some(RouteAssociation {
            owner: route.owner,
            revisions: route.revisions,
        }),
    };
    ledger.seed_record_for_tests(record).unwrap();
}

#[test]
fn incomplete_same_boot_provision_blocks_open_even_with_empty_journal() {
    use crate::{
        adapters::provision_ledger::ProvisionLedger,
        models::{ProvisionPhase, ProvisionRecord},
    };
    let dir = directory();
    let route = spec(false, 1000);
    {
        let ledger = ProvisionLedger::open(dir.path()).unwrap();
        let initial = ledger.reserve(route.key).unwrap();
        ledger
            .advance(
                initial,
                ProvisionRecord {
                    phase: ProvisionPhase::ScopeCreated,
                    scope: Some((11, 12)),
                    ..initial
                },
            )
            .unwrap();
    }
    let backend = HostRecoveryBackend::for_tests(dir.path(), 1000);
    let result = RouteLifecycle::open(backend, OwnershipJournal::open(dir.path()).unwrap());
    assert!(matches!(result, Err(LifecycleError::RecoveryRequired)));
}

#[test]
fn prior_boot_associated_provision_and_journal_retire_together_without_kernel_mutation() {
    use crate::{adapters::provision_ledger::ProvisionLedger, models::ProvisionPhase};
    let dir = directory();
    let route = spec(true, 1000);
    seed_associated_provision(dir.path(), route);
    seed(dir.path(), route);

    let backend = HostRecoveryBackend::for_tests(dir.path(), 1000);
    let manager =
        RouteLifecycle::open(backend, OwnershipJournal::open(dir.path()).unwrap()).unwrap();
    assert_eq!(manager.next_generation(route.key.slot), Some(2));
    drop(manager);

    let ledger = ProvisionLedger::open(dir.path()).unwrap();
    ledger.require_clear().unwrap();
    assert_eq!(
        ledger.find(route.key).unwrap().unwrap().phase,
        ProvisionPhase::PriorBootRetired
    );
    assert!(
        ledger
            .find(route.key)
            .unwrap()
            .unwrap()
            .route_association
            .is_some()
    );

    let journal = OwnershipJournal::open(dir.path()).unwrap();
    assert!(journal.payload().entries.is_empty());
    assert_eq!(journal.payload().generations.get(&7), Some(&1));
}

#[test]
fn unassociated_or_mismatched_provision_fails_closed_on_same_boot_journal() {
    use crate::{
        adapters::provision_ledger::ProvisionLedger,
        models::{ProvisionPhase, ProvisionRecord},
    };
    // Case 1: unassociated Quarantined provision record.
    let dir = directory();
    let route = spec(false, 1000);
    {
        let ledger = ProvisionLedger::open(dir.path()).unwrap();
        let initial = ledger.reserve(route.key).unwrap();
        let scope = ProvisionRecord {
            phase: ProvisionPhase::ScopeCreated,
            scope: Some((11, 12)),
            ..initial
        };
        ledger.advance(initial, scope).unwrap();
        let ns = ProvisionRecord {
            phase: ProvisionPhase::NamespaceCreated,
            network: Some((13, 14)),
            ..scope
        };
        ledger.advance(scope, ns).unwrap();
        ledger
            .advance(
                ns,
                ProvisionRecord {
                    phase: ProvisionPhase::Quarantined,
                    ..ns
                },
            )
            .unwrap();
    }
    seed(dir.path(), route);
    let backend = HostRecoveryBackend::for_tests(dir.path(), 1000);
    assert!(matches!(
        RouteLifecycle::open(backend, OwnershipJournal::open(dir.path()).unwrap()),
        Err(LifecycleError::RecoveryRequired)
    ));

    // Case 2: RouteAssociated with different revisions than OwnershipJournal.
    let dir2 = directory();
    let mut mismatched = route;
    mismatched.revisions.profile += 1;
    seed_associated_provision(dir2.path(), mismatched);
    seed(dir2.path(), route);
    let backend2 = HostRecoveryBackend::for_tests(dir2.path(), 1000);
    assert!(matches!(
        RouteLifecycle::open(backend2, OwnershipJournal::open(dir2.path()).unwrap()),
        Err(LifecycleError::RecoveryRequired)
    ));
}

#[test]
fn prior_boot_journal_colliding_with_same_boot_provision_fails_closed() {
    let dir = directory();
    let old_route = spec(true, 1000);
    let current_route = spec(false, 1000);
    seed_associated_provision(dir.path(), current_route);
    seed(dir.path(), old_route);

    let backend = HostRecoveryBackend::for_tests(dir.path(), 1000);
    assert!(matches!(
        RouteLifecycle::open(backend, OwnershipJournal::open(dir.path()).unwrap()),
        Err(LifecycleError::RecoveryRequired)
    ));
}
