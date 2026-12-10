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
