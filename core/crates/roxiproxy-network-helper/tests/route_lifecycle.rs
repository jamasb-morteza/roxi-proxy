#![cfg(target_os = "linux")]
use roxiproxy_network_helper::{
    actions::{LifecycleError as E, RouteLifecycle},
    contracts::{BackendError, RecoveryOutcome, RouteBackend},
    models::{Owner, RevisionFence, RouteKey, RouteOwner, RoutePhase as P, RouteSpec},
};
use std::{
    cell::RefCell,
    collections::HashMap,
    os::unix::fs::PermissionsExt,
    rc::Rc,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Block,
    Install,
    Activate,
    Remove,
    Release,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Resource {
    spec: Option<RouteSpec>,
    guard: bool,
    installed: bool,
    active: bool,
    populated: bool,
}
#[derive(Default)]
struct State {
    resources: HashMap<RouteKey, Resource>,
    calls: Vec<(RouteKey, Op)>,
    failures: Vec<Op>,
}
#[derive(Clone, Default)]
struct Fixture(Rc<RefCell<State>>);
impl Fixture {
    fn operation(&self, spec: &RouteSpec, op: Op) -> Result<(), BackendError> {
        let mut state = self.0.borrow_mut();
        state.calls.push((spec.key, op));
        // Inject failure before the operation; install/activate can also
        // leave partial state, to test uncertain kernel outcomes.
        let fail = state.failures.first() == Some(&op);
        if fail {
            state.failures.remove(0);
        }
        if fail && matches!(op, Op::Block | Op::Remove | Op::Release) {
            return Err(BackendError);
        }
        let resource = state.resources.entry(spec.key).or_default();
        resource.spec = Some(*spec);
        match op {
            Op::Block => {
                resource.guard = true;
                resource.active = false;
            }
            Op::Install => {
                assert!(resource.guard);
                resource.installed = true;
            }
            Op::Activate => {
                assert!(resource.guard && resource.installed);
                resource.active = true;
            }
            Op::Remove => {
                assert!(resource.guard && !resource.active);
                resource.installed = false;
            }
            Op::Release => {
                if resource.populated || !resource.guard || resource.installed || resource.active {
                    return Err(BackendError);
                }
                state.resources.remove(&spec.key);
            }
        }
        if fail { Err(BackendError) } else { Ok(()) }
    }
    fn calls(&self) -> Vec<Op> {
        self.0.borrow().calls.iter().map(|(_, op)| *op).collect()
    }
}
impl RouteBackend for Fixture {
    fn block(&mut self, spec: &RouteSpec) -> Result<(), BackendError> {
        self.operation(spec, Op::Block)
    }
    fn install(&mut self, spec: &RouteSpec) -> Result<(), BackendError> {
        self.operation(spec, Op::Install)
    }
    fn activate(&mut self, spec: &RouteSpec) -> Result<(), BackendError> {
        self.operation(spec, Op::Activate)
    }
    fn remove_route(&mut self, spec: &RouteSpec) -> Result<(), BackendError> {
        self.operation(spec, Op::Remove)
    }
    fn release_block_if_empty(&mut self, spec: &RouteSpec) -> Result<(), BackendError> {
        self.operation(spec, Op::Release)
    }
    fn reconcile_after_restart(
        &mut self,
        spec: &RouteSpec,
    ) -> Result<RecoveryOutcome, BackendError> {
        let mut state = self.0.borrow_mut();
        if state.failures.first() == Some(&Op::Block) {
            state.failures.remove(0);
            return Err(BackendError);
        }
        let Some(resource) = state.resources.get(&spec.key) else {
            return Ok(RecoveryOutcome::Released);
        };
        if resource.spec != Some(*spec) {
            return Err(BackendError);
        }
        state.calls.push((spec.key, Op::Block));
        state.calls.push((spec.key, Op::Remove));
        let resource = state.resources.get_mut(&spec.key).ok_or(BackendError)?;
        resource.guard = true;
        resource.active = false;
        resource.installed = false;
        Ok(RecoveryOutcome::Blocked)
    }
}
fn spec(slot: u64, generation: u64) -> RouteSpec {
    RouteSpec {
        key: RouteKey { slot, generation },
        owner: RouteOwner {
            peer: Owner {
                uid: 1000,
                pid: 123,
            },
            start_ticks: 100,
            scope_device: 1,
            scope_inode: slot,
            net_device: 2,
            net_inode: 3,
            user_device: 4,
            user_inode: 5,
            boot_id: [6; 16],
        },
        revisions: RevisionFence {
            application: 2,
            group: Some(3),
            profile: 4,
        },
    }
}
fn apply(manager: &mut RouteLifecycle<Fixture>, s: RouteSpec) -> Result<(), E> {
    let now = Instant::now();
    let receipt = manager.admit(s, s.owner, s.revisions, true, now)?;
    manager.apply(receipt, s.owner, s.revisions, now)
}
#[test]
fn rejects_missing_consent_wrong_owner_and_stale_revision_without_backend_calls() {
    let backend = Fixture::default();
    let mut m = RouteLifecycle::new_volatile_for_tests(backend.clone());
    let s = spec(1, 1);
    let mut other = s.owner;
    other.start_ticks += 1;
    let mut revision = s.revisions;
    revision.profile += 1;
    for (owner, rev, consent) in [
        (s.owner, s.revisions, false),
        (other, s.revisions, true),
        (s.owner, revision, true),
    ] {
        assert!(matches!(
            m.admit(s, owner, rev, consent, Instant::now()),
            Err(E::Unauthorized)
        ));
    }
    assert!(backend.calls().is_empty());
}
#[test]
fn expiry_and_generation_replay_are_fenced() {
    let backend = Fixture::default();
    let mut m = RouteLifecycle::new_volatile_for_tests(backend.clone());
    let s = spec(1, 1);
    let now = Instant::now();
    let receipt = m.admit(s, s.owner, s.revisions, true, now).unwrap();
    assert!(matches!(
        m.admit(s, s.owner, s.revisions, true, now),
        Err(E::Occupied)
    ));
    assert_eq!(
        m.apply(receipt, s.owner, s.revisions, now + Duration::from_secs(5)),
        Err(E::Expired)
    );
    assert!(matches!(
        m.admit(s, s.owner, s.revisions, true, now),
        Err(E::Stale)
    ));
    let next = spec(1, 2);
    let abandoned = m
        .admit(next, next.owner, next.revisions, true, now)
        .unwrap();
    m.expire_pending(now + Duration::from_secs(6)).unwrap();
    assert_eq!(m.phase(next.key), None);
    assert_eq!(
        m.apply(
            abandoned,
            next.owner,
            next.revisions,
            now + Duration::from_secs(6)
        ),
        Err(E::Stale)
    );
    assert!(backend.calls().is_empty());
}
#[test]
fn receipts_cannot_cross_manager_incarnations() {
    let backend = Fixture::default();
    let mut first = RouteLifecycle::new_volatile_for_tests(backend.clone());
    let mut second = RouteLifecycle::new_volatile_for_tests(backend.clone());
    let s = spec(1, 1);
    let now = Instant::now();
    let receipt = first.admit(s, s.owner, s.revisions, true, now).unwrap();
    let valid = second.admit(s, s.owner, s.revisions, true, now).unwrap();
    assert_eq!(
        second.apply(receipt, s.owner, s.revisions, now),
        Err(E::Unauthorized)
    );
    assert!(backend.calls().is_empty());
    second.apply(valid, s.owner, s.revisions, now).unwrap();
}
#[test]
fn activation_and_revocation_order_preserves_guard_until_scope_empty() {
    let backend = Fixture::default();
    let mut m = RouteLifecycle::new_volatile_for_tests(backend.clone());
    let s = spec(1, 1);
    apply(&mut m, s).unwrap();
    assert_eq!(backend.calls(), [Op::Block, Op::Install, Op::Activate]);
    assert_eq!(m.phase(s.key), Some(P::Active));
    backend
        .0
        .borrow_mut()
        .resources
        .get_mut(&s.key)
        .unwrap()
        .populated = true;
    m.revoke(s, s.owner).unwrap();
    assert_eq!(m.phase(s.key), Some(P::Blocked));
    assert_eq!(m.release(s, s.owner), Err(E::RecoveryRequired));
    assert!(backend.0.borrow().resources[&s.key].guard);
    backend
        .0
        .borrow_mut()
        .resources
        .get_mut(&s.key)
        .unwrap()
        .populated = false;
    assert_eq!(m.phase(s.key), Some(P::RecoveryRequired));
    m.reconcile(s, None).unwrap();
    assert_eq!(m.phase(s.key), Some(P::Blocked));
    m.release(s, s.owner).unwrap();
    assert_eq!(m.phase(s.key), None);
    assert!(matches!(
        m.admit(s, s.owner, s.revisions, true, Instant::now()),
        Err(E::Stale)
    ));
}
#[test]
fn failures_at_install_and_activate_roll_back_with_guard_retained() {
    for fail in [Op::Install, Op::Activate] {
        let backend = Fixture::default();
        backend.0.borrow_mut().failures.push(fail);
        let mut m = RouteLifecycle::new_volatile_for_tests(backend.clone());
        let s = spec(1, 1);
        assert_eq!(apply(&mut m, s), Err(E::SetupFailed));
        let state = backend.0.borrow();
        let r = state.resources[&s.key];
        assert!(r.guard && !r.installed && !r.active);
        assert_eq!(m.phase(s.key), Some(P::Blocked));
        assert_eq!(
            &state.calls[state.calls.len() - 2..],
            &[(s.key, Op::Block), (s.key, Op::Remove)]
        );
    }
}
#[test]
fn uncertain_block_and_rollback_failures_require_recovery() {
    for failures in [
        vec![Op::Block],
        vec![Op::Activate, Op::Block],
        vec![Op::Install, Op::Remove],
    ] {
        let backend = Fixture::default();
        backend.0.borrow_mut().failures = failures;
        let mut m = RouteLifecycle::new_volatile_for_tests(backend.clone());
        let s = spec(1, 1);
        assert_eq!(apply(&mut m, s), Err(E::RecoveryRequired));
        assert_eq!(m.phase(s.key), Some(P::RecoveryRequired));
        assert_eq!(m.release(s, s.owner), Err(E::Occupied));
        m.reconcile(s, None).unwrap();
        let r = backend.0.borrow().resources[&s.key];
        assert!(r.guard && !r.installed && !r.active);
    }
}
#[test]
fn owner_loss_and_revision_change_only_withdraw_exact_owned_generation() {
    let backend = Fixture::default();
    let mut m = RouteLifecycle::new_volatile_for_tests(backend.clone());
    let a = spec(1, 1);
    let b = spec(2, 1);
    apply(&mut m, a).unwrap();
    apply(&mut m, b).unwrap();
    let foreign = spec(99, 1);
    backend.0.borrow_mut().resources.insert(
        foreign.key,
        Resource {
            spec: None,
            guard: true,
            installed: true,
            active: true,
            populated: true,
        },
    );
    assert_eq!(m.revoke(a, b.owner), Err(E::Unauthorized));
    let mut changed = a.revisions;
    changed.group = Some(4);
    m.reconcile(a, Some((a.owner, changed))).unwrap();
    m.release(a, a.owner).unwrap();
    let newer = spec(1, 2);
    apply(&mut m, newer).unwrap();
    assert_eq!(m.revoke(a, a.owner), Err(E::Stale));
    m.reconcile(b, None).unwrap();
    assert_eq!(m.phase(b.key), Some(P::Blocked));
    assert_eq!(m.phase(newer.key), Some(P::Active));
    assert!(backend.0.borrow().resources[&foreign.key].active);
    assert!(
        backend
            .0
            .borrow()
            .calls
            .iter()
            .all(|(key, _)| *key != foreign.key)
    );
}

#[test]
fn durable_restart_reblocks_exact_generation_and_preserves_high_water() {
    use roxiproxy_network_helper::actions::OwnershipJournal;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let backend = Fixture::default();
    let original = spec(7, 1);
    {
        let journal = OwnershipJournal::open(directory.path()).unwrap();
        let mut manager = RouteLifecycle::open(backend.clone(), journal).unwrap();
        apply(&mut manager, original).unwrap();
        assert_eq!(manager.phase(original.key), Some(P::Active));
        assert!(backend.0.borrow().resources[&original.key].active);
    }
    {
        let journal = OwnershipJournal::open(directory.path()).unwrap();
        let mut recovered = RouteLifecycle::open(backend.clone(), journal).unwrap();
        assert_eq!(recovered.phase(original.key), Some(P::Blocked));
        assert_eq!(recovered.recovered_entries(), vec![original]);
        let state = backend.0.borrow();
        let resource = state.resources[&original.key];
        assert!(resource.guard && !resource.installed && !resource.active);
        assert_eq!(
            &state.calls[state.calls.len() - 2..],
            &[(original.key, Op::Block), (original.key, Op::Remove)]
        );
        drop(state);
        assert_eq!(
            recovered.release(original, original.owner),
            Err(E::Unauthorized)
        );
        recovered.release_recovered(original).unwrap();
        assert_eq!(recovered.next_generation(7), Some(2));
    }
    let journal = OwnershipJournal::open(directory.path()).unwrap();
    let reopened = RouteLifecycle::open(backend, journal).unwrap();
    assert_eq!(reopened.next_generation(7), Some(2));
    assert_eq!(reopened.phase(original.key), None);
}

#[test]
fn durable_pending_admission_is_discarded_but_generation_is_not_reused() {
    use roxiproxy_network_helper::actions::OwnershipJournal;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let backend = Fixture::default();
    let pending = spec(8, 1);
    {
        let journal = OwnershipJournal::open(directory.path()).unwrap();
        let mut manager = RouteLifecycle::open(backend.clone(), journal).unwrap();
        manager
            .admit(
                pending,
                pending.owner,
                pending.revisions,
                true,
                Instant::now(),
            )
            .unwrap();
        assert!(backend.calls().is_empty());
    }
    let journal = OwnershipJournal::open(directory.path()).unwrap();
    let manager = RouteLifecycle::open(backend.clone(), journal).unwrap();
    assert_eq!(manager.phase(pending.key), None);
    assert_eq!(manager.next_generation(8), Some(2));
    assert!(backend.calls().is_empty());
}

#[test]
fn durable_recovery_failure_keeps_record_and_retries_on_next_start() {
    use roxiproxy_network_helper::actions::OwnershipJournal;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let backend = Fixture::default();
    let active = spec(9, 1);
    {
        let journal = OwnershipJournal::open(directory.path()).unwrap();
        let mut manager = RouteLifecycle::open(backend.clone(), journal).unwrap();
        apply(&mut manager, active).unwrap();
    }
    backend.0.borrow_mut().failures.push(Op::Block);
    // The test adapter models a failed containment recovery by rejecting it.
    let journal = OwnershipJournal::open(directory.path()).unwrap();
    let result = RouteLifecycle::open(backend.clone(), journal);
    assert!(matches!(result, Err(E::RecoveryRequired)));
    let state = backend.0.borrow();
    assert!(state.resources[&active.key].active);
    drop(state);
    // The unresolved journal remains and a subsequent controller retries.
    let journal = OwnershipJournal::open(directory.path()).unwrap();
    let recovered = RouteLifecycle::open(backend.clone(), journal).unwrap();
    assert_eq!(recovered.phase(active.key), Some(P::Blocked));
}

#[test]
fn durable_partial_setup_failure_recovers_to_blocked_state() {
    use roxiproxy_network_helper::actions::OwnershipJournal;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let backend = Fixture::default();
    let spec = spec(10, 1);
    {
        let journal = OwnershipJournal::open(directory.path()).unwrap();
        let mut manager = RouteLifecycle::open(backend.clone(), journal).unwrap();
        backend
            .0
            .borrow_mut()
            .failures
            .extend([Op::Install, Op::Remove]);
        let now = Instant::now();
        let receipt = manager
            .admit(spec, spec.owner, spec.revisions, true, now)
            .unwrap();
        assert_eq!(
            manager.apply(receipt, spec.owner, spec.revisions, now),
            Err(E::RecoveryRequired)
        );
        assert_eq!(manager.phase(spec.key), Some(P::RecoveryRequired));
        let resource = backend.0.borrow().resources[&spec.key];
        assert!(resource.guard && resource.installed && !resource.active);
    }
    let journal = OwnershipJournal::open(directory.path()).unwrap();
    let manager = RouteLifecycle::open(backend.clone(), journal).unwrap();
    assert_eq!(manager.phase(spec.key), Some(P::Blocked));
    let resource = backend.0.borrow().resources[&spec.key];
    assert!(resource.guard && !resource.installed && !resource.active);
}

#[test]
fn durable_recovery_refuses_a_foreign_resource_with_the_same_slot() {
    use roxiproxy_network_helper::actions::OwnershipJournal;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let backend = Fixture::default();
    let owned = spec(11, 1);
    {
        let journal = OwnershipJournal::open(directory.path()).unwrap();
        let mut manager = RouteLifecycle::open(backend.clone(), journal).unwrap();
        apply(&mut manager, owned).unwrap();
    }
    let mut foreign = owned;
    foreign.owner.peer.pid += 100;
    backend
        .0
        .borrow_mut()
        .resources
        .get_mut(&owned.key)
        .unwrap()
        .spec = Some(foreign);
    let before = backend.0.borrow().resources[&owned.key];
    let calls = backend.calls();
    let journal = OwnershipJournal::open(directory.path()).unwrap();
    assert!(matches!(
        RouteLifecycle::open(backend.clone(), journal),
        Err(E::RecoveryRequired)
    ));
    assert_eq!(backend.0.borrow().resources[&owned.key], before);
    assert_eq!(backend.calls(), calls);
}

#[test]
fn durable_restart_drops_already_absent_resources_without_reusing_generation() {
    use roxiproxy_network_helper::actions::OwnershipJournal;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let backend = Fixture::default();
    let spec = spec(12, 1);
    {
        let journal = OwnershipJournal::open(directory.path()).unwrap();
        let mut manager = RouteLifecycle::open(backend.clone(), journal).unwrap();
        apply(&mut manager, spec).unwrap();
    }
    backend.0.borrow_mut().resources.remove(&spec.key);
    let journal = OwnershipJournal::open(directory.path()).unwrap();
    let manager = RouteLifecycle::open(backend, journal).unwrap();
    assert_eq!(manager.phase(spec.key), None);
    assert_eq!(manager.next_generation(12), Some(2));
}

#[test]
fn ownership_marker_is_bound_to_the_kernel_boot_identity() {
    let original = spec(13, 1);
    let marker = original.ownership_marker();
    let mut other_boot = original;
    other_boot.owner.boot_id[0] ^= 0xff;
    assert_ne!(marker, other_boot.ownership_marker());
}
