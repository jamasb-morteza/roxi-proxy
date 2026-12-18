use super::ownership_journal::{
    JournalEntry, JournalError, JournalIntent, JournalPayload, OwnershipJournal,
};
use crate::{
    contracts::{RecoveryOutcome, RouteBackend},
    models::{Admission, RevisionFence, RouteKey, RouteOwner, RoutePhase, RouteSpec},
};
use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};

const MAX_SLOTS: usize = 128;
const ADMISSION_TTL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LifecycleError {
    #[error("route authorization denied")]
    Unauthorized,
    #[error("invalid route or revision")]
    Invalid,
    #[error("stale route generation")]
    Stale,
    #[error("admission expired")]
    Expired,
    #[error("route slot occupied")]
    Occupied,
    #[error("route capacity exceeded")]
    Capacity,
    #[error("route setup failed; blocked resources retained")]
    SetupFailed,
    #[error("route safety state requires reconciliation")]
    RecoveryRequired,
    #[error("durable ownership journal operation failed")]
    Journal(#[from] JournalError),
}
#[derive(Debug, Clone, Copy)]
struct Entry {
    spec: RouteSpec,
    phase: RoutePhase,
    intent: JournalIntent,
    expires: Instant,
    recovered: bool,
}

/// Single-writer route state machine. Volatile new() is retained for tests;
/// durable backends must use open() so every side effect has a synced intent.
pub struct RouteLifecycle<B> {
    backend: B,
    routes: HashMap<u64, Entry>,
    generations: BTreeMap<u64, u64>,
    incarnation: std::sync::Arc<()>,
    journal: Option<OwnershipJournal>,
}
impl<B: RouteBackend> RouteLifecycle<B> {
    pub fn new_volatile_for_tests(backend: B) -> Self {
        Self {
            backend,
            routes: HashMap::new(),
            generations: BTreeMap::new(),
            incarnation: std::sync::Arc::new(()),
            journal: None,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Acquire the exclusive journal lock and reconcile every possibly-mutated
    /// resource before returning a usable manager. Ambiguity aborts startup.
    pub fn open(backend: B, journal: OwnershipJournal) -> Result<Self, LifecycleError> {
        let payload = journal.payload().clone();
        let mut routes = HashMap::new();
        for (slot, record) in &payload.entries {
            if record.intent != JournalIntent::Admission {
                routes.insert(
                    *slot,
                    Entry {
                        spec: record.spec,
                        phase: RoutePhase::RecoveryRequired,
                        intent: JournalIntent::Recover,
                        expires: Instant::now(),
                        recovered: false,
                    },
                );
            }
        }
        let mut manager = Self {
            backend,
            routes,
            generations: payload.generations,
            incarnation: std::sync::Arc::new(()),
            journal: Some(journal),
        };
        // Persist all recovery intents before the first kernel operation.
        manager.persist()?;
        let mut specs: Vec<_> = manager.routes.values().map(|entry| entry.spec).collect();
        specs.sort_by_key(|spec| spec.key.slot);
        for spec in specs {
            match manager.backend.reconcile_after_restart(&spec) {
                Ok(RecoveryOutcome::Blocked) => {
                    manager.set_state(spec.key, RoutePhase::Blocked, JournalIntent::None)?;
                    manager
                        .routes
                        .get_mut(&spec.key.slot)
                        .ok_or(LifecycleError::Stale)?
                        .recovered = true;
                }
                Ok(RecoveryOutcome::Released) => manager.remove_record(spec.key.slot)?,
                Err(_) => return Err(LifecycleError::RecoveryRequired),
            }
        }
        manager
            .backend
            .finish_restart_reconciliation()
            .map_err(|_| LifecycleError::RecoveryRequired)?;
        Ok(manager)
    }

    fn ensure_healthy(&self) -> Result<(), LifecycleError> {
        if self
            .journal
            .as_ref()
            .is_some_and(OwnershipJournal::is_poisoned)
        {
            return Err(LifecycleError::Journal(JournalError::Poisoned));
        }
        Ok(())
    }
    fn persist(&mut self) -> Result<(), LifecycleError> {
        self.ensure_healthy()?;
        let Some(journal) = self.journal.as_mut() else {
            return Ok(());
        };
        let entries = self
            .routes
            .iter()
            .map(|(slot, entry)| {
                (
                    *slot,
                    JournalEntry {
                        spec: entry.spec,
                        phase: entry.phase,
                        intent: entry.intent,
                    },
                )
            })
            .collect();
        journal.commit(JournalPayload {
            sequence: journal.payload().sequence,
            generations: self.generations.clone(),
            entries,
        })?;
        Ok(())
    }
    fn set_state(
        &mut self,
        key: RouteKey,
        phase: RoutePhase,
        intent: JournalIntent,
    ) -> Result<(), LifecycleError> {
        self.ensure_healthy()?;
        let entry = self
            .routes
            .get_mut(&key.slot)
            .ok_or(LifecycleError::Stale)?;
        if entry.spec.key != key {
            return Err(LifecycleError::Stale);
        }
        entry.phase = phase;
        entry.intent = intent;
        self.persist()
    }
    fn remove_record(&mut self, slot: u64) -> Result<(), LifecycleError> {
        self.ensure_healthy()?;
        let entry = self.routes.remove(&slot).ok_or(LifecycleError::Stale)?;
        if let Err(error) = self.persist() {
            self.routes.insert(slot, entry);
            return Err(error);
        }
        Ok(())
    }
    pub fn next_generation(&self, slot: u64) -> Option<u64> {
        if slot == 0 {
            return None;
        }
        self.generations
            .get(&slot)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
    }
    pub fn recovered_entries(&self) -> Vec<RouteSpec> {
        let mut recovered: Vec<_> = self
            .routes
            .values()
            .filter(|entry| entry.recovered && entry.phase == RoutePhase::Blocked)
            .map(|entry| entry.spec)
            .collect();
        recovered.sort_by_key(|spec| spec.key.slot);
        recovered
    }
    pub fn release_recovered(&mut self, spec: RouteSpec) -> Result<(), LifecycleError> {
        let entry = self.exact(spec)?;
        if !entry.recovered || entry.phase != RoutePhase::Blocked {
            return Err(LifecycleError::Unauthorized);
        }
        self.set_state(spec.key, RoutePhase::Blocked, JournalIntent::Release)?;
        if self.backend.release_block_if_empty(&spec).is_err() {
            self.set_state(
                spec.key,
                RoutePhase::RecoveryRequired,
                JournalIntent::Recover,
            )?;
            return Err(LifecycleError::RecoveryRequired);
        }
        self.remove_record(spec.key.slot)
    }

    pub fn admit(
        &mut self,
        spec: RouteSpec,
        attested: RouteOwner,
        current: RevisionFence,
        consent: bool,
        now: Instant,
    ) -> Result<Admission, LifecycleError> {
        self.ensure_healthy()?;
        if !consent || spec.owner != attested || spec.revisions != current {
            return Err(LifecycleError::Unauthorized);
        }
        if spec.key.slot == 0
            || spec.key.generation == 0
            || spec.owner.peer.uid == 0
            || spec.owner.peer.pid == 0
            || spec.owner.start_ticks == 0
            || spec.owner.scope_inode == 0
            || spec.owner.net_inode == 0
            || spec.owner.user_inode == 0
            || spec.owner.boot_id == [0; 16]
            || current.application == 0
            || current.profile == 0
            || current.group == Some(0)
        {
            return Err(LifecycleError::Invalid);
        }
        self.expire_pending(now)?;
        if self.routes.contains_key(&spec.key.slot) {
            return Err(LifecycleError::Occupied);
        }
        let previous = self.generations.get(&spec.key.slot).copied();
        if previous.is_some_and(|generation| generation >= spec.key.generation) {
            return Err(LifecycleError::Stale);
        }
        if previous.is_none() && self.generations.len() >= MAX_SLOTS {
            return Err(LifecycleError::Capacity);
        }
        let expires = now
            .checked_add(ADMISSION_TTL)
            .ok_or(LifecycleError::Invalid)?;
        self.generations.insert(spec.key.slot, spec.key.generation);
        self.routes.insert(
            spec.key.slot,
            Entry {
                spec,
                phase: RoutePhase::Pending,
                intent: JournalIntent::Admission,
                expires,
                recovered: false,
            },
        );
        // Persist the generation reservation before a receipt escapes.
        self.persist()?;
        Ok(Admission {
            spec,
            expires,
            incarnation: self.incarnation.clone(),
        })
    }
    pub fn expire_pending(&mut self, now: Instant) -> Result<(), LifecycleError> {
        let expired: Vec<_> = self
            .routes
            .iter()
            .filter(|(_, entry)| entry.phase == RoutePhase::Pending && now >= entry.expires)
            .map(|(slot, _)| *slot)
            .collect();
        for slot in expired {
            self.remove_record(slot)?;
        }
        Ok(())
    }
    pub fn phase(&self, key: RouteKey) -> Option<RoutePhase> {
        self.routes
            .get(&key.slot)
            .filter(|entry| entry.spec.key == key)
            .map(|entry| entry.phase)
    }
    fn exact(&self, spec: RouteSpec) -> Result<Entry, LifecycleError> {
        let entry = self
            .routes
            .get(&spec.key.slot)
            .ok_or(LifecycleError::Stale)?;
        if entry.spec.key != spec.key {
            return Err(LifecycleError::Stale);
        }
        if entry.spec != spec {
            return Err(LifecycleError::Unauthorized);
        }
        Ok(*entry)
    }
    pub fn apply(
        &mut self,
        receipt: Admission,
        attested: RouteOwner,
        current: RevisionFence,
        now: Instant,
    ) -> Result<(), LifecycleError> {
        self.ensure_healthy()?;
        if !std::sync::Arc::ptr_eq(&receipt.incarnation, &self.incarnation) {
            return Err(LifecycleError::Unauthorized);
        }
        let spec = receipt.spec;
        if self.exact(spec)?.phase != RoutePhase::Pending {
            return Err(LifecycleError::Stale);
        }
        if spec.owner != attested || spec.revisions != current || now >= receipt.expires {
            self.remove_record(spec.key.slot)?;
            return Err(if now >= receipt.expires {
                LifecycleError::Expired
            } else {
                LifecycleError::Unauthorized
            });
        }
        self.set_state(spec.key, RoutePhase::Pending, JournalIntent::Block)?;
        if self.backend.block(&spec).is_err() {
            self.set_state(
                spec.key,
                RoutePhase::RecoveryRequired,
                JournalIntent::Recover,
            )?;
            return Err(LifecycleError::RecoveryRequired);
        }
        self.set_state(spec.key, RoutePhase::Blocked, JournalIntent::Install)?;
        if self.backend.install(&spec).is_err() {
            return match self.withdraw(spec) {
                Ok(()) => Err(LifecycleError::SetupFailed),
                Err(error) => Err(error),
            };
        }
        self.set_state(spec.key, RoutePhase::Blocked, JournalIntent::Activate)?;
        if self.backend.activate(&spec).is_err() {
            return match self.withdraw(spec) {
                Ok(()) => Err(LifecycleError::SetupFailed),
                Err(error) => Err(error),
            };
        }
        self.set_state(spec.key, RoutePhase::Active, JournalIntent::None)
    }
    fn withdraw(&mut self, spec: RouteSpec) -> Result<(), LifecycleError> {
        self.set_state(spec.key, self.exact(spec)?.phase, JournalIntent::Withdraw)?;
        if self.backend.block(&spec).is_err() {
            self.set_state(
                spec.key,
                RoutePhase::RecoveryRequired,
                JournalIntent::Recover,
            )?;
            return Err(LifecycleError::RecoveryRequired);
        }
        self.set_state(spec.key, RoutePhase::Blocked, JournalIntent::Remove)?;
        if self.backend.remove_route(&spec).is_err() {
            self.set_state(
                spec.key,
                RoutePhase::RecoveryRequired,
                JournalIntent::Recover,
            )?;
            return Err(LifecycleError::RecoveryRequired);
        }
        self.set_state(spec.key, RoutePhase::Blocked, JournalIntent::None)
    }
    pub fn revoke(&mut self, spec: RouteSpec, attested: RouteOwner) -> Result<(), LifecycleError> {
        let entry = self.exact(spec)?;
        if entry.recovered || attested != entry.spec.owner {
            return Err(LifecycleError::Unauthorized);
        }
        if entry.phase == RoutePhase::Pending {
            return self.remove_record(spec.key.slot);
        }
        self.withdraw(spec)
    }
    pub fn reconcile(
        &mut self,
        spec: RouteSpec,
        observed: Option<(RouteOwner, RevisionFence)>,
    ) -> Result<(), LifecycleError> {
        let entry = self.exact(spec)?;
        if observed == Some((spec.owner, spec.revisions))
            && entry.phase != RoutePhase::RecoveryRequired
        {
            return Ok(());
        }
        if entry.phase == RoutePhase::Pending {
            return self.remove_record(spec.key.slot);
        }
        self.withdraw(spec)
    }
    pub fn release(&mut self, spec: RouteSpec, attested: RouteOwner) -> Result<(), LifecycleError> {
        let entry = self.exact(spec)?;
        if entry.recovered || attested != spec.owner {
            return Err(LifecycleError::Unauthorized);
        }
        if entry.phase != RoutePhase::Blocked {
            return Err(LifecycleError::Occupied);
        }
        self.set_state(spec.key, RoutePhase::Blocked, JournalIntent::Release)?;
        if self.backend.release_block_if_empty(&spec).is_err() {
            self.set_state(
                spec.key,
                RoutePhase::RecoveryRequired,
                JournalIntent::Recover,
            )?;
            return Err(LifecycleError::RecoveryRequired);
        }
        self.remove_record(spec.key.slot)
    }
}
