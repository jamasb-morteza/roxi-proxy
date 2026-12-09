use crate::{
    contracts::RouteBackend,
    models::{Admission, RevisionFence, RouteKey, RouteOwner, RoutePhase, RouteSpec},
};
use std::{
    collections::HashMap,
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
}
#[derive(Debug, Clone, Copy)]
struct Entry {
    spec: RouteSpec,
    phase: RoutePhase,
    expires: Instant,
}

/// Serial internal state machine. Generation high-water marks survive release
/// within this instance only; durable recovery is a separate milestone.
pub struct RouteLifecycle<B> {
    backend: B,
    routes: HashMap<u64, Entry>,
    generations: HashMap<u64, u64>,
    incarnation: std::sync::Arc<()>,
}
impl<B: RouteBackend> RouteLifecycle<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            routes: HashMap::new(),
            generations: HashMap::new(),
            incarnation: std::sync::Arc::new(()),
        }
    }

    /// This is a trusted internal seam, not an OS authorization mechanism.
    /// The caller must attest the owner and current revision independently.
    pub fn admit(
        &mut self,
        spec: RouteSpec,
        attested: RouteOwner,
        current: RevisionFence,
        consent: bool,
        now: Instant,
    ) -> Result<Admission, LifecycleError> {
        if !consent || spec.owner != attested || spec.revisions != current {
            return Err(LifecycleError::Unauthorized);
        }
        if spec.key.slot == 0
            || spec.key.generation == 0
            || spec.owner.peer.uid == 0
            || spec.owner.peer.pid == 0
            || spec.owner.start_ticks == 0
            || spec.owner.scope_inode == 0
            || current.application == 0
            || current.profile == 0
            || current.group == Some(0)
        {
            return Err(LifecycleError::Invalid);
        }
        self.expire_pending(now);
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
        // Reserve the slot immediately; no concurrent receipt for the same slot.
        self.routes.insert(
            spec.key.slot,
            Entry {
                spec,
                phase: RoutePhase::Pending,
                expires,
            },
        );
        Ok(Admission {
            spec,
            expires,
            incarnation: self.incarnation.clone(),
        })
    }

    pub fn expire_pending(&mut self, now: Instant) {
        self.routes
            .retain(|_, entry| entry.phase != RoutePhase::Pending || now < entry.expires);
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
    fn set_phase(&mut self, key: RouteKey, phase: RoutePhase) {
        self.routes.get_mut(&key.slot).expect("reserved slot").phase = phase;
    }

    pub fn apply(
        &mut self,
        receipt: Admission,
        attested: RouteOwner,
        current: RevisionFence,
        now: Instant,
    ) -> Result<(), LifecycleError> {
        if !std::sync::Arc::ptr_eq(&receipt.incarnation, &self.incarnation) {
            return Err(LifecycleError::Unauthorized);
        }
        let spec = receipt.spec;
        if self.exact(spec)?.phase != RoutePhase::Pending {
            return Err(LifecycleError::Stale);
        }
        if spec.owner != attested || spec.revisions != current || now >= receipt.expires {
            self.routes.remove(&spec.key.slot);
            return Err(if now >= receipt.expires {
                LifecycleError::Expired
            } else {
                LifecycleError::Unauthorized
            });
        }
        // Never install or activate before blocking is confirmed.
        if self.backend.block(&spec).is_err() {
            self.set_phase(spec.key, RoutePhase::RecoveryRequired);
            return Err(LifecycleError::RecoveryRequired);
        }
        self.set_phase(spec.key, RoutePhase::Blocked);
        if self.backend.install(&spec).is_err() || self.backend.activate(&spec).is_err() {
            return match self.withdraw(spec) {
                Ok(()) => Err(LifecycleError::SetupFailed),
                Err(error) => Err(error),
            };
        }
        self.set_phase(spec.key, RoutePhase::Active);
        Ok(())
    }

    fn withdraw(&mut self, spec: RouteSpec) -> Result<(), LifecycleError> {
        // Activation may have partially succeeded; re-establish the guard
        // before any removal. If blocking fails, never attempt removal.
        if self.backend.block(&spec).is_err() || self.backend.remove_route(&spec).is_err() {
            self.set_phase(spec.key, RoutePhase::RecoveryRequired);
            return Err(LifecycleError::RecoveryRequired);
        }
        self.set_phase(spec.key, RoutePhase::Blocked);
        Ok(())
    }

    pub fn revoke(&mut self, spec: RouteSpec, attested: RouteOwner) -> Result<(), LifecycleError> {
        let entry = self.exact(spec)?;
        if attested != entry.spec.owner {
            return Err(LifecycleError::Unauthorized);
        }
        if entry.phase == RoutePhase::Pending {
            self.routes.remove(&spec.key.slot);
            return Ok(());
        }
        self.withdraw(spec)
    }

    /// Called only from the trusted owner/revision observation layer.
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
            self.routes.remove(&spec.key.slot);
            return Ok(());
        }
        self.withdraw(spec)
    }

    pub fn release(&mut self, spec: RouteSpec, attested: RouteOwner) -> Result<(), LifecycleError> {
        let entry = self.exact(spec)?;
        if attested != spec.owner {
            return Err(LifecycleError::Unauthorized);
        }
        if entry.phase != RoutePhase::Blocked {
            return Err(LifecycleError::Occupied);
        }
        if self.backend.release_block_if_empty(&spec).is_err() {
            return Err(LifecycleError::RecoveryRequired);
        }
        self.routes.remove(&spec.key.slot);
        Ok(())
    }
}
